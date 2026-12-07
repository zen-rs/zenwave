//! WebTransport client over `http-kit-h3` (`cfg(wt_h3)`).
//!
//! Serves `native-backend` + `native-http3` callers (thread-per-core `compio`
//! / `tokio` and WASI `wasm32-wasip2` / `wasm32-wasip3`) on their own
//! `http-kit-io` sockets, resolver, clock, and local executor.

use core::{
    fmt,
    pin::Pin,
    task::{Context, Poll},
};
use std::{
    cell::RefCell,
    collections::VecDeque,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use bytes::Bytes;
use executor_core::{LocalExecutor, Task as _};
use futures_io::{AsyncRead, AsyncWrite};
use futures_util::{
    StreamExt as _,
    future::{Either, select},
    pin_mut,
    stream::FuturesUnordered,
};
use http::{HeaderName, HeaderValue, Method, Uri};
use http_kit::{
    Body, Request,
    utils::ByteStr,
    wt::{CloseInfo, HEADER_WT_AVAILABLE_PROTOCOLS, HEADER_WT_PROTOCOL, WebTransportConfig},
};
use http_kit_h3::{Client, ClientConfig, Presented, Rejection, Verifier, WtError};
use http_kit_io::{Answer, Datagram, Resolve, Timer};
use rustls::{
    CertificateError,
    client::danger::ServerCertVerifier,
    pki_types::{CertificateDer, ServerName, UnixTime},
};

use super::{WebTransportError, cert_hash::verify_leaf_hash, parse_selected_protocol};
use crate::{Error, Transport, transport::route};

/// Largest HTTP/3 header section accepted on the Extended `CONNECT` exchange.
const MAX_FIELD_SECTION_SIZE: u64 = 64 * 1024;

/// RFC 8305 §5 Connection Attempt Delay before starting the next address.
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

fn interleave_addrs(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut v6 = VecDeque::new();
    let mut v4 = VecDeque::new();
    for addr in addrs {
        if addr.is_ipv6() {
            v6.push_back(addr);
        } else {
            v4.push_back(addr);
        }
    }
    let mut out = Vec::with_capacity(v6.len() + v4.len());
    while !v6.is_empty() || !v4.is_empty() {
        if let Some(a) = v6.pop_front() {
            out.push(a);
        }
        if let Some(a) = v4.pop_front() {
            out.push(a);
        }
    }
    out
}

#[allow(clippy::future_not_send)]
async fn dial_h3<I, E>(
    h3_client: Client,
    transport: &Transport,
    io: &I,
    executor: &E,
    host: &str,
    port: u16,
    addrs: Vec<SocketAddr>,
) -> Result<http_kit_h3::SendRequest, WebTransportError>
where
    I: Datagram + Timer + Clone + 'static,
    E: LocalExecutor,
{
    #[cfg(not(reactor))]
    let _ = transport;
    let h3_client = RefCell::new(h3_client);
    let mut remaining = interleave_addrs(addrs).into_iter();
    let mut pending = FuturesUnordered::new();
    let mut last_err = None;

    let start = |peer: SocketAddr| {
        let io = io.clone();
        let h3_client = &h3_client;
        #[cfg(reactor)]
        let path_watcher = transport.path_monitor().watcher();
        async move {
            let bind_addr = match peer {
                SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            };
            let socket = io.bind_udp(bind_addr).await.map_err(|err| {
                WebTransportError::ConnectionFailed(format!("UDP bind failed: {err}"))
            })?;
            let (send, connection) = h3_client
                .borrow_mut()
                .connect(socket, io.clone(), host, peer)
                .map_err(|err| WebTransportError::ConnectionFailed(err.to_string()))?;
            #[cfg(reactor)]
            let migrator = connection.migrator();
            executor
                .spawn_local(async move {
                    #[cfg(reactor)]
                    {
                        let migrate_loop = async move {
                            let mut watcher = path_watcher;
                            loop {
                                let _ = watcher.changed().await;
                                if let Ok(fresh) = io.bind_udp(bind_addr).await {
                                    let _ = migrator.migrate(fresh).await;
                                }
                            }
                        };
                        let run = connection.run();
                        pin_mut!(run, migrate_loop);
                        let _ = select(run, migrate_loop).await;
                    }
                    #[cfg(not(reactor))]
                    {
                        let _ = connection.run().await;
                    }
                })
                .detach();
            send.ready()
                .await
                .map_err(|err| WebTransportError::ConnectionFailed(err.to_string()))?;
            Ok::<_, WebTransportError>(send)
        }
    };

    if let Some(first) = remaining.next() {
        pending.push(start(first));
    }

    while !pending.is_empty() {
        if let Some(next_peer) = remaining.next() {
            let delay = io.sleep_until(Instant::now() + HAPPY_EYEBALLS_DELAY);
            let next_done = pending.next();
            pin_mut!(delay, next_done);
            match select(next_done, delay).await {
                Either::Left((Some(Ok(send)), _)) => return Ok(send),
                Either::Left((Some(Err(err)), _)) => {
                    last_err = Some(err);
                    pending.push(start(next_peer));
                }
                Either::Left((None, _)) | Either::Right(((), _)) => {
                    pending.push(start(next_peer));
                }
            }
        } else {
            match pending.next().await {
                Some(Ok(send)) => return Ok(send),
                Some(Err(err)) => last_err = Some(err),
                None => break,
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        WebTransportError::ConnectionFailed(format!("could not connect to {host}:{port}"))
    }))
}

/// Establish a WebTransport session on `io`, `resolver`, and `executor` using
/// `http-kit-h3`, honoring `transport`'s roots/verifier (or
/// `config.server_certificate_hashes`).
///
/// Works on both native OS runtimes (`compio`, `tokio`, or custom
/// `http-kit-io`) and WASI (`wasm32-wasip2` / `wasm32-wasip3`).
///
/// # Errors
///
/// Returns an error if the URI is invalid, a proxy is configured, DNS/UDP
/// setup fails, TLS/QUIC fails, or the server rejects or does not support
/// WebTransport.
#[allow(clippy::future_not_send)]
pub async fn connect_on<I, R, E>(
    uri: impl AsRef<str>,
    transport: &Transport,
    config: WebTransportConfig,
    io: I,
    resolver: &R,
    executor: &E,
) -> Result<WebTransportSession, WebTransportError>
where
    I: Datagram + Timer + Clone + 'static,
    R: Resolve,
    E: LocalExecutor,
{
    let (parsed, host, port) = parse_connect_target(uri.as_ref(), transport)?;
    let h3_client = build_h3_client(transport, &config)?;
    let addrs = resolve_addrs(resolver, &host, port).await?;
    let send = dial_h3(h3_client, transport, &io, executor, &host, port, addrs).await?;

    let request = build_connect_request(parsed, &config.protocols);
    let (response, inner) = send
        .open_webtransport(request)
        .await
        .map_err(map_wt_error)?;
    let protocol = response
        .headers()
        .get(HEADER_WT_PROTOCOL)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_selected_protocol);
    // Dropping `send` closes acceptance of new HTTP requests while keeping the
    // active WebTransport session alive until it closes.
    drop(send);

    Ok(WebTransportSession { inner, protocol })
}

fn parse_connect_target(
    uri: &str,
    transport: &Transport,
) -> Result<(Uri, String, u16), WebTransportError> {
    let parsed: Uri = uri.parse()?;
    match parsed.scheme_str() {
        Some("https") => {}
        Some(other) => return Err(WebTransportError::UnsupportedScheme(other.to_owned())),
        None => {
            return Err(WebTransportError::InvalidTarget(
                "WebTransport URI is missing a scheme",
            ));
        }
    }
    let host = parsed
        .host()
        .filter(|h| !h.is_empty())
        .ok_or(WebTransportError::InvalidTarget(
            "WebTransport URI is missing a host",
        ))?
        .to_owned();
    let port = parsed.port_u16().unwrap_or(443);

    let target = route::Target {
        host: &host,
        port,
        tls: true,
        tunnel_plaintext: true,
        protocols: route::Protocols::Http1,
    };
    let routed = route::route(transport.proxy(), target)
        .map_err(|e| WebTransportError::Transport(Box::new(e)))?;
    if !matches!(routed, route::Route::Direct) {
        return Err(WebTransportError::Transport(Box::new(Error::Other(
            Box::new(io::Error::new(
                io::ErrorKind::Unsupported,
                "WebTransport over HTTP/SOCKS5 proxy is not supported",
            )),
        ))));
    }
    Ok((parsed, host, port))
}

fn build_h3_client(
    transport: &Transport,
    config: &WebTransportConfig,
) -> Result<Client, WebTransportError> {
    let verifier = if config.server_certificate_hashes.is_empty() {
        h3_verifier(Arc::clone(transport.tls().verifier()))
    } else {
        let hashes = config.server_certificate_hashes.clone();
        Verifier::new(move |presented: &Presented<'_>| {
            let Some(leaf) = presented.chain.first() else {
                return Err(Rejection::BadCertificate);
            };
            verify_leaf_hash(leaf, &hashes, SystemTime::now())
                .map_err(|err| cert_error_to_rejection(&err))
        })
    };
    let client_cfg = ClientConfig::with_verifier(verifier, MAX_FIELD_SECTION_SIZE);
    Client::new(&client_cfg)
        .map_err(|e| WebTransportError::ConnectionFailed(format!("H3 client config: {e}")))
}

fn build_connect_request(uri: Uri, protocols: &[ByteStr]) -> Request {
    let mut request = Request::new(Body::empty());
    *request.method_mut() = Method::CONNECT;
    *request.uri_mut() = uri;
    if !protocols.is_empty() {
        let value = protocols
            .iter()
            .map(|p| format!("\"{}\"", p.replace('\\', "\\\\").replace('"', "\\\"")))
            .collect::<Vec<_>>()
            .join(", ");
        if let Ok(hv) = HeaderValue::from_str(&value) {
            request
                .headers_mut()
                .insert(HeaderName::from_static(HEADER_WT_AVAILABLE_PROTOCOLS), hv);
        }
    }
    request
}

/// A live WebTransport session backed by `http-kit-h3`.
#[derive(Clone)]
pub struct WebTransportSession {
    inner: http_kit_h3::WebTransportSession,
    protocol: Option<String>,
}

impl fmt::Debug for WebTransportSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebTransportSession")
            .field("session_id", &self.inner.session_id())
            .field("protocol", &self.protocol)
            .finish_non_exhaustive()
    }
}

impl WebTransportSession {
    /// Negotiated application subprotocol from `wt-protocol`, if any.
    #[must_use]
    pub fn protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }

    /// Open a new bidirectional WebTransport stream.
    ///
    /// # Errors
    ///
    /// Returns an error if the session or QUIC connection closed.
    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream), WebTransportError> {
        let (send, recv) = self.inner.open_bi().await.map_err(map_wt_error)?;
        Ok((SendStream { inner: send }, RecvStream { inner: recv }))
    }

    /// Accept the next peer-initiated bidirectional WebTransport stream.
    ///
    /// # Errors
    ///
    /// Returns an error if the session closed before another stream arrived.
    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream), WebTransportError> {
        let (send, recv) = self.inner.accept_bi().await.map_err(map_wt_error)?;
        Ok((SendStream { inner: send }, RecvStream { inner: recv }))
    }

    /// Open a new unidirectional send stream.
    ///
    /// # Errors
    ///
    /// Returns an error if the session closed.
    pub async fn open_uni(&self) -> Result<SendStream, WebTransportError> {
        let send = self.inner.open_uni().await.map_err(map_wt_error)?;
        Ok(SendStream { inner: send })
    }

    /// Accept the next peer-initiated unidirectional receive stream.
    ///
    /// # Errors
    ///
    /// Returns an error if the session closed before another stream arrived.
    pub async fn accept_uni(&self) -> Result<RecvStream, WebTransportError> {
        let recv = self.inner.accept_uni().await.map_err(map_wt_error)?;
        Ok(RecvStream { inner: recv })
    }

    /// Send an unreliable WebTransport datagram.
    ///
    /// # Errors
    ///
    /// Returns [`WebTransportError::DatagramTooLarge`] if `payload` exceeds
    /// [`max_datagram_size`](Self::max_datagram_size), or an error if the
    /// session closed.
    pub async fn send_datagram(&self, payload: Bytes) -> Result<(), WebTransportError> {
        self.inner
            .send_datagram(payload)
            .await
            .map_err(map_wt_error)
    }

    /// Receive the next unreliable WebTransport datagram.
    ///
    /// # Errors
    ///
    /// Returns an error if the session closed.
    pub async fn recv_datagram(&self) -> Result<Bytes, WebTransportError> {
        self.inner.recv_datagram().await.map_err(map_wt_error)
    }

    /// Maximum datagram payload size currently accepted for this session.
    #[must_use]
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.inner.max_datagram_size()
    }

    /// Gracefully close the session with an application error `code` and UTF-8
    /// `reason`.
    pub fn close(&self, code: u32, reason: impl Into<ByteStr>) {
        self.inner.close(code, reason);
    }

    /// Resolves with the session's close information once closed.
    pub async fn closed(&self) -> CloseInfo {
        self.inner.closed().await
    }
}

/// Outbound WebTransport byte stream backed by `http-kit-h3`.
pub struct SendStream {
    inner: http_kit_h3::WtSendStream,
}

impl fmt::Debug for SendStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendStream")
            .field("id", &self.inner.id())
            .finish_non_exhaustive()
    }
}

impl SendStream {
    /// Write a chunk of bytes to the stream.
    ///
    /// # Errors
    ///
    /// Returns an error if the peer stopped reading or the session closed.
    pub async fn write_chunk(&mut self, chunk: Bytes) -> Result<(), WebTransportError> {
        self.inner.write_chunk(chunk).await.map_err(map_wt_error)
    }

    /// Finish the stream cleanly (`FIN`).
    ///
    /// # Errors
    ///
    /// Returns an error if the stream was reset or the session closed.
    pub async fn finish(&mut self) -> Result<(), WebTransportError> {
        self.inner.finish().await.map_err(map_wt_error)
    }

    /// Abort the stream with an application error code (`RESET_STREAM`).
    pub fn reset(&mut self, code: u32) {
        self.inner.reset(code);
    }
}

impl AsyncWrite for SendStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

/// Inbound WebTransport byte stream backed by `http-kit-h3`.
pub struct RecvStream {
    inner: http_kit_h3::WtRecvStream,
}

impl fmt::Debug for RecvStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecvStream")
            .field("id", &self.inner.id())
            .finish_non_exhaustive()
    }
}

impl RecvStream {
    /// Read the next chunk of up to `max_len` bytes, or `Ok(None)` at clean EOF.
    ///
    /// # Errors
    ///
    /// Returns [`WebTransportError::StreamReset`] if the peer reset the stream,
    /// or [`WebTransportError::Closed`] if the session closed.
    pub async fn read_chunk(&mut self, max_len: usize) -> Result<Option<Bytes>, WebTransportError> {
        self.inner.read_chunk(max_len).await.map_err(map_wt_error)
    }

    /// Stop reading from this stream with an application error code
    /// (`STOP_SENDING`).
    pub fn stop(&mut self, code: u32) {
        self.inner.stop(code);
    }
}

impl AsyncRead for RecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

#[allow(clippy::future_not_send)]
async fn resolve_addrs<R: Resolve>(
    resolver: &R,
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>, WebTransportError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let stream = resolver.lookup(host);
    pin_mut!(stream);
    let mut ranked = Vec::new();
    let mut fallback = Vec::new();
    let mut last_err = None;
    while let Some(answer) = stream.next().await {
        match answer {
            Answer::Ranked(Ok(ips)) => ranked.extend(ips),
            Answer::Family(_, Ok(ips)) => fallback.extend(ips),
            Answer::Ranked(Err(e)) | Answer::Family(_, Err(e)) => last_err = Some(e),
        }
    }
    let ips = if ranked.is_empty() { fallback } else { ranked };
    if ips.is_empty() {
        return Err(WebTransportError::ConnectionFailed(last_err.map_or_else(
            || format!("DNS returned no addresses for {host}:{port}"),
            |e| format!("DNS resolution failed: {e}"),
        )));
    }
    Ok(ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

fn map_wt_error(err: WtError) -> WebTransportError {
    match err {
        WtError::Unsupported => WebTransportError::Unsupported,
        WtError::Rejected(status) => WebTransportError::Rejected(status),
        WtError::Closed(info) => WebTransportError::Closed(info),
        WtError::StreamReset(code) => WebTransportError::StreamReset(code),
        WtError::StreamStopped(code) => WebTransportError::StreamStopped(code),
        WtError::DatagramTooLarge { len, max } => WebTransportError::DatagramTooLarge { len, max },
        WtError::Protocol(msg) => WebTransportError::Protocol(msg),
        WtError::Connection(conn_err) => WebTransportError::ConnectionFailed(conn_err.to_string()),
        other => WebTransportError::ConnectionFailed(other.to_string()),
    }
}

/// Adapts the transport's `rustls::ServerCertVerifier` to `http-kit-h3`'s
/// [`Verifier`], matching `backend::native::h3`.
fn h3_verifier(verifier: Arc<dyn ServerCertVerifier>) -> Verifier {
    Verifier::new(move |presented: &Presented<'_>| {
        let Some((leaf, intermediates)) = presented.chain.split_first() else {
            return Err(Rejection::BadCertificate);
        };
        let end_entity = CertificateDer::from(leaf.as_slice());
        let intermediates: Vec<CertificateDer<'_>> = intermediates
            .iter()
            .map(|der| CertificateDer::from(der.as_slice()))
            .collect();
        let server_name =
            ServerName::try_from(presented.server_name).map_err(|_| Rejection::BadCertificate)?;
        verifier
            .verify_server_cert(
                &end_entity,
                &intermediates,
                &server_name,
                presented.ocsp_response,
                UnixTime::now(),
            )
            .map(|_| ())
            .map_err(|err| match err {
                rustls::Error::InvalidCertificate(ref cert) => cert_error_to_rejection(cert),
                _ => Rejection::BadCertificate,
            })
    })
}

const fn cert_error_to_rejection(error: &CertificateError) -> Rejection {
    match error {
        CertificateError::Expired | CertificateError::NotValidYet => Rejection::Expired,
        CertificateError::Revoked => Rejection::Revoked,
        CertificateError::UnknownIssuer => Rejection::UnknownCa,
        _ => Rejection::BadCertificate,
    }
}
