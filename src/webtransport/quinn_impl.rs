//! Native OS WebTransport client over `quinn` + `async-io` (`cfg(wt_quinn)`).
//!
//! Reuses [`Transport::quic_endpoint`] and [`Transport`]'s `rustls` verifier
//! (or [`CertHashVerifier`] when `server_certificate_hashes` is configured),
//! with no `tokio` dependency.

use core::{
    fmt,
    pin::Pin,
    task::{Context, Poll, ready},
};
use std::{
    io,
    sync::{Arc, OnceLock},
    time::Duration,
};

use crate::transport::Spawn;
use async_lock::Mutex;
use bytes::{Buf as _, Bytes, BytesMut};
use futures_channel::{mpsc, oneshot};
use futures_io::{AsyncRead, AsyncWrite};
use futures_util::{
    SinkExt as _, StreamExt as _,
    future::{Either, select},
    pin_mut,
    stream::FuturesUnordered,
};
use http_kit::{
    utils::ByteStr,
    wt::{
        CAPSULE_CLOSE_WEBTRANSPORT_SESSION, Capsule, CloseInfo, CongestionControl,
        HEADER_WT_AVAILABLE_PROTOCOLS, HEADER_WT_PROTOCOL, PROTOCOL_WEBTRANSPORT,
        SETTINGS_ENABLE_CONNECT_PROTOCOL, SETTINGS_ENABLE_WEBTRANSPORT, SETTINGS_H3_DATAGRAM,
        SETTINGS_QPACK_BLOCKED_STREAMS, SETTINGS_QPACK_MAX_TABLE_CAPACITY,
        SETTINGS_WEBTRANSPORT_MAX_SESSIONS, WEBTRANSPORT_BI_STREAM_FRAME_TYPE,
        WEBTRANSPORT_UNI_STREAM_TYPE, WebTransportConfig, WireError, app_error_to_h3,
        decode_capsule, decode_datagram, decode_varint, encode_bi_stream_header, encode_capsule,
        encode_datagram, encode_uni_stream_header, encode_varint, h3_error_to_app,
        quarter_stream_id, varint_len,
    },
};

use super::{WebTransportError, cert_hash::CertHashVerifier, parse_selected_protocol, qpack};
use crate::{
    Error, Transport,
    transport::{route, spawn_thread},
};

const FRAME_DATA: u64 = 0x00;
const FRAME_HEADERS: u64 = 0x01;
const FRAME_SETTINGS: u64 = 0x04;
const UNI_STREAM_CONTROL: u64 = 0x00;
const UNI_STREAM_QPACK_ENCODER: u64 = 0x02;
const UNI_STREAM_QPACK_DECODER: u64 = 0x03;

const QUIC_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const QUIC_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);
const QUIC_STREAM_RECEIVE_WINDOW: quinn::VarInt = quinn::VarInt::from_u32(16 * 1024 * 1024);

/// Establish a WebTransport session through the system [`Transport`] with
/// default options.
///
/// # Errors
///
/// Returns an error if the URI is invalid, TLS/QUIC fails, or the server
/// rejects or does not support WebTransport.
pub async fn connect(uri: impl AsRef<str>) -> Result<WebTransportSession, WebTransportError> {
    connect_with(uri, &Transport::system(), WebTransportConfig::default()).await
}

/// Establish a WebTransport session through `transport` with `config`.
///
/// # Errors
///
/// Returns an error if the URI is invalid, a proxy is configured (QUIC/UDP
/// cannot tunnel through HTTP/1.1 or SOCKS5 TCP proxies), TLS/QUIC fails, or
/// the server rejects or does not support WebTransport.
pub async fn connect_with(
    uri: impl AsRef<str>,
    transport: &Transport,
    config: WebTransportConfig,
) -> Result<WebTransportSession, WebTransportError> {
    let (host, port, authority, path) = parse_connect_target(uri.as_ref(), transport)?;
    let conn = dial_quic(transport, &config, &host, port).await?;
    let (ctrl_send, qpack_enc, qpack_dec) = open_critical_streams(&conn).await?;

    let (settings_tx, settings_rx) = oneshot::channel::<Result<bool, WebTransportError>>();
    let (uni_tx, uni_rx) = mpsc::channel::<(u64, RecvStream)>(64);
    let (bi_tx, bi_rx) = mpsc::channel::<(u64, SendStream, RecvStream)>(64);

    // Spawn peer unidirectional stream acceptor (reads server SETTINGS and WT uni streams).
    {
        let conn_uni = conn.clone();
        spawn_thread(Box::pin(async move {
            drive_uni_accept(conn_uni, settings_tx, uni_tx).await;
        }));
    }

    // Wait for server SETTINGS confirming WebTransport support.
    let wt_supported = settings_rx
        .await
        .unwrap_or(Err(WebTransportError::ConnectionFailed(
            "server closed before sending HTTP/3 SETTINGS".into(),
        )))?;
    if !wt_supported {
        conn.close(0u32.into(), b"webtransport unsupported");
        return Err(WebTransportError::Unsupported);
    }

    let (session_id, connect_send, mut connect_recv) =
        send_extended_connect(&conn, &authority, &path, &config.protocols).await?;

    // Read Extended CONNECT response HEADERS frame.
    let mut connect_buf = BytesMut::new();
    let (status, resp_headers) = read_response_headers(&mut connect_recv, &mut connect_buf).await?;
    if !status.is_success() {
        conn.close(0u32.into(), b"webtransport rejected");
        return Err(WebTransportError::Rejected(status));
    }
    let protocol = resp_headers
        .get(HEADER_WT_PROTOCOL)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_selected_protocol);

    // Spawn peer bidirectional stream acceptor.
    {
        let conn_bi = conn.clone();
        spawn_thread(Box::pin(async move {
            drive_bi_accept(conn_bi, bi_tx).await;
        }));
    }

    let closed_info = Arc::new(OnceLock::<CloseInfo>::new());
    let (closed_tx, closed_rx) = oneshot::channel::<()>();

    // Spawn CONNECT capsule monitor (keeps critical uni streams alive for session lifetime).
    {
        let conn_cap = conn.clone();
        let closed_info_cap = Arc::clone(&closed_info);
        spawn_thread(Box::pin(async move {
            let _keep_alive = (ctrl_send, qpack_enc, qpack_dec);
            let info = drive_connect_capsules(connect_recv, connect_buf).await;
            let _ = closed_info_cap.set(info);
            let _ = closed_tx.send(());
            conn_cap.close(0u32.into(), b"webtransport closed");
        }));
    }

    let inner = Arc::new(SessionInner {
        conn,
        session_id,
        protocol,
        connect_send: Mutex::new(Some(connect_send)),
        bi_rx: Mutex::new(bi_rx),
        uni_rx: Mutex::new(uni_rx),
        closed_info,
        closed_rx: futures_util::FutureExt::shared(closed_rx),
    });
    Ok(WebTransportSession { inner })
}

fn parse_connect_target(
    uri: &str,
    transport: &Transport,
) -> Result<(String, u16, String, String), WebTransportError> {
    let parsed: http::Uri = uri.parse()?;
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
    let authority = parsed
        .authority()
        .map_or_else(|| format!("{host}:{port}"), |a| a.as_str().to_owned());
    let path = parsed
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_owned();

    // Fail fast if a proxy rule applies to this target rather than silently bypassing it.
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

    Ok((host, port, authority, path))
}

/// RFC 8305 §5 Connection Attempt Delay before starting the next address.
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

/// Interleaves IPv6 and IPv4 addresses (RFC 8305 §4) so a single unreachable
/// address family does not delay reaching the other.
fn interleave_addrs(addrs: Vec<std::net::SocketAddr>) -> Vec<std::net::SocketAddr> {
    let mut v6 = std::collections::VecDeque::new();
    let mut v4 = std::collections::VecDeque::new();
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

async fn dial_quic(
    transport: &Transport,
    config: &WebTransportConfig,
    host: &str,
    port: u16,
) -> Result<quinn::Connection, WebTransportError> {
    let quic_config = build_quinn_config(transport, config)?;
    let addrs = async_net::resolve((host, port))
        .await
        .map_err(|e| WebTransportError::ConnectionFailed(format!("DNS resolution failed: {e}")))?;
    if addrs.is_empty() {
        return Err(WebTransportError::ConnectionFailed(format!(
            "DNS returned no addresses for {host}:{port}"
        )));
    }
    let spawn_thread: Spawn = Arc::new(spawn_thread);
    let endpoint = transport
        .quic_endpoint(&spawn_thread)
        .map_err(|e| WebTransportError::Transport(Box::new(e)))?;

    let mut remaining = interleave_addrs(addrs).into_iter();
    let mut pending = FuturesUnordered::new();
    let mut last_err = None;

    let start_next = |addr: std::net::SocketAddr| {
        let ep = endpoint.clone();
        let cfg = quic_config.clone();
        let sni = host.to_owned();
        async move {
            let connecting = ep
                .connect_with(cfg, addr, &sni)
                .map_err(|e| (false, e.to_string()))?;
            connecting.await.map_err(|e| {
                // RFC 9001 §4.8: QUIC CRYPTO_ERROR covers 0x0100..=0x01ff (TLS alerts).
                let fatal_tls = matches!(
                    e,
                    quinn::ConnectionError::TransportError(ref te)
                        if (0x0100..=0x01ff).contains(&u64::from(te.code))
                );
                (fatal_tls, e.to_string())
            })
        }
    };

    if let Some(first) = remaining.next() {
        pending.push(start_next(first));
    }

    while !pending.is_empty() {
        if let Some(next_addr) = remaining.next() {
            let delay = async_io::Timer::after(HAPPY_EYEBALLS_DELAY);
            let next_done = pending.next();
            pin_mut!(delay, next_done);
            match select(next_done, delay).await {
                Either::Left((Some(Ok(conn)), _)) => return Ok(conn),
                Either::Left((Some(Err((true, err))), _)) => {
                    return Err(WebTransportError::ConnectionFailed(err));
                }
                Either::Left((Some(Err((false, err))), _)) => {
                    last_err = Some(err);
                    pending.push(start_next(next_addr));
                }
                Either::Left((None, _)) | Either::Right((_, _)) => {
                    pending.push(start_next(next_addr));
                }
            }
        } else {
            match pending.next().await {
                Some(Ok(conn)) => return Ok(conn),
                Some(Err((true, err))) => return Err(WebTransportError::ConnectionFailed(err)),
                Some(Err((false, err))) => last_err = Some(err),
                None => break,
            }
        }
    }

    Err(WebTransportError::ConnectionFailed(
        last_err.unwrap_or_else(|| "QUIC connect failed".to_owned()),
    ))
}

async fn open_critical_streams(
    conn: &quinn::Connection,
) -> Result<(quinn::SendStream, quinn::SendStream, quinn::SendStream), WebTransportError> {
    let mut ctrl_send = conn
        .open_uni()
        .await
        .map_err(|e| WebTransportError::ConnectionFailed(e.to_string()))?;
    let mut ctrl_buf = BytesMut::with_capacity(64);
    encode_varint(UNI_STREAM_CONTROL, &mut ctrl_buf)
        .map_err(|e| WebTransportError::Protocol(e.to_string()))?;
    let mut settings_payload = BytesMut::with_capacity(48);
    for (id, value) in [
        (SETTINGS_QPACK_MAX_TABLE_CAPACITY, 0u64),
        (SETTINGS_QPACK_BLOCKED_STREAMS, 0),
        (SETTINGS_ENABLE_CONNECT_PROTOCOL, 1),
        (SETTINGS_H3_DATAGRAM, 1),
        (SETTINGS_ENABLE_WEBTRANSPORT, 1),
        (SETTINGS_WEBTRANSPORT_MAX_SESSIONS, 1),
    ] {
        encode_varint(id, &mut settings_payload)
            .map_err(|e| WebTransportError::Protocol(e.to_string()))?;
        encode_varint(value, &mut settings_payload)
            .map_err(|e| WebTransportError::Protocol(e.to_string()))?;
    }
    encode_varint(FRAME_SETTINGS, &mut ctrl_buf)
        .map_err(|e| WebTransportError::Protocol(e.to_string()))?;
    let settings_len = u64::try_from(settings_payload.len())
        .map_err(|_| WebTransportError::Protocol("SETTINGS frame too large".into()))?;
    encode_varint(settings_len, &mut ctrl_buf)
        .map_err(|e| WebTransportError::Protocol(e.to_string()))?;
    ctrl_buf.extend_from_slice(&settings_payload);
    ctrl_send
        .write_all(&ctrl_buf)
        .await
        .map_err(|e| WebTransportError::ConnectionFailed(e.to_string()))?;

    let qpack_enc = open_uni_with_type(conn, UNI_STREAM_QPACK_ENCODER).await?;
    let qpack_dec = open_uni_with_type(conn, UNI_STREAM_QPACK_DECODER).await?;
    Ok((ctrl_send, qpack_enc, qpack_dec))
}

async fn open_uni_with_type(
    conn: &quinn::Connection,
    stream_type: u64,
) -> Result<quinn::SendStream, WebTransportError> {
    let mut stream = conn
        .open_uni()
        .await
        .map_err(|e| WebTransportError::ConnectionFailed(e.to_string()))?;
    let mut buf = BytesMut::with_capacity(8);
    encode_varint(stream_type, &mut buf).map_err(|e| WebTransportError::Protocol(e.to_string()))?;
    stream
        .write_all(&buf)
        .await
        .map_err(|e| WebTransportError::ConnectionFailed(e.to_string()))?;
    Ok(stream)
}

async fn send_extended_connect(
    conn: &quinn::Connection,
    authority: &str,
    path: &str,
    protocols: &[ByteStr],
) -> Result<(u64, quinn::SendStream, quinn::RecvStream), WebTransportError> {
    let (mut connect_send, connect_recv) = conn
        .open_bi()
        .await
        .map_err(|e| WebTransportError::ConnectionFailed(e.to_string()))?;
    let session_id: u64 = connect_send.id().into();

    let protocols_header = if protocols.is_empty() {
        None
    } else {
        Some(
            protocols
                .iter()
                .map(|p| format!("\"{p}\""))
                .collect::<Vec<_>>()
                .join(", "),
        )
    };
    let mut header_pairs: Vec<(&[u8], &[u8])> = vec![
        (b":method", b"CONNECT"),
        (b":protocol", PROTOCOL_WEBTRANSPORT.as_bytes()),
        (b":scheme", b"https"),
        (b":authority", authority.as_bytes()),
        (b":path", path.as_bytes()),
    ];
    if let Some(protos) = protocols_header.as_deref() {
        header_pairs.push((HEADER_WT_AVAILABLE_PROTOCOLS.as_bytes(), protos.as_bytes()));
    }
    let qpack_block = qpack::encode_headers(&header_pairs);
    let mut headers_frame = BytesMut::with_capacity(16 + qpack_block.len());
    encode_varint(FRAME_HEADERS, &mut headers_frame)
        .map_err(|e| WebTransportError::Protocol(e.to_string()))?;
    let block_len = u64::try_from(qpack_block.len())
        .map_err(|_| WebTransportError::Protocol("HEADERS frame too large".into()))?;
    encode_varint(block_len, &mut headers_frame)
        .map_err(|e| WebTransportError::Protocol(e.to_string()))?;
    headers_frame.extend_from_slice(&qpack_block);
    connect_send
        .write_all(&headers_frame)
        .await
        .map_err(|e| WebTransportError::ConnectionFailed(e.to_string()))?;

    Ok((session_id, connect_send, connect_recv))
}

struct SessionInner {
    conn: quinn::Connection,
    session_id: u64,
    protocol: Option<String>,
    connect_send: Mutex<Option<quinn::SendStream>>,
    bi_rx: Mutex<mpsc::Receiver<(u64, SendStream, RecvStream)>>,
    uni_rx: Mutex<mpsc::Receiver<(u64, RecvStream)>>,
    closed_info: Arc<OnceLock<CloseInfo>>,
    closed_rx: futures_util::future::Shared<oneshot::Receiver<()>>,
}

/// A live native WebTransport session over QUIC (`quinn`).
#[derive(Clone)]
pub struct WebTransportSession {
    inner: Arc<SessionInner>,
}

impl fmt::Debug for WebTransportSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebTransportSession")
            .field("session_id", &self.inner.session_id)
            .field("protocol", &self.inner.protocol)
            .finish_non_exhaustive()
    }
}

impl WebTransportSession {
    /// Negotiated application subprotocol from `wt-protocol`, if any.
    #[must_use]
    pub fn protocol(&self) -> Option<&str> {
        self.inner.protocol.as_deref()
    }
    /// Open a new bidirectional WebTransport stream.
    ///
    /// # Errors
    ///
    /// Returns an error if the session or QUIC connection closed.
    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream), WebTransportError> {
        let (mut send, recv) = self
            .inner
            .conn
            .open_bi()
            .await
            .map_err(|_| self.closed_error())?;
        let mut prefix = BytesMut::with_capacity(16);
        encode_bi_stream_header(self.inner.session_id, &mut prefix)
            .map_err(|e| WebTransportError::Protocol(e.to_string()))?;
        send.write_all(&prefix)
            .await
            .map_err(|e| map_quinn_write_error(&e))?;
        Ok((SendStream::new(send), RecvStream::new(recv, Bytes::new())))
    }

    /// Accept the next server-initiated bidirectional WebTransport stream.
    ///
    /// # Errors
    ///
    /// Returns [`WebTransportError::Closed`] once the session ends.
    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream), WebTransportError> {
        loop {
            let item = {
                let mut rx = self.inner.bi_rx.lock().await;
                rx.next().await
            };
            let (sid, send, recv) = item.ok_or_else(|| self.closed_error())?;
            if sid == self.inner.session_id {
                return Ok((send, recv));
            }
        }
    }

    /// Open a new unidirectional WebTransport send stream.
    ///
    /// # Errors
    ///
    /// Returns an error if the session or QUIC connection closed.
    pub async fn open_uni(&self) -> Result<SendStream, WebTransportError> {
        let mut send = self
            .inner
            .conn
            .open_uni()
            .await
            .map_err(|_| self.closed_error())?;
        let mut prefix = BytesMut::with_capacity(16);
        encode_uni_stream_header(self.inner.session_id, &mut prefix)
            .map_err(|e| WebTransportError::Protocol(e.to_string()))?;
        send.write_all(&prefix)
            .await
            .map_err(|e| map_quinn_write_error(&e))?;
        Ok(SendStream::new(send))
    }

    /// Accept the next server-initiated unidirectional WebTransport receive stream.
    ///
    /// # Errors
    ///
    /// Returns [`WebTransportError::Closed`] once the session ends.
    pub async fn accept_uni(&self) -> Result<RecvStream, WebTransportError> {
        loop {
            let item = {
                let mut rx = self.inner.uni_rx.lock().await;
                rx.next().await
            };
            let (sid, recv) = item.ok_or_else(|| self.closed_error())?;
            if sid == self.inner.session_id {
                return Ok(recv);
            }
        }
    }

    /// Send an unreliable WebTransport datagram.
    ///
    /// # Errors
    ///
    /// Returns [`WebTransportError::DatagramTooLarge`] if `payload` exceeds
    /// [`max_datagram_size`](Self::max_datagram_size), or an error if the
    /// session closed.
    #[allow(clippy::needless_pass_by_value)] // Match cross-platform `Bytes` signature.
    pub fn send_datagram(
        &self,
        payload: Bytes,
    ) -> impl core::future::Future<Output = Result<(), WebTransportError>> + Send + '_ {
        core::future::ready(self.send_datagram_inner(&payload))
    }

    fn send_datagram_inner(&self, payload: &[u8]) -> Result<(), WebTransportError> {
        let Some(max) = self.max_datagram_size() else {
            return Err(WebTransportError::Unsupported);
        };
        if payload.len() > max {
            return Err(WebTransportError::DatagramTooLarge {
                len: payload.len(),
                max,
            });
        }
        let framed = encode_datagram(self.inner.session_id, payload)
            .map_err(|e| WebTransportError::Protocol(e.to_string()))?;
        self.inner.conn.send_datagram(framed).map_err(|e| match e {
            quinn::SendDatagramError::TooLarge => WebTransportError::DatagramTooLarge {
                len: payload.len(),
                max,
            },
            quinn::SendDatagramError::UnsupportedByPeer | quinn::SendDatagramError::Disabled => {
                WebTransportError::Unsupported
            }
            quinn::SendDatagramError::ConnectionLost(_) => self.closed_error(),
        })
    }

    /// Receive the next unreliable WebTransport datagram.
    ///
    /// # Errors
    ///
    /// Returns [`WebTransportError::Closed`] once the session ends.
    pub async fn recv_datagram(&self) -> Result<Bytes, WebTransportError> {
        loop {
            let raw = self
                .inner
                .conn
                .read_datagram()
                .await
                .map_err(|_| self.closed_error())?;
            if let Ok((sid, payload)) = decode_datagram(raw)
                && sid == self.inner.session_id
            {
                return Ok(payload);
            }
        }
    }

    /// Maximum application payload size for a single datagram.
    #[must_use]
    pub fn max_datagram_size(&self) -> Option<usize> {
        let raw = self.inner.conn.max_datagram_size()?;
        let qsid = quarter_stream_id(self.inner.session_id).ok()?;
        let overhead = varint_len(qsid).ok()?;
        let max = raw.saturating_sub(overhead);
        (max > 0).then_some(max)
    }

    /// Gracefully close the session with `code` and `reason`
    /// (`CLOSE_WEBTRANSPORT_SESSION`).
    pub fn close(&self, code: u32, reason: impl Into<ByteStr>) {
        let info = CloseInfo::new(code, reason);
        let _ = self.inner.closed_info.set(info.clone());
        let inner = Arc::clone(&self.inner);
        spawn_thread(Box::pin(async move {
            let mut guard = inner.connect_send.lock().await;
            if let Some(mut send) = guard.take() {
                let mut capsule = BytesMut::new();
                if encode_capsule(&Capsule::CloseSession(info), &mut capsule).is_ok() {
                    let mut frame = BytesMut::with_capacity(16 + capsule.len());
                    if encode_varint(FRAME_DATA, &mut frame).is_ok()
                        && u64::try_from(capsule.len())
                            .ok()
                            .and_then(|len| encode_varint(len, &mut frame).ok())
                            .is_some()
                    {
                        frame.extend_from_slice(&capsule);
                        let _ = send.write_all(&frame).await;
                    }
                }
                let _ = send.finish();
            }
        }));
    }

    /// Resolves with [`CloseInfo`] once the session closes.
    pub async fn closed(&self) -> CloseInfo {
        let _ = self.inner.closed_rx.clone().await;
        self.inner.closed_info.get().cloned().unwrap_or_default()
    }

    fn closed_error(&self) -> WebTransportError {
        WebTransportError::Closed(self.inner.closed_info.get().cloned().unwrap_or_default())
    }
}

/// Sending half of a native WebTransport stream.
pub struct SendStream {
    inner: quinn::SendStream,
}

impl fmt::Debug for SendStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendStream")
            .field("id", &self.inner.id())
            .finish_non_exhaustive()
    }
}

impl SendStream {
    const fn new(inner: quinn::SendStream) -> Self {
        Self { inner }
    }

    /// Write a chunk of bytes to the stream.
    ///
    /// # Errors
    ///
    /// Returns [`WebTransportError::StreamStopped`] or a connection error.
    pub async fn write_chunk(&mut self, chunk: Bytes) -> Result<(), WebTransportError> {
        self.inner
            .write_chunk(chunk)
            .await
            .map_err(|e| map_quinn_write_error(&e))
    }

    /// Cleanly finish the send half (`FIN`).
    ///
    /// # Errors
    ///
    /// Returns an error if the stream was already closed or stopped.
    pub async fn finish(&mut self) -> Result<(), WebTransportError> {
        self.inner
            .finish()
            .map_err(|_| WebTransportError::Closed(CloseInfo::clean()))?;
        let _ = self.inner.stopped().await;
        Ok(())
    }

    /// Abruptly reset the send half with WebTransport application error `code`.
    pub fn reset(&mut self, code: u32) {
        if let Ok(varint) = quinn::VarInt::from_u64(app_error_to_h3(code)) {
            let _ = self.inner.reset(varint);
        }
    }
}

impl AsyncWrite for SendStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match ready!(Pin::new(&mut self.inner).poll_write(cx, buf)) {
            Ok(n) => Poll::Ready(Ok(n)),
            Err(err) => Poll::Ready(Err(io::Error::other(map_quinn_write_error(&err)))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.inner.finish();
        Poll::Ready(Ok(()))
    }
}

/// Receiving half of a native WebTransport stream.
pub struct RecvStream {
    inner: quinn::RecvStream,
    buffered: Bytes,
}

impl fmt::Debug for RecvStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecvStream")
            .field("id", &self.inner.id())
            .finish_non_exhaustive()
    }
}

impl RecvStream {
    const fn new(inner: quinn::RecvStream, buffered: Bytes) -> Self {
        Self { inner, buffered }
    }

    /// Read up to `max_len` bytes, returning `Ok(None)` on clean `FIN`.
    ///
    /// # Errors
    ///
    /// Returns [`WebTransportError::StreamReset`] or a connection error.
    pub async fn read_chunk(&mut self, max_len: usize) -> Result<Option<Bytes>, WebTransportError> {
        if !self.buffered.is_empty() {
            let take = max_len.min(self.buffered.len());
            return Ok(Some(self.buffered.split_to(take)));
        }
        match self
            .inner
            .read_chunk(max_len, true)
            .await
            .map_err(|e| map_quinn_read_error(&e))?
        {
            Some(chunk) => Ok(Some(chunk.bytes)),
            None => Ok(None),
        }
    }

    /// Send `STOP_SENDING` with WebTransport application error `code`.
    pub fn stop(&mut self, code: u32) {
        if let Ok(varint) = quinn::VarInt::from_u64(app_error_to_h3(code)) {
            let _ = self.inner.stop(varint);
        }
    }
}

impl AsyncRead for RecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if !this.buffered.is_empty() {
            let take = buf.len().min(this.buffered.len());
            let head = this.buffered.split_to(take);
            buf[..take].copy_from_slice(&head);
            return Poll::Ready(Ok(take));
        }
        match ready!(this.inner.poll_read(cx, buf)) {
            Ok(n) => Poll::Ready(Ok(n)),
            Err(err) => Poll::Ready(Err(io::Error::other(err))),
        }
    }
}

fn build_quinn_config(
    transport: &Transport,
    config: &WebTransportConfig,
) -> Result<quinn::ClientConfig, WebTransportError> {
    let mut tls = if config.server_certificate_hashes.is_empty() {
        (**transport.tls().client_config()).clone()
    } else {
        let provider = rustls::crypto::CryptoProvider::get_default()
            .cloned()
            .unwrap_or_else(|| {
                #[allow(deprecated)]
                Arc::new(rustls::crypto::ring::default_provider())
            });
        let verifier = Arc::new(CertHashVerifier::new(
            config.server_certificate_hashes.clone(),
            Arc::clone(&provider),
        ));
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| WebTransportError::ConnectionFailed(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    };
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| WebTransportError::ConnectionFailed(e.to_string()))?;

    let mut quic_transport = quinn::TransportConfig::default();
    let idle_timeout = quinn::IdleTimeout::try_from(QUIC_MAX_IDLE_TIMEOUT)
        .map_err(|e| WebTransportError::ConnectionFailed(e.to_string()))?;
    quic_transport
        .max_idle_timeout(Some(idle_timeout))
        .keep_alive_interval(Some(QUIC_KEEP_ALIVE_INTERVAL))
        .stream_receive_window(QUIC_STREAM_RECEIVE_WINDOW)
        .datagram_receive_buffer_size(Some(64 * 1024));
    match config.congestion_control {
        CongestionControl::Default | CongestionControl::Throughput => {}
        CongestionControl::LowLatency => {
            quic_transport
                .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
    }
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_tls));
    client_cfg.transport_config(Arc::new(quic_transport));
    Ok(client_cfg)
}

async fn read_varint_from_stream(
    recv: &mut quinn::RecvStream,
    buf: &mut BytesMut,
) -> Result<Option<u64>, WebTransportError> {
    loop {
        match decode_varint(buf) {
            Ok((val, n)) => {
                buf.advance(n);
                return Ok(Some(val));
            }
            Err(WireError::UnexpectedEof) => {
                let mut byte = [0u8; 1];
                match recv
                    .read(&mut byte)
                    .await
                    .map_err(|e| map_quinn_read_error(&e))?
                {
                    Some(0) | None => {
                        if buf.is_empty() {
                            return Ok(None);
                        }
                        return Err(WebTransportError::Protocol("truncated varint".into()));
                    }
                    Some(n) => buf.extend_from_slice(&byte[..n]),
                }
            }
            Err(e) => return Err(WebTransportError::Protocol(e.to_string())),
        }
    }
}

async fn read_exact_from_stream(
    recv: &mut quinn::RecvStream,
    buf: &mut BytesMut,
    len: usize,
) -> Result<Bytes, WebTransportError> {
    while buf.len() < len {
        let need = len - buf.len();
        let mut chunk = vec![0u8; need.min(16 * 1024)];
        match recv
            .read(&mut chunk)
            .await
            .map_err(|e| map_quinn_read_error(&e))?
        {
            Some(0) | None => {
                return Err(WebTransportError::Protocol(
                    "unexpected EOF in frame".into(),
                ));
            }
            Some(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    Ok(buf.split_to(len).freeze())
}

async fn read_response_headers(
    recv: &mut quinn::RecvStream,
    buf: &mut BytesMut,
) -> Result<(http::StatusCode, http::HeaderMap), WebTransportError> {
    loop {
        let Some(frame_type) = read_varint_from_stream(recv, buf).await? else {
            return Err(WebTransportError::ConnectionFailed(
                "server closed Extended CONNECT stream before responding".into(),
            ));
        };
        let Some(frame_len) = read_varint_from_stream(recv, buf).await? else {
            return Err(WebTransportError::Protocol("truncated frame length".into()));
        };
        let len = usize::try_from(frame_len)
            .map_err(|_| WebTransportError::Protocol("frame too large".into()))?;
        let payload = read_exact_from_stream(recv, buf, len).await?;
        if frame_type == FRAME_HEADERS {
            return qpack::decode_response_headers(&payload);
        }
    }
}

async fn drive_uni_accept(
    conn: quinn::Connection,
    settings_tx: oneshot::Sender<Result<bool, WebTransportError>>,
    mut uni_tx: mpsc::Sender<(u64, RecvStream)>,
) {
    let mut settings_tx = Some(settings_tx);
    while let Ok(mut recv) = conn.accept_uni().await {
        let mut buf = BytesMut::new();
        let Ok(Some(stream_type)) = read_varint_from_stream(&mut recv, &mut buf).await else {
            continue;
        };
        match stream_type {
            UNI_STREAM_CONTROL => {
                let tx = settings_tx.take();
                spawn_thread(Box::pin(async move {
                    let result = read_peer_settings(&mut recv, &mut buf).await;
                    if let Some(tx) = tx {
                        let _ = tx.send(result);
                    }
                    // Keep draining control stream so peer doesn't get STOP_SENDING.
                    let mut sink = [0u8; 256];
                    while let Ok(Some(_)) = recv.read(&mut sink).await {}
                }));
            }
            UNI_STREAM_QPACK_ENCODER | UNI_STREAM_QPACK_DECODER => {
                spawn_thread(Box::pin(async move {
                    let mut sink = [0u8; 256];
                    while let Ok(Some(_)) = recv.read(&mut sink).await {}
                }));
            }
            WEBTRANSPORT_UNI_STREAM_TYPE => {
                if let Ok(Some(session_id)) = read_varint_from_stream(&mut recv, &mut buf).await {
                    let _ = uni_tx
                        .send((session_id, RecvStream::new(recv, buf.freeze())))
                        .await;
                }
            }
            _ => {}
        }
    }
}

async fn read_peer_settings(
    recv: &mut quinn::RecvStream,
    buf: &mut BytesMut,
) -> Result<bool, WebTransportError> {
    let Some(frame_type) = read_varint_from_stream(recv, buf).await? else {
        return Err(WebTransportError::Protocol("control stream closed".into()));
    };
    if frame_type != FRAME_SETTINGS {
        return Err(WebTransportError::Protocol(
            "expected SETTINGS frame on server control stream".into(),
        ));
    }
    let Some(frame_len) = read_varint_from_stream(recv, buf).await? else {
        return Err(WebTransportError::Protocol("truncated SETTINGS len".into()));
    };
    let len = usize::try_from(frame_len)
        .map_err(|_| WebTransportError::Protocol("SETTINGS frame too large".into()))?;
    let payload = read_exact_from_stream(recv, buf, len).await?;

    let mut cursor: &[u8] = &payload;
    let mut connect_proto = false;
    let mut h3_dgram = false;
    let mut wt_enabled = false;
    while !cursor.is_empty() {
        let (id, n1) =
            decode_varint(cursor).map_err(|e| WebTransportError::Protocol(e.to_string()))?;
        cursor = &cursor[n1..];
        let (val, n2) =
            decode_varint(cursor).map_err(|e| WebTransportError::Protocol(e.to_string()))?;
        cursor = &cursor[n2..];
        match id {
            SETTINGS_ENABLE_CONNECT_PROTOCOL => connect_proto = val == 1,
            SETTINGS_H3_DATAGRAM => h3_dgram = val == 1,
            SETTINGS_ENABLE_WEBTRANSPORT if val == 1 => wt_enabled = true,
            SETTINGS_WEBTRANSPORT_MAX_SESSIONS if val > 0 => wt_enabled = true,
            _ => {}
        }
    }
    Ok(connect_proto && h3_dgram && wt_enabled)
}

async fn drive_bi_accept(
    conn: quinn::Connection,
    mut bi_tx: mpsc::Sender<(u64, SendStream, RecvStream)>,
) {
    while let Ok((send, mut recv)) = conn.accept_bi().await {
        let mut buf = BytesMut::new();
        let Ok(Some(frame_type)) = read_varint_from_stream(&mut recv, &mut buf).await else {
            continue;
        };
        if frame_type != WEBTRANSPORT_BI_STREAM_FRAME_TYPE {
            continue;
        }
        if let Ok(Some(session_id)) = read_varint_from_stream(&mut recv, &mut buf).await {
            let _ = bi_tx
                .send((
                    session_id,
                    SendStream::new(send),
                    RecvStream::new(recv, buf.freeze()),
                ))
                .await;
        }
    }
}

async fn drive_connect_capsules(mut recv: quinn::RecvStream, mut frame_buf: BytesMut) -> CloseInfo {
    let mut capsule_buf = BytesMut::new();
    loop {
        let Ok(Some(frame_type)) = read_varint_from_stream(&mut recv, &mut frame_buf).await else {
            return CloseInfo::clean();
        };
        let Ok(Some(frame_len)) = read_varint_from_stream(&mut recv, &mut frame_buf).await else {
            return CloseInfo::clean();
        };
        let Ok(len) = usize::try_from(frame_len) else {
            return CloseInfo::clean();
        };
        let Ok(payload) = read_exact_from_stream(&mut recv, &mut frame_buf, len).await else {
            return CloseInfo::clean();
        };
        if frame_type != FRAME_DATA {
            continue;
        }
        capsule_buf.extend_from_slice(&payload);
        while !capsule_buf.is_empty() {
            match decode_capsule(&capsule_buf) {
                Ok((Capsule::CloseSession(info), consumed)) => {
                    capsule_buf.advance(consumed);
                    return info;
                }
                Ok((Capsule::DrainSession | Capsule::Unknown { .. }, consumed)) => {
                    capsule_buf.advance(consumed);
                }
                Err(WireError::UnexpectedEof) => break,
                Err(_) => return CloseInfo::new(0, "malformed WebTransport capsule"),
            }
        }
        let _ = CAPSULE_CLOSE_WEBTRANSPORT_SESSION;
    }
}

fn map_quinn_write_error(err: &quinn::WriteError) -> WebTransportError {
    match err {
        quinn::WriteError::Stopped(varint) => {
            WebTransportError::StreamStopped(h3_error_to_app(varint.into_inner()).unwrap_or(0))
        }
        quinn::WriteError::ConnectionLost(_) | quinn::WriteError::ClosedStream => {
            WebTransportError::Closed(CloseInfo::clean())
        }
        quinn::WriteError::ZeroRttRejected => {
            WebTransportError::ConnectionFailed("0-RTT rejected".into())
        }
    }
}

fn map_quinn_read_error(err: &quinn::ReadError) -> WebTransportError {
    match err {
        quinn::ReadError::Reset(varint) => {
            WebTransportError::StreamReset(h3_error_to_app(varint.into_inner()).unwrap_or(0))
        }
        quinn::ReadError::ConnectionLost(_) | quinn::ReadError::ClosedStream => {
            WebTransportError::Closed(CloseInfo::clean())
        }
        quinn::ReadError::IllegalOrderedRead | quinn::ReadError::ZeroRttRejected => {
            WebTransportError::ConnectionFailed(err.to_string())
        }
    }
}
