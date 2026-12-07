//! The runtime-neutral backend: HTTP/1.1 through `http-kit-h1`, HTTP/2
//! through `http-kit-h2` (`native-http2`), and HTTP/3 through `http-kit-h3`
//! (`native-http3`), over `http-kit-io`'s owned-buffer sockets, with TLS
//! through `http-kit-tls`.
//!
//! Connections live in a per-thread pool ([`pool`]) on whichever runtime
//! drives it: the caller's own thread, for a thread-per-core server, or a
//! driver thread the backend starts on compio or tokio for callers on no
//! runtime. The backend itself is only a handle to that pool, so it is
//! `Send` and `Sync` and its request futures are `Send`, like every other
//! backend's.
//!
//! Every transport feature runs on the same code as the hyper backend's:
//! the proxy route (an HTTPS proxy's tunnel carrying the origin's TLS
//! inside its own), unix domain sockets, happy eyeballs, SOCKS5, the TLS
//! verifier (platform verification, extra roots and OneCRL, for HTTP/3 as
//! for TCP), and the HTTP/3 discovery policy with its QUIC/TCP race.

// The pool's futures run on the pool's thread: `http-kit-io` sockets are
// deliberately not `Send`, and nothing below crosses a thread but the
// `Send` handles a request holds.
#[expect(clippy::future_not_send)]
mod connect;
#[cfg(native_h3)]
#[expect(clippy::future_not_send)]
mod h3;
// Triggered on stable clippy; nightly clippy no longer flags `pool` on wasm32-wasip3.
#[allow(clippy::future_not_send)]
mod pool;
#[cfg(native_driver)]
mod runtime;
// A switched stream and the futures that claim it stay on the connection's
// thread, so they are deliberately not `Send`.
#[expect(clippy::future_not_send)]
mod upgrade;

use std::{
    fmt,
    pin::Pin,
    task::{Context, Poll},
};

use executor_core::{LocalExecutor, Task as _};
use futures_util::Stream;
use http::uri::Scheme;
use http_kit::{
    Body, BodyError, BodyFrame, Deadlines, Endpoint, FrameSource, Method, PipeOffer, Request,
    Response,
};

use connect::H1Send;
pub use connect::{NativeIo, NativeResolve, QuicBind, UnixDial};
use pool::{Command, Grant, Want};
pub use pool::{PoolClock, PoolHandle, PoolSleep};
#[cfg(feature = "native-compio")]
pub use runtime::Compio;
#[cfg(native_driver)]
pub use runtime::Driver;
#[cfg(feature = "native-tokio")]
pub use runtime::Tokio;
pub use upgrade::{Switched, Upgrade};

use super::shared::{received, replayable_request, request_origin, shape_h1_request, take_request};
use crate::client::DedicatedConnection;
use crate::{
    Cause, Client, Error, ExchangeFailure, TimedOut, Timeouts, Transport,
    clock::Clocked,
    transport::route::{Origin, Via},
};

/// HTTP client backend on `http-kit-io`, runtime-neutral.
///
/// Requests go to a connection pool that lives on one thread:
///
/// - [`NativeBackend::on_current_thread`] starts the pool on the calling
///   thread's runtime. A thread-per-core application builds one backend per
///   thread this way, and each thread keeps its own connections.
/// - [`NativeBackend::new`] (and `Default`) uses a pool on a driver thread
///   of its own, one per [`Transport`] and runtime, for callers that are
///   not on a runtime at all.
///
/// Clones share their pool.
#[derive(Clone)]
pub struct NativeBackend {
    transport: Transport,
    pool: PoolHandle,
}

impl fmt::Debug for NativeBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeBackend")
            .field("transport", &self.transport)
            .finish_non_exhaustive()
    }
}

impl NativeBackend {
    /// A backend whose pool runs on the current thread: `io` is the
    /// thread's `http-kit-io` implementation, `resolver` resolves the names
    /// it dials ([`Getaddrinfo`](crate::dns::Getaddrinfo) on a host with a
    /// system resolver) and `executor` is the thread's local executor, which
    /// runs the pool until every clone of the backend is dropped.
    ///
    /// Must be called on a thread where `io`'s runtime is running.
    pub fn on_current_thread<I, R, E>(
        transport: Transport,
        io: I,
        resolver: R,
        executor: &E,
    ) -> Self
    where
        I: NativeIo,
        R: NativeResolve,
        E: LocalExecutor,
    {
        let (pool, receiver) = PoolHandle::channel();
        executor
            .spawn_local(pool::run(io, resolver, transport.downgrade(), receiver))
            .detach();
        Self { transport, pool }
    }

    /// A backend over `transport` whose pool runs on a driver thread with
    /// runtime `D`, started by the first such backend over this transport
    /// and shared by every later one.
    ///
    /// # Panics
    ///
    /// Panics when the driver thread or its runtime cannot be started.
    #[cfg(native_driver)]
    #[must_use]
    pub fn with_driver<D: Driver>(transport: Transport) -> Self {
        let pool = D::pool(&transport).clone();
        Self { transport, pool }
    }

    /// A backend over `transport` on the default driver runtime: compio
    /// when `native-compio` is enabled, tokio otherwise.
    ///
    /// # Panics
    ///
    /// Panics when the driver thread or its runtime cannot be started.
    #[cfg(native_driver)]
    #[must_use]
    pub fn new(transport: Transport) -> Self {
        Self::with_driver::<runtime::DefaultDriver>(transport)
    }

    /// Whether a request to `origin` may go over HTTP/3: only to a direct
    /// TLS origin, since QUIC bypasses proxies and unix sockets.
    #[cfg(native_h3)]
    fn h3_use(&self, origin: &Origin) -> Result<pool::H3Use, Error> {
        use crate::transport::route::{Protocols, proxied};
        #[cfg(unix_socket)]
        if self.transport.unix_socket().is_some() {
            return Ok(pool::H3Use::Blocked);
        }
        let direct = !proxied(
            self.transport.proxy(),
            crate::transport::route::Target {
                host: &origin.host,
                port: origin.port,
                tls: true,
                tunnel_plaintext: false,
                protocols: Protocols::Http1,
            },
        )?;
        Ok(if origin.scheme == Scheme::HTTPS && direct {
            pool::H3Use::Allowed
        } else {
            pool::H3Use::Blocked
        })
    }

    /// Sends `request` on a leased HTTP/1.1 connection, handing it back for
    /// a fresh dial when a connection reused from the pool fails under it:
    /// whatever the request, when none of it was written (the connection
    /// had stopped taking requests); an idempotent one with a replayable
    /// body also when it was written, since the server may have closed the
    /// idle connection as the request went out.
    ///
    /// A fresh connection's failure is the request's: dialing again for a
    /// server that drops new connections would never end.
    ///
    /// A response that switched the connection (a `101`, or a `2xx` to
    /// `CONNECT`) carries the connection's [`Upgrade`], and the connection
    /// leaves the pool: it no longer speaks HTTP.
    #[cfg_attr(reactor, expect(clippy::too_many_arguments))]
    async fn send_h1(
        &self,
        origin: &Origin,
        mut request: http::Request<Body>,
        send: H1Send,
        via: Via,
        reused: bool,
        #[cfg(reactor)] network_generation: u64,
        deadlines: Deadlines,
    ) -> Result<Result<Response, http::Request<Body>>, Error> {
        let lease = H1Lease {
            send: Some(send),
            via: via.clone(),
            origin: origin.clone(),
            pool: self.pool.clone(),
            #[cfg(reactor)]
            network_generation,
        };
        let replay = (reused && idempotent(request.method()))
            .then(|| replayable_request(&request))
            .flatten();
        let connect = request.method() == Method::CONNECT;
        shape_h1_request(&mut request, &via)?;
        request.extensions_mut().insert(deadlines);
        let sender = lease.send.as_ref().expect("a new lease holds its sender");
        let mut failure = match sender.requests.try_send(request).await {
            Ok(mut response) => {
                let status = response.status();
                if status == http::StatusCode::SWITCHING_PROTOCOLS
                    || (connect && status.is_success())
                {
                    response.extensions_mut().insert(sender.upgrade.clone());
                    // Dropped unreleased, the lease is discarded.
                    drop(lease);
                    return Ok(Ok(response));
                }
                return Ok(Ok(
                    response.map(|body| Body::from_source(LeaseReturn::new(body, lease)))
                ));
            }
            Err(failure) => failure,
        };
        if matches!(failure.error(), http_kit_h1::Error::Timeout(_)) {
            // The response-head deadline closed the connection: no retry,
            // since the server may have the request.
            return Err(Error::Timeout(TimedOut::ResponseHead));
        }
        if reused {
            if let Some(unsent) = failure.take_request() {
                tracing::debug!(
                    host = %origin.host,
                    error = %failure,
                    "reused connection took none of the request; dialing fresh"
                );
                return Ok(Err(unsent));
            }
            if let Some(replay) = replay
                && matches!(
                    failure.error(),
                    http_kit_h1::Error::ConnectionClosed | http_kit_h1::Error::Io(_)
                )
            {
                tracing::debug!(
                    host = %origin.host,
                    error = %failure,
                    "reused connection failed under an idempotent request; dialing fresh"
                );
                return Ok(Err(replay));
            }
        }
        Err(h1_error(
            failure.into_error(),
            origin.scheme == Scheme::HTTPS,
        ))
    }

    /// Sends `request` on a shared HTTP/2 connection, handing it back for a
    /// fresh checkout when the peer rejected it unprocessed (`GOAWAY` or
    /// `REFUSED_STREAM`), when a reused connection took none of it, or when a
    /// reused connection closed under an idempotent replayable request.
    #[cfg(native_h2)]
    async fn send_h2(
        &self,
        origin: &Origin,
        mut request: http::Request<Body>,
        send: http_kit_h2::SendRequest,
        reused: bool,
        allow_retry: bool,
        deadlines: Deadlines,
    ) -> Result<Result<Response, http::Request<Body>>, Error> {
        let mut replay = allow_retry.then(|| replayable_request(&request)).flatten();
        request.extensions_mut().insert(deadlines);
        let mut failure = match send.try_send(request).await {
            Ok(response) => return Ok(Ok(response.map(|body| keep_pool(body, &self.pool)))),
            Err(failure) => failure,
        };
        if matches!(
            failure.error(),
            http_kit_h2::Error::Timeout(http_kit_h2::Timeout::ResponseHead)
        ) {
            return Err(Error::Timeout(TimedOut::ResponseHead));
        }
        if matches!(
            failure.error(),
            http_kit_h2::Error::Timeout(http_kit_h2::Timeout::BodyIdle)
        ) {
            return Err(Error::Timeout(TimedOut::BodyIdle));
        }
        if allow_retry {
            // RFC 9113 §6.8, §8.7: a stream above the peer's GOAWAY
            // last-stream-id or reset with REFUSED_STREAM was never processed,
            // whatever its method.
            if matches!(failure.error(), http_kit_h2::Error::RequestRejected)
                && let Some(unsent) = failure.take_request().or_else(|| replay.take())
            {
                tracing::debug!(
                    host = %origin.host,
                    error = %failure,
                    "HTTP/2 server rejected request unprocessed; dialing fresh"
                );
                return Ok(Err(unsent));
            }
            if reused {
                if let Some(unsent) = failure.take_request() {
                    tracing::debug!(
                        host = %origin.host,
                        error = %failure,
                        "reused HTTP/2 connection took none of the request; dialing fresh"
                    );
                    return Ok(Err(unsent));
                }
                if let Some(replay) = replay.filter(|req| idempotent(req.method()))
                    && matches!(
                        failure.error(),
                        http_kit_h2::Error::ConnectionClosed
                            | http_kit_h2::Error::PeerGoAway { .. }
                            | http_kit_h2::Error::Io(_)
                    )
                {
                    tracing::debug!(
                        host = %origin.host,
                        error = %failure,
                        "reused HTTP/2 connection failed under an idempotent request; dialing fresh"
                    );
                    return Ok(Err(replay));
                }
            }
        }
        Err(h2_error(
            failure.into_error(),
            origin.scheme == Scheme::HTTPS,
        ))
    }

    /// Sends `request` on the origin's HTTP/3 connection, whose handshake
    /// has completed.
    #[cfg(native_h3)]
    async fn send_h3(
        &self,
        mut request: http::Request<Body>,
        send: http_kit_h3::SendRequest,
        deadlines: Deadlines,
    ) -> Result<Response, Error> {
        request.extensions_mut().insert(deadlines);
        let response = send.send(request).await.map_err(h3::h3_error)?;
        Ok(response.map(|body| keep_pool(body, &self.pool)))
    }
}

/// How an HTTP/1.1 client failure reads to a request: the exchange failure it
/// is, the engine's error kept as the cause. `tls` says the connection
/// carries TLS, where invalid data from the socket is the TLS layer's.
fn h1_error(error: http_kit_h1::Error, tls: bool) -> Error {
    use std::io::ErrorKind;

    use http_kit_h1::{Error as H1, ParseError};

    let failure = match &error {
        H1::Timeout(_) => return Error::Timeout(TimedOut::ResponseHead),
        H1::ConnectionClosed => ExchangeFailure::Terminated,
        H1::Parse(ParseError::Incomplete) => ExchangeFailure::Incomplete,
        H1::Parse(ParseError::HeadTooLarge { limit }) => {
            ExchangeFailure::HeadTooLarge { limit: *limit }
        }
        H1::Parse(ParseError::TooManyHeaders { limit }) => {
            ExchangeFailure::TooManyFields { limit: *limit }
        }
        H1::Parse(ParseError::UnsupportedTransferCoding | ParseError::ChunkedNotFinal) => {
            ExchangeFailure::TransferCoding
        }
        H1::Parse(_) | H1::UnrequestedUpgrade | H1::InformationalResponse(_) => {
            ExchangeFailure::Protocol
        }
        H1::OutgoingContentLength
        | H1::OutgoingTransferEncoding
        | H1::UnknownLengthHttp10
        | H1::UnsupportedVersion(_)
        | H1::MissingHost
        | H1::AbsoluteTargetIncomplete
        | H1::TrailersNotChunked => ExchangeFailure::InvalidRequest,
        H1::Body(_) => ExchangeFailure::RequestBody,
        H1::ContentLengthMismatch { declared } => ExchangeFailure::RequestBodyLength {
            declared: *declared,
        },
        H1::Io(io) => match io.kind() {
            ErrorKind::InvalidData if tls => ExchangeFailure::Tls,
            ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::UnexpectedEof => ExchangeFailure::Terminated,
            _ => ExchangeFailure::Io,
        },
        _ => ExchangeFailure::Io,
    };
    Error::exchange(failure, Cause::H1(error))
}

/// How an HTTP/2 client failure reads to a request. `tls` says the connection
/// carries TLS, where invalid data from the socket is the TLS layer's.
#[cfg(native_h2)]
fn h2_error(error: http_kit_h2::Error, tls: bool) -> Error {
    use std::io::ErrorKind;

    use http_kit_h2::{Error as H2, Malformed, Timeout};

    let failure = match &error {
        H2::Timeout(Timeout::ResponseHead) => return Error::Timeout(TimedOut::ResponseHead),
        H2::Timeout(Timeout::BodyIdle) => return Error::Timeout(TimedOut::BodyIdle),
        H2::ConnectionClosed
        | H2::StreamReset(_)
        | H2::RequestRejected
        | H2::PeerGoAway { .. }
        | H2::StreamsExhausted
        | H2::Timeout(_) => ExchangeFailure::Terminated,
        H2::Malformed(Malformed::HeaderListTooLarge { limit }) => ExchangeFailure::HeadTooLarge {
            limit: *limit as usize,
        },
        H2::Protocol { .. } | H2::Malformed(_) => ExchangeFailure::Protocol,
        H2::Body(_) => ExchangeFailure::RequestBody,
        H2::ContentLengthMismatch { declared } => ExchangeFailure::RequestBodyLength {
            declared: *declared,
        },
        H2::MissingAuthority
        | H2::InformationalResponse(_)
        | H2::UnsupportedFrame
        | H2::UnsupportedExtendedConnect => ExchangeFailure::InvalidRequest,
        H2::Io(io) => match io.kind() {
            ErrorKind::InvalidData if tls => ExchangeFailure::Tls,
            ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::UnexpectedEof => ExchangeFailure::Terminated,
            _ => ExchangeFailure::Io,
        },
        _ => ExchangeFailure::Io,
    };
    Error::exchange(failure, Cause::H2(error))
}

/// Whether `method` is idempotent (RFC 9110 §9.2.2): one a client may send
/// again after a connection failed under it.
const fn idempotent(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET | Method::HEAD | Method::PUT | Method::DELETE | Method::OPTIONS | Method::TRACE
    )
}

#[cfg(native_driver)]
impl Default for NativeBackend {
    fn default() -> Self {
        Self::new(Transport::system())
    }
}

impl Endpoint for NativeBackend {
    type Error = Error;

    async fn respond(&mut self, slot: &mut Request) -> Result<Response, Self::Error> {
        let dedicated = slot.extensions().get::<DedicatedConnection>().is_some();
        let mut request = take_request(slot);
        // The absolute URI, kept so a request handed back can be reshaped for
        // whichever connection serves the retry.
        let uri = request.uri().clone();
        let origin = request_origin(&uri)?;
        let upgrade_requested = request.headers().contains_key(http::header::UPGRADE);
        // The request's own timeouts over the transport's defaults. They stay
        // on the slot with the rest of the extensions; the connection takes
        // the exchange's deadlines with each send, so a request handed back
        // for a fresh dial keeps them.
        let timeouts = slot
            .extensions()
            .get::<Timeouts>()
            .copied()
            .unwrap_or_default()
            .or(self.transport.timeouts());
        let mut retried = false;
        #[cfg(native_h2)]
        let mut avoid_h2 = None;
        #[cfg(native_h3)]
        let h3 = if upgrade_requested || dedicated {
            pool::H3Use::Blocked
        } else {
            self.h3_use(&origin)?
        };
        #[cfg(not(any(native_h2, native_h3)))]
        let _ = upgrade_requested;
        loop {
            let want = Want {
                fresh: retried || dedicated,
                #[cfg(native_h2)]
                allow_h2: !upgrade_requested && !dedicated,
                #[cfg(native_h2)]
                avoid_h2,
                #[cfg(native_h3)]
                h3,
            };
            let granted = self
                .pool
                .checkout(origin.clone(), want, timeouts.connect)
                .await?;
            let sent = match granted {
                Grant::H1 {
                    send,
                    via,
                    reused,
                    #[cfg(reactor)]
                    network_generation,
                } => {
                    self.send_h1(
                        &origin,
                        request,
                        send,
                        via,
                        reused && !retried,
                        #[cfg(reactor)]
                        network_generation,
                        timeouts.exchange,
                    )
                    .await?
                }
                #[cfg(native_h2)]
                Grant::H2 {
                    send,
                    generation,
                    reused,
                } => {
                    let sent = self
                        .send_h2(&origin, request, send, reused, !retried, timeouts.exchange)
                        .await?;
                    if sent.is_err() {
                        avoid_h2 = Some(generation);
                    }
                    sent
                }
                #[cfg(native_h3)]
                Grant::H3(send) => Ok(self.send_h3(request, send, timeouts.exchange).await?),
            };
            match sent {
                Ok(response) => {
                    #[cfg(native_h3)]
                    if h3 != pool::H3Use::Blocked {
                        h3::report_alt_svc(&self.pool, &origin, response.headers());
                    }
                    received(&response);
                    return Ok(response);
                }
                Err(unsent) => {
                    retried = true;
                    request = unsent;
                    *request.uri_mut() = uri.clone();
                }
            }
        }
    }
}

http_kit::impl_send_endpoint!(NativeBackend);

impl Client for NativeBackend {}

impl Clocked for NativeBackend {
    type Clock = PoolClock;

    fn clock(&self) -> PoolClock {
        PoolClock::new(self.pool.clone())
    }
}

/// An HTTP/1.1 connection leased from the pool: back to the pool when its
/// response body ends, discarded when it is dropped first.
struct H1Lease {
    send: Option<H1Send>,
    via: Via,
    origin: Origin,
    pool: PoolHandle,
    #[cfg(reactor)]
    network_generation: u64,
}

impl H1Lease {
    fn release(mut self) {
        if let Some(send) = self.send.take() {
            self.pool.send(Command::Release {
                origin: self.origin.clone(),
                send,
                via: self.via.clone(),
                #[cfg(reactor)]
                network_generation: self.network_generation,
            });
        }
    }
}

impl Drop for H1Lease {
    fn drop(&mut self) {
        if self.send.take().is_some() {
            self.pool.send(Command::Discard {
                origin: self.origin.clone(),
            });
        }
    }
}

/// An HTTP/1.1 response body that returns its connection's lease when it
/// ends. Dropped unfinished, the lease is discarded: the connection still
/// holds the rest of the body. A body failure passes through as the
/// connection reported it.
///
/// The consumer's [`PipeOffer`] passes through to the connection's body, so
/// a consumer that can splice receives the body as `BodyFrame::Pipe` frames.
struct LeaseReturn {
    inner: Body,
    lease: Option<H1Lease>,
}

impl LeaseReturn {
    const fn new(inner: Body, lease: H1Lease) -> Self {
        Self {
            inner,
            lease: Some(lease),
        }
    }
}

impl FrameSource for LeaseReturn {
    fn poll_next_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        offer: Option<&mut PipeOffer>,
    ) -> Poll<Option<Result<BodyFrame, BodyError>>> {
        let Self { inner, lease } = self.get_mut();
        match Pin::new(inner).poll_frame_offering(cx, offer) {
            Poll::Ready(None) => {
                if let Some(lease) = lease.take() {
                    lease.release();
                }
                Poll::Ready(None)
            }
            poll => poll,
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

/// A multiplexed response body (HTTP/2 or HTTP/3) that keeps the pool, and
/// with it the connection's driver, running until the body is done.
#[cfg(any(native_h2, native_h3))]
fn keep_pool(body: Body, pool: &PoolHandle) -> Body {
    Body::from_source(KeepPool {
        inner: body,
        _pool: pool.clone(),
    })
}

/// The consumer's [`PipeOffer`] passes through to the connection's body.
#[cfg(any(native_h2, native_h3))]
struct KeepPool {
    inner: Body,
    _pool: PoolHandle,
}

#[cfg(any(native_h2, native_h3))]
impl FrameSource for KeepPool {
    fn poll_next_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        offer: Option<&mut PipeOffer>,
    ) -> Poll<Option<Result<BodyFrame, BodyError>>> {
        Pin::new(&mut self.get_mut().inner).poll_frame_offering(cx, offer)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

#[cfg(all(test, native_driver))]
#[expect(
    clippy::future_not_send,
    reason = "the scenario runs on one runtime thread, as the pool's connections do"
)]
mod tests {
    use http_kit_io::{Listen, Listener as _};

    use super::*;
    use crate::Proxy;

    /// An order in Chinese, Japanese and Korean.
    const ORDER: &str = "订单：一杯茶。注文：お茶を一杯。주문: 차 한 잔.";

    /// A sender whose connection takes no request: its driver is dropped
    /// before it ran, as when a connection stops while it sits idle.
    async fn stopped<I: NativeIo + Listen>(io: &I) -> H1Send {
        let listener = io
            .bind_tcp("127.0.0.1:0".parse().expect("loopback"))
            .expect("bind");
        let addr = listener.local_addr().expect("local address");
        let (stream, accepted) = futures_util::join!(io.connect(addr), listener.accept());
        accepted.expect("accept");
        let (send, connection) = http_kit_h1::handshake_stream(
            stream.expect("connect"),
            io.clone(),
            http_kit_h1::ClientConfig::default(),
        );
        drop(connection);
        H1Send {
            requests: send,
            upgrade: upgrade::channel().0,
        }
    }

    #[cfg(native_h2)]
    async fn stopped_h2<I: NativeIo + Listen>(io: &I) -> http_kit_h2::SendRequest {
        let listener = io
            .bind_tcp("127.0.0.1:0".parse().expect("loopback"))
            .expect("bind");
        let addr = listener.local_addr().expect("local address");
        let (stream, accepted) = futures_util::join!(io.connect(addr), listener.accept());
        accepted.expect("accept");
        let (send, connection) = http_kit_h2::handshake_stream(
            stream.expect("connect"),
            io.clone(),
            http_kit_h2::ClientConfig::default(),
        );
        drop(connection);
        send
    }

    fn post() -> http::Request<Body> {
        let mut request = http::Request::new(Body::from_bytes(ORDER.as_bytes().to_vec()));
        *request.method_mut() = Method::POST;
        *request.uri_mut() = "http://127.0.0.1:9/orders".parse().expect("URI");
        request
    }

    /// A POST that a reused connection took none of comes back for another
    /// connection, body intact; on a fresh connection the same failure is
    /// the request's.
    async fn unsent_requests_come_back<I: NativeIo + Listen>(io: I) {
        // A pool that never runs: the leases' reports go nowhere.
        let (pool, _receiver) = PoolHandle::channel();
        let transport = Transport::builder()
            .proxy(Proxy::none())
            .build()
            .expect("transport builds");
        let backend = NativeBackend { transport, pool };
        let origin = request_origin(&post().uri().clone()).expect("origin");

        let sent = backend
            .send_h1(
                &origin,
                post(),
                stopped(&io).await,
                Via::Direct,
                true,
                #[cfg(reactor)]
                0,
                Deadlines::default(),
            )
            .await;
        let Ok(Err(returned)) = sent else {
            panic!("the unsent POST must come back, got {sent:?}");
        };
        assert_eq!(returned.method(), Method::POST);
        let body = returned.into_body().into_bytes().await.expect("body reads");
        assert_eq!(body.as_ref(), ORDER.as_bytes());

        let sent = backend
            .send_h1(
                &origin,
                post(),
                stopped(&io).await,
                Via::Direct,
                false,
                #[cfg(reactor)]
                0,
                Deadlines::default(),
            )
            .await;
        assert!(
            sent.is_err(),
            "a fresh connection's failure is the request's"
        );
    }

    #[cfg(native_h2)]
    async fn unsent_h2_requests_come_back<I: NativeIo + Listen>(io: I) {
        let (pool, _receiver) = PoolHandle::channel();
        let transport = Transport::builder()
            .proxy(Proxy::none())
            .build()
            .expect("transport builds");
        let backend = NativeBackend { transport, pool };
        let mut https_post = post();
        *https_post.uri_mut() = "https://localhost:9/orders".parse().expect("URI");
        let origin = request_origin(&https_post.uri().clone()).expect("origin");

        let sent = backend
            .send_h2(
                &origin,
                https_post,
                stopped_h2(&io).await,
                true,
                true,
                Deadlines::default(),
            )
            .await;
        let Ok(Err(returned)) = sent else {
            panic!("the unsent H2 POST must come back, got {sent:?}");
        };
        assert_eq!(returned.method(), Method::POST);
        let body = returned.into_body().into_bytes().await.expect("body reads");
        assert_eq!(body.as_ref(), ORDER.as_bytes());

        let mut fresh_post = post();
        *fresh_post.uri_mut() = "https://localhost:9/orders".parse().expect("URI");
        let sent = backend
            .send_h2(
                &origin,
                fresh_post,
                stopped_h2(&io).await,
                false,
                true,
                Deadlines::default(),
            )
            .await;
        assert!(
            sent.is_err(),
            "a fresh H2 connection's closure is the request's"
        );
    }

    #[cfg(feature = "native-compio")]
    #[test]
    fn unsent_requests_come_back_on_compio() {
        compio::runtime::Runtime::new()
            .expect("compio runtime")
            .block_on(unsent_requests_come_back(Compio::default()));
    }

    #[cfg(feature = "native-tokio")]
    #[test]
    fn unsent_requests_come_back_on_tokio() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
            .block_on(unsent_requests_come_back(Tokio));
    }

    #[cfg(all(native_h2, feature = "native-compio"))]
    #[test]
    fn unsent_h2_requests_come_back_on_compio() {
        compio::runtime::Runtime::new()
            .expect("compio runtime")
            .block_on(unsent_h2_requests_come_back(Compio::default()));
    }

    #[cfg(all(native_h2, feature = "native-tokio"))]
    #[test]
    fn unsent_h2_requests_come_back_on_tokio() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
            .block_on(unsent_h2_requests_come_back(Tokio));
    }
}
