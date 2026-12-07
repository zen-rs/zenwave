//! Connection-level configuration shared by every backend.
//!
//! A [`Transport`] describes how bytes reach a server: which proxy, if any,
//! sits in between, and which root certificates are trusted when a TLS
//! connection is opened. Every backend is constructed from one, and
//! [`Transport::system`] is what [`zenwave::client()`](crate::client) uses:
//! the operating system's proxy settings and trust store, the latter
//! evaluated by the platform (Security.framework on Apple systems,
//! `CryptoAPI` on Windows, the Android trust manager, the system CA bundle on
//! Linux and the BSDs) and, in a browser or a Cloudflare Worker, whatever the
//! runtime itself decides.
//!
//! Building a transport is where trust material is loaded and validated, so
//! it is done once and the result is cheap to clone and share.
//!
//! ```rust,no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # #[cfg(not(target_arch = "wasm32"))]
//! # {
//! use zenwave::Transport;
//!
//! let corporate_ca = std::fs::read("/etc/ssl/corp-root.pem")?;
//! let transport = Transport::builder()
//!     .extra_root_certificates_pem(&corporate_ca)?
//!     .build()?;
//! # let _ = transport;
//! # }
//! # Ok(())
//! # }
//! ```

#[cfg(all(native, not(extra_roots)))]
use alloc::sync::Arc;
#[cfg(all(feature = "curl-backend", not(extra_roots)))]
use alloc::vec::Vec;
#[cfg(extra_roots)]
use alloc::{borrow::ToOwned, sync::Arc, vec::Vec};
use core::fmt;
#[cfg(any(onecrl_refresh, transport_timeouts))]
use core::time::Duration;
#[cfg(unix_socket)]
use std::path::{Path, PathBuf};
#[cfg(any(all(connector, feature = "hyper-backend"), https_lookup, quic_endpoint))]
use std::{future::Future, pin::Pin};

#[cfg(extra_roots)]
use rustls_pki_types::{CertificateDer, pem::PemObject};

#[cfg(extra_roots)]
use crate::Cause;
use crate::Error;
#[cfg(transport_timeouts)]
use crate::Timeouts;

// RFC 7838 Alt-Svc parsing, for HTTP/3 discovery.
#[cfg(https_rr)]
pub(crate) mod alt_svc;
#[cfg(android_verifier)]
mod android;
#[cfg(feature = "curl-backend")]
mod ca_bundle;
#[cfg(connector)]
pub(crate) mod connect;
// The per-origin HTTP/3 knowledge both h3 paths keep.
#[cfg(https_rr)]
pub(crate) mod discovery;
// HTTPS records only feed HTTP/3 discovery, so the record type and the
// resolver capability exist only where a backend can dial QUIC; the lookup
// machinery behind them, only where something calls it.
#[cfg(https_rr)]
pub(crate) mod dns;
// Generic over the dialer: its futures are `Send` exactly when the dialer's
// are — the async-net dialer's are, an `http-kit-io` one's are not.
#[cfg(dialer)]
#[expect(clippy::future_not_send)]
pub(crate) mod happy_eyeballs;
// Kept `crate::`-free so `tests/common` can include the same file for its
// hyper test server.
#[cfg(connector)]
pub(crate) mod hyper_io;
#[cfg(tls_native)]
pub(crate) mod native_tls_stream;
// Cross-platform network path monitoring (Apple Network.framework, Android
// ConnectivityManager, manual fallback).
#[cfg(reactor)]
pub mod network;
// The OneCRL baseline, wrapped around the webpki verifiers (`tls` engine).
#[cfg(onecrl)]
mod onecrl;
// The hyper backend's per-origin connection pool; other backends pool through
// their platform.
#[cfg(all(connector, feature = "hyper-backend"))]
pub(crate) mod pool;
#[cfg(native)]
pub mod proxy;
// Consumed by the hyper backend's h3 connections and native WebTransport.
#[cfg(quic_endpoint)]
pub(crate) mod quic;
// Which legs a connection takes through the proxy rules, for every connector.
#[cfg(dialer)]
pub(crate) mod route;
// Generic over the resolver, whose lookups need not be `Send`: an
// `http-kit-io` one's are not.
#[cfg(dialer)]
#[expect(clippy::future_not_send)]
pub(crate) mod socks5;
#[cfg(connector)]
pub(crate) mod stream;
#[cfg(tls_engine)]
pub(crate) mod tls;
#[cfg(connector)]
mod tunnel;

#[cfg(reactor)]
pub use network::{
    MptcpPolicy, MultipathService, PathMonitor, PathSnapshot, PathStatus, PathWatcher,
};
#[cfg(native)]
pub use proxy::{Proxy, ProxyBuilder};

/// Schedules the futures a DNS resolver or QUIC driver runs in the
/// background. The backend supplies its own spawner so that work runs
/// wherever connection drivers already run; `dns` and `quic` share it.
#[cfg(any(https_lookup, quic_endpoint))]
pub(crate) type Spawn = Arc<dyn Fn(Pin<Box<dyn Future<Output = ()> + Send>>) + Send + Sync>;

/// Runs `future` to completion on a thread of its own, on async-io's
/// reactor: the background work of a caller that has no executor of its
/// own to hand it.
#[cfg(any(
    all(connector, feature = "hyper-backend"),
    all(native_h3, getaddrinfo),
    quic_endpoint
))]
pub(crate) fn spawn_thread(future: Pin<Box<dyn Future<Output = ()> + Send>>) {
    std::thread::spawn(move || async_io::block_on(future));
}

/// How connections are established: trusted roots and, on native platforms,
/// the TLS engine configured with them.
///
/// Cheap to clone; all clones share one configuration.
#[derive(Clone)]
pub struct Transport {
    #[cfg(native)]
    inner: Arc<Inner>,
    #[cfg(all(not(native), any(wasi_backend, embedded_backend)))]
    timeouts: Timeouts,
    #[cfg(all(not(native), embedded_tls))]
    embedded_tls: Option<Arc<rustls::ClientConfig>>,
}

#[cfg(embedded_tls)]
enum EmbeddedTlsSetup {
    Config(Arc<rustls::ClientConfig>),
    Provider {
        provider: Arc<rustls::crypto::CryptoProvider>,
        time_provider: Arc<dyn rustls::time_provider::TimeProvider>,
    },
}

#[cfg(native)]
struct Inner {
    proxy: Proxy,
    extra_roots: Vec<CertificateDer<'static>>,
    /// The unix domain socket every connection dials instead of a host:port,
    /// when the transport was built with one.
    #[cfg(unix_socket)]
    unix_socket: Option<PathBuf>,
    /// The timeouts a request that sets none of its own gets.
    #[cfg(transport_timeouts)]
    timeouts: Timeouts,
    /// Platform roots plus extras as PEM, for libcurl. `None` without extras.
    #[cfg(feature = "curl-backend")]
    ca_bundle: Option<Vec<u8>>,
    #[cfg(tls_engine)]
    tls: tls::TlsConnector,
    #[cfg(embedded_tls)]
    embedded_tls: Option<Arc<rustls::ClientConfig>>,
    /// Connections the hyper backend reuses, keyed by origin.
    #[cfg(all(connector, feature = "hyper-backend"))]
    pool: pool::Pool,
    /// QUIC endpoint shared by h3 and WebTransport connections, bound on first use.
    #[cfg(quic_endpoint)]
    quic: once_cell::sync::OnceCell<quinn::Endpoint>,
    /// Cancels the background path-change watcher that rebinds `quic` when this
    /// transport drops, so the OS path monitor is released immediately.
    #[cfg(all(reactor, quic_endpoint))]
    quic_watcher_stop: std::sync::Mutex<Option<futures_channel::oneshot::Sender<()>>>,
    /// The resolver configuration read once at build; on Android the unit
    /// config — `DnsResolver` is configured by the OS.
    #[cfg(all(https_lookup, not(target_os = "android")))]
    dns: std::sync::RwLock<dns::Config>,
    /// Whether `dns` was explicitly supplied (for tests) and should not be
    /// overwritten by `Config::system()` on a network switch.
    #[cfg(all(https_lookup, not(target_os = "android")))]
    dns_explicit: bool,
    #[cfg(all(https_lookup, target_os = "android"))]
    dns: dns::Config,
    /// The hickory resolver over `dns`, built on first lookup so its runtime
    /// takes the caller's [`Spawn`]; kept for its pooled name-server
    /// connections and TTL response cache, and cleared on network switch.
    #[cfg(all(https_lookup, not(target_os = "android")))]
    resolver: std::sync::Mutex<Option<Arc<dns::HickoryResolver>>>,
    /// Network path monitor tracking OS interface switches and reachability.
    #[cfg(reactor)]
    path_monitor: network::PathMonitor,
    /// Highest network generation already applied to this transport's shared
    /// state (proxy, DNS resolver, hyper pool, shared QUIC endpoint).
    #[cfg(reactor)]
    observed_generation: std::sync::atomic::AtomicU64,
    /// Hold dials while the network path is `Unsatisfied` (and forward to
    /// `NSURLSessionConfiguration.waitsForConnectivity` on Apple).
    #[cfg(reactor)]
    waits_for_connectivity: bool,
    /// Multipath TCP policy applied to TCP dials (Linux `IPPROTO_MPTCP`, Apple
    /// `Network.framework` / `NSURLSession`).
    #[cfg(reactor)]
    mptcp: MptcpPolicy,
    /// The native backend's pool on its own driver thread, one per runtime,
    /// started by the first `NativeBackend::new` over this transport.
    #[cfg(all(native_backend, feature = "native-compio"))]
    native_compio: std::sync::OnceLock<crate::backend::native::PoolHandle>,
    #[cfg(all(native_backend, feature = "native-tokio"))]
    native_tokio: std::sync::OnceLock<crate::backend::native::PoolHandle>,
}

impl Transport {
    /// The platform default: system proxy settings and the system trust store.
    ///
    /// The configuration is built on first use and shared by every later
    /// call, so [`zenwave::get`](crate::get) and friends do not reload the
    /// trust store per request.
    ///
    /// # Panics
    ///
    /// Panics when the system trust store cannot be initialised, for example
    /// on Android before the JVM has been registered through `ndk-context`. Use
    /// [`Transport::builder`] and [`TransportBuilder::build`] to handle that
    /// as an error instead.
    #[cfg(native)]
    #[must_use]
    pub fn system() -> Self {
        // Immutable, computed once: the one process-wide value zenwave keeps.
        static SYSTEM: std::sync::OnceLock<Transport> = std::sync::OnceLock::new();
        SYSTEM
            .get_or_init(|| {
                Self::builder().build().unwrap_or_else(|error| {
                    panic!("zenwave: the system transport cannot be initialised: {error}")
                })
            })
            .clone()
    }

    /// The platform default: no proxy and no default timeouts. On WASI the
    /// host owns trust; on `embedded-backend` TLS requires explicit roots and
    /// providers via [`Transport::builder`].
    #[cfg(all(not(native), any(wasi_backend, embedded_backend)))]
    #[must_use]
    pub fn system() -> Self {
        Self {
            timeouts: Timeouts::default(),
            #[cfg(embedded_tls)]
            embedded_tls: None,
        }
    }

    /// The platform default: system proxy settings and the system trust store.
    ///
    /// On wasm32 the browser owns proxying and trust, so the transport
    /// carries no configuration at all.
    #[cfg(all(not(native), not(wasi_backend), not(embedded_backend)))]
    #[must_use]
    pub const fn system() -> Self {
        Self {}
    }

    /// Start describing a custom transport.
    #[must_use]
    pub fn builder() -> TransportBuilder {
        TransportBuilder::default()
    }

    /// The proxy rules connections follow.
    #[cfg(native)]
    #[allow(dead_code)] // consumed by the curl and Apple backends
    pub(crate) fn proxy(&self) -> &Proxy {
        &self.inner.proxy
    }

    /// Root certificates trusted in addition to the platform's.
    #[cfg(native)]
    #[allow(dead_code)] // consumed by the curl and Apple backends
    pub(crate) fn extra_roots(&self) -> &[CertificateDer<'static>] {
        &self.inner.extra_roots
    }

    /// The unix domain socket every connection dials, when the transport was
    /// built with one.
    #[cfg(unix_socket)]
    pub(crate) fn unix_socket(&self) -> Option<&Path> {
        self.inner.unix_socket.as_deref()
    }

    /// The defaults a request's own [`Timeouts`] override
    /// ([`TransportBuilder::connect_timeout`],
    /// [`response_head_timeout`](TransportBuilder::response_head_timeout) and
    /// [`body_idle_timeout`](TransportBuilder::body_idle_timeout)).
    #[cfg(transport_timeouts)]
    #[allow(clippy::missing_const_for_fn)]
    pub(crate) fn timeouts(&self) -> Timeouts {
        #[cfg(native)]
        {
            self.inner.timeouts
        }
        #[cfg(not(native))]
        {
            self.timeouts
        }
    }

    #[cfg(tls_engine)]
    pub(crate) fn tls(&self) -> &tls::TlsConnector {
        &self.inner.tls
    }

    #[cfg(embedded_tls)]
    #[allow(clippy::missing_const_for_fn)]
    pub(crate) fn embedded_tls(&self) -> Option<&Arc<rustls::ClientConfig>> {
        #[cfg(native)]
        {
            self.inner.embedded_tls.as_ref()
        }
        #[cfg(not(native))]
        {
            self.embedded_tls.as_ref()
        }
    }

    /// The full PEM bundle libcurl should trust, when extra roots were added.
    #[cfg(feature = "curl-backend")]
    pub(crate) fn ca_bundle(&self) -> Option<&[u8]> {
        self.inner.ca_bundle.as_deref()
    }

    /// The connection pool hyper backends check out of; shared by every
    /// backend and `zenwave` convenience call over this transport.
    #[cfg(all(connector, feature = "hyper-backend"))]
    pub(crate) fn pool(&self) -> &pool::Pool {
        &self.inner.pool
    }

    /// The QUIC endpoint h3 and WebTransport connections share, bound on first
    /// use. `spawn` schedules the futures quinn drives in the background.
    #[cfg(quic_endpoint)]
    pub(crate) fn quic_endpoint(&self, spawn: &Spawn) -> Result<&quinn::Endpoint, Error> {
        let mut initialized = false;
        let endpoint = self.inner.quic.get_or_try_init(|| {
            initialized = true;
            quic::endpoint(spawn.clone())
        })?;
        #[cfg(reactor)]
        if initialized {
            let weak = Arc::downgrade(&self.inner);
            let mut watcher = self.inner.path_monitor.watcher();
            let (stop_tx, mut stop_rx) = futures_channel::oneshot::channel::<()>();
            *self
                .inner
                .quic_watcher_stop
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(stop_tx);
            (spawn)(Box::pin(async move {
                loop {
                    let changed = watcher.changed();
                    futures_util::pin_mut!(changed);
                    match futures_util::future::select(changed, &mut stop_rx).await {
                        futures_util::future::Either::Left((snapshot, _)) => {
                            let Some(inner) = weak.upgrade() else {
                                break;
                            };
                            inner.sync_network_change_to(snapshot.generation);
                        }
                        futures_util::future::Either::Right(_) => break,
                    }
                }
            }));
        }
        Ok(endpoint)
    }

    /// The network path monitor attached to this transport.
    #[cfg(reactor)]
    #[must_use]
    pub fn path_monitor(&self) -> &network::PathMonitor {
        &self.inner.path_monitor
    }

    /// Whether dials wait for a satisfied network path while offline (and
    /// whether `AppleBackend` enables `waitsForConnectivity`).
    #[cfg(reactor)]
    #[must_use]
    pub fn waits_for_connectivity(&self) -> bool {
        self.inner.waits_for_connectivity
    }

    /// The Multipath TCP policy configured on this transport.
    #[cfg(reactor)]
    #[must_use]
    pub fn mptcp(&self) -> MptcpPolicy {
        self.inner.mptcp
    }

    /// Manually signals a network path transition (for platforms without an OS
    /// path monitor, VPN toggles, or deterministic tests): bumps the monitor's
    /// generation, wakes all watchers (including every `NativeBackend` pool),
    /// evicts stale pooled connections, refreshes system proxy and DNS config,
    /// and rebinds the shared QUIC endpoint if initialized.
    #[cfg(reactor)]
    pub fn notify_network_change(&self) {
        self.inner.path_monitor.notify_change();
        self.sync_network_change();
    }

    /// Applies any network generation transition observed by the path monitor
    /// that has not yet been applied to this transport's shared state.
    #[cfg(reactor)]
    pub(crate) fn sync_network_change(&self) {
        let generation = self.inner.path_monitor.snapshot().generation;
        self.inner.sync_network_change_to(generation);
    }

    /// Waits for a satisfied network path when [`Self::waits_for_connectivity`]
    /// is enabled and the current path is [`PathStatus::Unsatisfied`].
    #[cfg(all(connector, feature = "hyper-backend"))]
    pub(crate) async fn wait_for_connectivity(&self) {
        if !self.inner.waits_for_connectivity {
            return;
        }
        if self.inner.path_monitor.snapshot().status == PathStatus::Satisfied {
            return;
        }
        let mut watcher = self.inner.path_monitor.watcher();
        let _ = watcher.wait_satisfied().await;
    }

    /// A handle that does not keep the transport alive: a native pool holds
    /// one, so a transport that owns the pool's driver can still drop.
    #[cfg(native_backend)]
    pub(crate) fn downgrade(&self) -> WeakTransport {
        WeakTransport(Arc::downgrade(&self.inner))
    }

    /// The native pool driven by compio on its own thread, started on first
    /// use.
    #[cfg(all(native_backend, feature = "native-compio"))]
    pub(crate) fn native_compio(
        &self,
        start: impl FnOnce() -> crate::backend::native::PoolHandle,
    ) -> &crate::backend::native::PoolHandle {
        self.inner.native_compio.get_or_init(start)
    }

    /// The native pool driven by tokio on its own thread, started on first
    /// use.
    #[cfg(all(native_backend, feature = "native-tokio"))]
    pub(crate) fn native_tokio(
        &self,
        start: impl FnOnce() -> crate::backend::native::PoolHandle,
    ) -> &crate::backend::native::PoolHandle {
        self.inner.native_tokio.get_or_init(start)
    }

    /// The HTTPS (SVCB) record for `host`:`port`, resolved through the
    /// transport's DNS resolver. `spawn` schedules the futures the resolver
    /// drives in the background.
    #[cfg(https_lookup)]
    pub(crate) async fn https_record(
        &self,
        spawn: Spawn,
        host: &str,
        port: u16,
    ) -> Result<Option<dns::HttpsRecord>, crate::ResolveError> {
        dns::https_record(&self.inner, spawn, host, port).await
    }
}

#[cfg(reactor)]
impl Inner {
    /// Applies network-change invalidations once per monotonic `generation`.
    fn sync_network_change_to(&self, generation: u64) {
        use std::sync::atomic::Ordering;

        let mut observed = self.observed_generation.load(Ordering::Acquire);
        while generation > observed {
            match self.observed_generation.compare_exchange_weak(
                observed,
                generation,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.apply_network_change(generation);
                    return;
                }
                Err(actual) => observed = actual,
            }
        }
    }

    fn apply_network_change(&self, generation: u64) {
        tracing::debug!(generation, "applying network path transition on transport");
        self.proxy.refresh_system();
        #[cfg(all(connector, feature = "hyper-backend"))]
        self.pool.on_network_change(generation);
        #[cfg(all(https_lookup, not(target_os = "android")))]
        dns::refresh(self);
        #[cfg(quic_endpoint)]
        if let Some(endpoint) = self.quic.get()
            && let Err(error) = quic::rebind(endpoint)
        {
            tracing::warn!(%error, "QUIC endpoint rebind failed after network change");
        }
    }
}

/// A [`Transport`] that does not keep its configuration alive.
#[cfg(native_backend)]
#[derive(Clone)]
pub(crate) struct WeakTransport(std::sync::Weak<Inner>);

#[cfg(native_backend)]
impl WeakTransport {
    /// The transport, while anything else still holds it.
    pub(crate) fn upgrade(&self) -> Option<Transport> {
        self.0.upgrade().map(|inner| Transport { inner })
    }
}

impl fmt::Debug for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("Transport");
        #[cfg(native)]
        debug
            .field("proxy", &self.inner.proxy)
            .field("extra_roots", &self.inner.extra_roots.len());
        #[cfg(unix_socket)]
        debug.field("unix_socket", &self.inner.unix_socket);
        #[cfg(transport_timeouts)]
        debug.field("timeouts", &self.timeouts());
        #[cfg(reactor)]
        debug
            .field("waits_for_connectivity", &self.inner.waits_for_connectivity)
            .field("mptcp", &self.inner.mptcp);
        debug.finish_non_exhaustive()
    }
}

/// Builder for [`Transport`].
///
/// Trust material is parsed as it is added and the TLS engine is configured
/// by [`build`](Self::build); every failure is reported there rather than at
/// the first request.
#[derive(Default)]
pub struct TransportBuilder {
    #[cfg(native)]
    proxy: Option<Proxy>,
    #[cfg(extra_roots)]
    extra_roots: Vec<CertificateDer<'static>>,
    #[cfg(embedded_tls)]
    embedded_tls: Option<EmbeddedTlsSetup>,
    #[cfg(embedded_tls)]
    embedded_tls_session_cache: Option<usize>,
    #[cfg(unix_socket)]
    unix_socket: Option<PathBuf>,
    #[cfg(transport_timeouts)]
    timeouts: Timeouts,
    /// OneCRL additions refresh — enabled by [`Self::onecrl_refresh`].
    #[cfg(onecrl_refresh)]
    onecrl: onecrl::refresh::Refresh,
    /// Resolver configuration override — tests point it at an in-process
    /// DNS server instead of the system's.
    #[cfg(all(https_lookup, not(target_os = "android")))]
    dns: Option<dns::Config>,
    /// Wraps the TLS verifier — tests observe what a handshake presents.
    #[cfg(all(test, tls_rustls))]
    verifier_wrap: Option<tls::VerifierWrap>,
    /// Custom network path monitor; defaults to `network::system_monitor()`.
    #[cfg(reactor)]
    path_monitor: Option<network::PathMonitor>,
    /// Whether dials hold while offline waiting for connectivity.
    #[cfg(reactor)]
    waits_for_connectivity: bool,
    /// Multipath TCP policy for TCP dials.
    #[cfg(reactor)]
    mptcp: MptcpPolicy,
}

#[cfg(all(test, tls_rustls))]
impl TransportBuilder {
    /// Runs every handshake's verifier through `wrap`, which receives the
    /// transport's own verifier.
    #[allow(dead_code)] // only the native backend's tests, with a runtime, use it
    pub(crate) fn wrap_verifier(
        mut self,
        wrap: impl FnOnce(
            Arc<dyn rustls::client::danger::ServerCertVerifier>,
        ) -> Arc<dyn rustls::client::danger::ServerCertVerifier>
        + 'static,
    ) -> Self {
        self.verifier_wrap = Some(Box::new(wrap));
        self
    }
}

impl fmt::Debug for TransportBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("TransportBuilder");
        #[cfg(native)]
        debug.field("proxy", &self.proxy);
        #[cfg(extra_roots)]
        debug.field("extra_roots", &self.extra_roots.len());
        #[cfg(unix_socket)]
        debug.field("unix_socket", &self.unix_socket);
        #[cfg(transport_timeouts)]
        debug.field("timeouts", &self.timeouts);
        #[cfg(onecrl_refresh)]
        debug.field("onecrl_refresh", &self.onecrl.interval);
        #[cfg(reactor)]
        debug
            .field("waits_for_connectivity", &self.waits_for_connectivity)
            .field("mptcp", &self.mptcp);
        debug.finish_non_exhaustive()
    }
}

impl TransportBuilder {
    /// Follow these proxy rules instead of [`Proxy::system`].
    #[cfg(native)]
    #[must_use]
    pub fn proxy(mut self, proxy: Proxy) -> Self {
        self.proxy = Some(proxy);
        self
    }

    /// Use an explicit [`PathMonitor`] instead of starting the default system
    /// monitor (useful for sharing one monitor across transports or driving
    /// transitions deterministically in tests).
    #[cfg(reactor)]
    #[must_use]
    pub fn path_monitor(mut self, monitor: PathMonitor) -> Self {
        self.path_monitor = Some(monitor);
        self
    }

    /// Hold new connection dials while the network path is
    /// [`PathStatus::Unsatisfied`] (bounded by the request's connect timeout),
    /// and forward the setting to `NSURLSessionConfiguration.waitsForConnectivity`
    /// on `apple-backend`. Default is `false`.
    #[cfg(reactor)]
    #[must_use]
    pub const fn waits_for_connectivity(mut self, waits: bool) -> Self {
        self.waits_for_connectivity = waits;
        self
    }

    /// Configure Multipath TCP (MPTCP) for TCP connections.
    ///
    /// - **Linux**: dials `IPPROTO_MPTCP` sockets on `HyperBackend` and
    ///   `NativeBackend` (`compio` / `tokio`).
    /// - **Apple (iOS / macOS)**: dials `Network.framework` (`nw_connection_t`)
    ///   streams on `HyperBackend` and `NativeBackend` when enabled, and forwards
    ///   [`MultipathService`] to `NSURLSessionConfiguration.multipathServiceType`
    ///   on iOS `AppleBackend`.
    ///
    /// [`MptcpPolicy::Preferred`] falls back cleanly to standard single-path TCP
    /// on kernels or platforms without MPTCP support; [`MptcpPolicy::Required`]
    /// fails with an error instead. Default is [`MptcpPolicy::Disabled`].
    #[cfg(reactor)]
    #[must_use]
    pub const fn mptcp(mut self, policy: MptcpPolicy) -> Self {
        self.mptcp = policy;
        self
    }

    /// Trust every `CERTIFICATE` block in `pem` in addition to the platform roots.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::TrustStore`](crate::ConfigError::TrustStore)
    /// when the input is not PEM or holds no certificate.
    #[cfg(extra_roots)]
    pub fn extra_root_certificates_pem(mut self, pem: &[u8]) -> Result<Self, Error> {
        let before = self.extra_roots.len();
        for certificate in CertificateDer::pem_slice_iter(pem) {
            self.extra_roots
                .push(certificate.map_err(|error| Error::trust_store(Cause::Pem(error)))?);
        }
        if self.extra_roots.len() == before {
            return Err(Error::trust_store(Cause::Detail(
                "PEM input holds no CERTIFICATE block".to_owned(),
            )));
        }
        Ok(self)
    }

    /// Trust one DER-encoded certificate in addition to the platform roots.
    #[cfg(extra_roots)]
    #[must_use]
    pub fn extra_root_certificate_der(mut self, der: impl Into<Vec<u8>>) -> Self {
        self.extra_roots.push(CertificateDer::from(der.into()));
        self
    }

    /// Supply a pre-configured `rustls::ClientConfig` for [`EmbeddedBackend`](crate::backend::EmbeddedBackend)
    /// HTTPS connections.
    #[cfg(embedded_tls)]
    #[must_use]
    pub fn embedded_tls_config(mut self, config: Arc<rustls::ClientConfig>) -> Self {
        self.embedded_tls = Some(EmbeddedTlsSetup::Config(config));
        self
    }

    /// Configure unbuffered `rustls` for [`EmbeddedBackend`](crate::backend::EmbeddedBackend)
    /// using `provider`, `time_provider` and the root certificates added via
    /// [`extra_root_certificates_pem`](Self::extra_root_certificates_pem) or
    /// [`extra_root_certificate_der`](Self::extra_root_certificate_der).
    #[cfg(embedded_tls)]
    #[must_use]
    pub fn embedded_tls_provider(
        mut self,
        provider: Arc<rustls::crypto::CryptoProvider>,
        time_provider: Arc<dyn rustls::time_provider::TimeProvider>,
    ) -> Self {
        self.embedded_tls = Some(EmbeddedTlsSetup::Provider {
            provider,
            time_provider,
        });
        self
    }

    /// Set the bounded origin capacity for `embedded-tls` session resumption
    /// built from [`embedded_tls_provider`](Self::embedded_tls_provider)
    /// (defaults to `4` origins, up to 4 TLS 1.3 tickets each; pass `0` to
    /// disable TLS session resumption).
    #[cfg(embedded_tls)]
    #[must_use]
    pub const fn embedded_tls_session_cache_capacity(mut self, capacity: usize) -> Self {
        self.embedded_tls_session_cache = Some(capacity);
        self
    }

    /// Route every connection through the unix domain socket at `path` — the
    /// `curl --unix-socket` model: request URIs stay ordinary
    /// `http(s)://host/path`, so `Host` headers and TLS server names keep
    /// their usual meaning, and an `https` request wraps the socket's byte
    /// stream in TLS.
    ///
    /// Proxy rules do not apply: no proxy can reach a local socket. The
    /// hyper and curl backends serve such a transport; `URLSession` cannot
    /// and reports an error per request.
    #[cfg(unix_socket)]
    #[must_use]
    pub fn unix_socket(mut self, path: impl Into<PathBuf>) -> Self {
        self.unix_socket = Some(path.into());
        self
    }

    /// The default bound on a request's wait for a connection, which a
    /// request's own [`Timeouts::connect`] overrides: a pooled connection, or
    /// one a dial opens (resolving the host, the TCP connect, every address
    /// happy eyeballs races, a proxy's TLS handshake and `CONNECT` tunnel or
    /// SOCKS5 handshake, and the origin's TLS handshake, together; for
    /// HTTP/3, the QUIC handshake). A wait that runs out fails with
    /// [`Error::Timeout`] holding
    /// [`TimedOut::Connect`](crate::TimedOut::Connect) and the phase the
    /// connection was in. A dial itself stops only once no request waiting
    /// for it has time left.
    ///
    /// Off unless set. Applied by `NativeBackend` and `WasiBackend`.
    #[cfg(transport_timeouts)]
    #[must_use]
    pub const fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.timeouts.connect = Some(timeout);
        self
    }

    /// The default bound on the wait for a response head, which a request's
    /// own [`Deadlines::response_head`](http_kit::Deadlines::response_head)
    /// overrides, on an HTTP/1.1 connection over any route (direct, TLS, a
    /// proxy's tunnel, a unix domain socket). It starts when the connection
    /// takes the request, interim `1xx` responses included. HTTP/3 reads
    /// take the same deadline from the request.
    ///
    /// A wait that runs out closes the connection and fails the request
    /// with [`Error::Timeout`] holding
    /// [`TimedOut::ResponseHead`](crate::TimedOut::ResponseHead), never
    /// retried since the server may have the request.
    ///
    /// Off unless set. Applied by `NativeBackend` and `WasiBackend`.
    #[cfg(transport_timeouts)]
    #[must_use]
    pub const fn response_head_timeout(mut self, timeout: Duration) -> Self {
        self.timeouts = self.timeouts.with_response_head(timeout);
        self
    }

    /// The default bound on each wait for more of a response body, which a
    /// request's own [`Deadlines::body_idle`](http_kit::Deadlines::body_idle)
    /// overrides. Every read that yields data starts the next wait afresh,
    /// so a slow body that keeps arriving takes as long as it needs. The
    /// bound is on the socket, not on a consumer slow to read the body.
    ///
    /// A wait that runs out closes the connection, and the body's read fails
    /// with [`TimedOut::BodyIdle`](crate::TimedOut::BodyIdle) once it
    /// reaches a [`crate::Error`]. An idle pooled connection is not waiting
    /// and is never timed, and a stream a `101` handed over
    /// (`Switched`) belongs to its owner and is not timed either.
    ///
    /// Off unless set. Applied by `NativeBackend` and `WasiBackend`.
    #[cfg(transport_timeouts)]
    #[must_use]
    pub const fn body_idle_timeout(mut self, timeout: Duration) -> Self {
        self.timeouts = self.timeouts.with_body_idle(timeout);
        self
    }

    /// Keep the OneCRL blocklist current past the
    /// compiled baseline: every `interval`, fetch the
    /// Remote Settings changes since the newest record
    /// seen, add them to the lookup, and persist them
    /// under `dirs::cache_dir()/zenwave/onecrl/` so the
    /// next process starts from them. On Android the
    /// cache directory is the app's `Context.getCacheDir()`.
    #[cfg(onecrl_refresh)]
    #[must_use]
    pub const fn onecrl_refresh(mut self, interval: Duration) -> Self {
        self.onecrl.interval = Some(interval);
        self
    }

    /// Point OneCRL refresh at `endpoint`, persisting under `cache_dir`
    /// instead of the platform cache directory — a constructor for tests,
    /// not a runtime hook.
    #[cfg(all(onecrl_refresh, test))]
    #[must_use]
    pub(crate) fn onecrl_refresh_endpoint(
        mut self,
        endpoint: &str,
        cache_dir: std::path::PathBuf,
    ) -> Self {
        endpoint.clone_into(&mut self.onecrl.endpoint);
        self.onecrl.cache_dir = Some(cache_dir);
        self
    }

    /// Resolve through `config` instead of the system resolver
    /// configuration — a constructor for tests, not a runtime hook.
    #[cfg(all(https_lookup, not(target_os = "android")))]
    #[allow(dead_code)] // only the h3 discovery tests override the configuration
    #[must_use]
    pub(crate) fn dns_config(mut self, config: dns::Config) -> Self {
        self.dns = Some(config);
        self
    }

    /// Load trust material and configure the TLS engine.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when a certificate cannot be parsed, the
    /// platform trust store cannot be initialised or the TLS engine cannot
    /// be configured. With OneCRL refresh enabled it also fails with
    /// [`ConfigError::OneCrl`](crate::ConfigError::OneCrl) when the platform
    /// has no cache directory for the persisted additions.
    #[cfg(native)]
    pub fn build(self) -> Result<Transport, Error> {
        {
            // Resolving the refresh plan here — not on the refresher thread —
            // lets `build` report a missing cache directory.
            #[cfg(onecrl_refresh)]
            let refresh = self.onecrl.resolve()?.map(|plan| {
                (
                    plan,
                    Arc::new(arc_swap::ArcSwap::from_pointee(onecrl::Additions::default())),
                )
            });
            #[cfg(tls_engine)]
            let tls = tls::TlsConnector::new(
                &self.extra_roots,
                // Without a refresher the compiled table is the whole list.
                #[cfg(all(onecrl, not(onecrl_refresh)))]
                None,
                #[cfg(onecrl_refresh)]
                refresh.as_ref().map(|(_, additions)| Arc::clone(additions)),
                #[cfg(all(test, tls_rustls))]
                self.verifier_wrap,
            )?;
            #[cfg(feature = "curl-backend")]
            let ca_bundle = if self.extra_roots.is_empty() {
                None
            } else {
                Some(ca_bundle::platform_roots_with(&self.extra_roots)?)
            };
            // HTTPS records only feed HTTP/3 discovery: a host without a
            // resolver configuration (minimal containers, musl static
            // binaries) still resolves names through `getaddrinfo`, so
            // `build` records the failure and `https_record` reports it
            // per lookup.
            #[cfg(all(https_lookup, not(target_os = "android")))]
            let dns_explicit = self.dns.is_some();
            #[cfg(all(https_lookup, not(target_os = "android")))]
            let dns = self.dns.unwrap_or_else(|| {
                let config = dns::Config::system();
                if let dns::Config::Unavailable(reason) = &config {
                    tracing::warn!("system DNS resolver configuration unavailable: {reason}");
                }
                config
            });
            #[cfg(all(https_lookup, target_os = "android"))]
            let dns = dns::Config;
            #[cfg(reactor)]
            let path_monitor = self.path_monitor.unwrap_or_else(PathMonitor::system);
            #[cfg(reactor)]
            let initial_generation = path_monitor.snapshot().generation;
            #[cfg(embedded_tls)]
            let embedded_tls = build_embedded_tls(
                self.embedded_tls,
                &self.extra_roots,
                self.embedded_tls_session_cache
                    .unwrap_or(DEFAULT_EMBEDDED_TLS_SESSION_CACHE_CAPACITY),
            )?;
            let transport = Transport {
                inner: Arc::new(Inner {
                    proxy: self.proxy.unwrap_or_else(Proxy::system),
                    extra_roots: self.extra_roots,
                    #[cfg(unix_socket)]
                    unix_socket: self.unix_socket,
                    #[cfg(transport_timeouts)]
                    timeouts: self.timeouts,
                    #[cfg(feature = "curl-backend")]
                    ca_bundle,
                    #[cfg(tls_engine)]
                    tls,
                    #[cfg(embedded_tls)]
                    embedded_tls,
                    #[cfg(all(connector, feature = "hyper-backend"))]
                    pool: pool::Pool::new(),
                    #[cfg(quic_endpoint)]
                    quic: once_cell::sync::OnceCell::new(),
                    #[cfg(all(reactor, quic_endpoint))]
                    quic_watcher_stop: std::sync::Mutex::new(None),
                    #[cfg(all(https_lookup, not(target_os = "android")))]
                    dns: std::sync::RwLock::new(dns),
                    #[cfg(all(https_lookup, not(target_os = "android")))]
                    dns_explicit,
                    #[cfg(all(https_lookup, target_os = "android"))]
                    dns,
                    #[cfg(all(https_lookup, not(target_os = "android")))]
                    resolver: std::sync::Mutex::new(None),
                    #[cfg(reactor)]
                    path_monitor,
                    #[cfg(reactor)]
                    observed_generation: std::sync::atomic::AtomicU64::new(initial_generation),
                    #[cfg(reactor)]
                    waits_for_connectivity: self.waits_for_connectivity,
                    #[cfg(reactor)]
                    mptcp: self.mptcp,
                    #[cfg(all(native_backend, feature = "native-compio"))]
                    native_compio: std::sync::OnceLock::new(),
                    #[cfg(all(native_backend, feature = "native-tokio"))]
                    native_tokio: std::sync::OnceLock::new(),
                }),
            };
            // The refresher holds a `Weak`; spawning after `inner` exists also
            // covers the thread failing to start as a build error.
            #[cfg(onecrl_refresh)]
            if let Some((plan, additions)) = refresh {
                onecrl::refresh::spawn(&transport.inner, additions, plan)?;
            }
            Ok(transport)
        }
    }

    /// Build the transport.
    ///
    /// # Errors
    ///
    /// On `embedded-tls` builds, returns [`Error::Config`] when trust anchors
    /// or protocol versions cannot be configured; infallible on browser and
    /// WASI targets.
    #[cfg(not(native))]
    #[allow(clippy::missing_const_for_fn)]
    pub fn build(self) -> Result<Transport, Error> {
        #[cfg(embedded_tls)]
        let embedded_tls = build_embedded_tls(
            self.embedded_tls,
            &self.extra_roots,
            self.embedded_tls_session_cache
                .unwrap_or(DEFAULT_EMBEDDED_TLS_SESSION_CACHE_CAPACITY),
        )?;
        Ok(Transport {
            #[cfg(any(wasi_backend, embedded_backend))]
            timeouts: self.timeouts,
            #[cfg(embedded_tls)]
            embedded_tls,
        })
    }
}

/// Default bounded origin count for embedded TLS session resumption.
#[cfg(embedded_tls)]
const DEFAULT_EMBEDDED_TLS_SESSION_CACHE_CAPACITY: usize = 4;

/// Bounded `no_std + alloc` [`rustls::client::ClientSessionStore`] implemented
/// directly against the feature-invariant trait so Cargo feature unification of
/// `rustls/std` in downstream dependency graphs never changes its constructor.
#[cfg(embedded_tls)]
mod embedded_session_store {
    use alloc::{collections::VecDeque, vec::Vec};
    use core::fmt;

    use rustls::{
        NamedGroup,
        client::{ClientSessionStore, Tls12ClientSessionValue, Tls13ClientSessionValue},
    };
    use rustls_pki_types::ServerName;

    const MAX_TICKETS_PER_ORIGIN: usize = 4;

    struct OriginEntry {
        name: ServerName<'static>,
        kx_hint: Option<NamedGroup>,
        tls12: Option<Tls12ClientSessionValue>,
        tls13: VecDeque<Tls13ClientSessionValue>,
    }

    impl OriginEntry {
        fn new(name: ServerName<'static>) -> Self {
            Self {
                name,
                kx_hint: None,
                tls12: None,
                tls13: VecDeque::with_capacity(MAX_TICKETS_PER_ORIGIN),
            }
        }
    }

    pub struct BoundedSessionStore {
        max_origins: usize,
        entries: async_lock::Mutex<Vec<OriginEntry>>,
    }

    impl BoundedSessionStore {
        pub fn new(max_origins: usize) -> Self {
            Self {
                max_origins,
                entries: async_lock::Mutex::new(Vec::with_capacity(max_origins)),
            }
        }

        fn touch<'a>(
            entries: &'a mut Vec<OriginEntry>,
            max_origins: usize,
            server_name: ServerName<'static>,
        ) -> Option<&'a mut OriginEntry> {
            if max_origins == 0 {
                return None;
            }
            if let Some(idx) = entries.iter().position(|e| e.name == server_name) {
                let entry = entries.remove(idx);
                entries.push(entry);
            } else {
                if entries.len() >= max_origins {
                    entries.remove(0);
                }
                entries.push(OriginEntry::new(server_name));
            }
            entries.last_mut()
        }
    }

    impl fmt::Debug for BoundedSessionStore {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("BoundedSessionStore")
                .field("max_origins", &self.max_origins)
                .finish_non_exhaustive()
        }
    }

    impl ClientSessionStore for BoundedSessionStore {
        fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
            if let Some(mut guard) = self.entries.try_lock()
                && let Some(entry) = Self::touch(&mut guard, self.max_origins, server_name)
            {
                entry.kx_hint = Some(group);
            }
        }

        fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
            self.entries
                .try_lock()?
                .iter()
                .find(|e| e.name == *server_name)
                .and_then(|e| e.kx_hint)
        }

        fn set_tls12_session(
            &self,
            server_name: ServerName<'static>,
            value: Tls12ClientSessionValue,
        ) {
            if let Some(mut guard) = self.entries.try_lock()
                && let Some(entry) = Self::touch(&mut guard, self.max_origins, server_name)
            {
                entry.tls12 = Some(value);
            }
        }

        fn tls12_session(&self, server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
            self.entries
                .try_lock()?
                .iter()
                .find(|e| e.name == *server_name)
                .and_then(|e| e.tls12.clone())
        }

        fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
            if let Some(mut guard) = self.entries.try_lock()
                && let Some(entry) = guard.iter_mut().find(|e| e.name == *server_name)
            {
                entry.tls12 = None;
            }
        }

        fn insert_tls13_ticket(
            &self,
            server_name: ServerName<'static>,
            value: Tls13ClientSessionValue,
        ) {
            if let Some(mut guard) = self.entries.try_lock()
                && let Some(entry) = Self::touch(&mut guard, self.max_origins, server_name)
            {
                if entry.tls13.len() >= MAX_TICKETS_PER_ORIGIN {
                    entry.tls13.pop_front();
                }
                entry.tls13.push_back(value);
            }
        }

        fn take_tls13_ticket(
            &self,
            server_name: &ServerName<'static>,
        ) -> Option<Tls13ClientSessionValue> {
            self.entries
                .try_lock()?
                .iter_mut()
                .find(|e| e.name == *server_name)?
                .tls13
                .pop_back()
        }
    }
}

#[cfg(embedded_tls)]
fn build_embedded_tls(
    setup: Option<EmbeddedTlsSetup>,
    extra_roots: &[CertificateDer<'static>],
    session_cache_capacity: usize,
) -> Result<Option<Arc<rustls::ClientConfig>>, Error> {
    match setup {
        None => Ok(None),
        Some(EmbeddedTlsSetup::Config(config)) => Ok(Some(config)),
        Some(EmbeddedTlsSetup::Provider {
            provider,
            time_provider,
        }) => {
            let mut roots = rustls::RootCertStore::empty();
            for cert in extra_roots {
                roots
                    .add(cert.clone())
                    .map_err(|err| Error::trust_store(Cause::Rustls(err)))?;
            }
            if roots.is_empty() {
                return Err(Error::trust_store(Cause::Detail(
                    "embedded TLS needs at least one root certificate".to_owned(),
                )));
            }
            let mut config = rustls::ClientConfig::builder_with_details(provider, time_provider)
                .with_safe_default_protocol_versions()
                .map_err(Error::tls_config)?
                .with_root_certificates(roots)
                .with_no_client_auth();
            config.resumption = if session_cache_capacity == 0 {
                rustls::client::Resumption::disabled()
            } else {
                rustls::client::Resumption::store(Arc::new(
                    embedded_session_store::BoundedSessionStore::new(session_cache_capacity),
                ))
            };
            config.alpn_protocols.push(b"http/1.1".to_vec());
            Ok(Some(Arc::new(config)))
        }
    }
}
