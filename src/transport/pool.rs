//! The per-origin connection pool every hyper backend shares through its
//! [`Transport`](crate::Transport).
//!
//! `zenwave::get()` and friends build a client per call, so pooling lives on
//! the transport: one table keyed by [`Origin`]. An entry remembers the
//! protocol the origin was found to speak, holds a set of idle HTTP/1.1
//! senders leased out exclusively, and — with the `http2` feature — the one
//! h2 handle every request clones. Dead and expired idle connections are
//! evicted lazily at checkout; there is no sweeper task. The Alt-Svc /
//! HTTPS-RR knowledge and the h3 handle join the entry in #69 as plain
//! additional fields.

#[cfg(feature = "http2")]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use super::connect::{Protocol, Via};
#[cfg(http3)]
pub use super::discovery::HttpsRr;
#[cfg(http3)]
use super::discovery::{H3Knowledge, joined_alt_svc};
#[cfg(http3)]
use crate::backend::h3::H3Connection;
use async_lock::{MutexGuardArc, Semaphore, SemaphoreGuardArc};
use http::{Request, Response, uri::Scheme};
#[cfg(feature = "http2")]
use hyper::client::conn::http2;
use hyper::{
    body::Incoming,
    client::conn::{TrySendError, http1},
};

pub use super::route::{IDLE_TIMEOUT, MAX_H1_PER_ORIGIN};

/// The connection table a [`Transport`](crate::Transport) owns, keyed by
/// origin. Backends built over the same transport check out of it together.
pub struct Pool {
    origins: Mutex<HashMap<Origin, Arc<OriginEntry>>>,
    idle_timeout: Duration,
    /// Monotonic network generation; bumped whenever the active network path
    /// switches so pre-switch idle/pooled connections are evicted and not
    /// parked back into the pool.
    generation: AtomicU64,
}

pub use super::route::Origin;

/// Per-origin connection state. The synchronous mutexes are never held
/// across an `.await`; `dialing` and `h1_slots` are the only async waits.
pub struct OriginEntry {
    /// Idle h1 senders, each an exclusive checkout. Idle connections hold no
    /// slot permit — the slot is freed when the connection is parked — so
    /// `h1_idle.len()` never exceeds the number of free slots.
    h1_idle: Mutex<Vec<IdleH1>>,
    /// `MAX_H1_PER_ORIGIN` permits, one per leased or dialing h1 connection.
    /// A parked idle connection holds none and re-acquires one at checkout.
    h1_slots: Arc<Semaphore>,
    /// The origin's shared h2 handle; clones multiplex over one connection.
    #[cfg(feature = "http2")]
    h2: Mutex<Option<H2Handle>>,
    /// The protocol the origin speaks: `Some` once a dial negotiated it, or
    /// immediately for plaintext — `http` has no ALPN, so it can only be h1.
    /// A known-h1 origin dials in parallel under `h1_slots` while anything
    /// else serializes on `dialing`.
    protocol: Mutex<Option<Protocol>>,
    /// The origin's shared h3 handle; clones multiplex over one QUIC
    /// connection. Like h2, concurrent dials coalesce through `dialing`.
    /// Unlike h2 the handle also expires: keep-alive packets stop the QUIC
    /// idle timeout closing a quiet connection, so `idle_timeout` below
    /// bounds how long it may sit unused.
    #[cfg(http3)]
    h3: Mutex<Option<PooledH3>>,
    /// The pool's idle window, cached here so `insert_h3` — reached without
    /// a `Pool` handle — applies the same bound the checkouts do.
    #[cfg(http3)]
    idle_timeout: Duration,
    /// What is known about the origin's HTTP/3: `Alt-Svc`, the HTTPS record,
    /// discovery and backoff.
    #[cfg(http3)]
    knowledge: Mutex<H3Knowledge>,
    /// Held while dialing an origin that is or may be h2, so concurrent first
    /// requests open one connection instead of N.
    dialing: Arc<async_lock::Mutex<()>>,
    /// Current network generation mirrored from [`Pool::generation`].
    generation: AtomicU64,
}

/// The in-flight HTTPS record lookup [`OriginEntry::begin_h3_discovery`]
/// marked. Dropping the guard — on success, on failure, or when the spawned
/// lookup future is dropped with a shutting-down executor — returns the
/// entry's discovery state to `Done`, so a lost lookup can never wedge the
/// origin into `InFlight` forever.
#[cfg(http3)]
pub struct DiscoveryGuard(Arc<OriginEntry>);

#[cfg(http3)]
impl DiscoveryGuard {
    /// Store the lookup's answer and end discovery: the guard drops at the
    /// end of this call, marking the entry `Done`.
    pub(crate) fn insert_https_rr(self, rr: HttpsRr) {
        self.0.knowledge().end_discovery(Some(rr));
    }
}

#[cfg(http3)]
impl Drop for DiscoveryGuard {
    fn drop(&mut self) {
        self.0.knowledge().end_discovery(None);
    }
}

impl OriginEntry {
    fn new(origin: &Origin, generation: u64, #[cfg(http3)] idle_timeout: Duration) -> Self {
        Self {
            h1_idle: Mutex::new(Vec::new()),
            h1_slots: Arc::new(Semaphore::new(MAX_H1_PER_ORIGIN)),
            #[cfg(feature = "http2")]
            h2: Mutex::new(None),
            protocol: Mutex::new((origin.scheme == Scheme::HTTP).then_some(Protocol::Http1)),
            #[cfg(http3)]
            h3: Mutex::new(None),
            #[cfg(http3)]
            idle_timeout,
            #[cfg(http3)]
            knowledge: Mutex::new(H3Knowledge::new(origin.port)),
            dialing: Arc::new(async_lock::Mutex::new(())),
            generation: AtomicU64::new(generation),
        }
    }

    /// Whether the entry still holds a usable connection — an idle h1 sender
    /// that is neither closed nor expired, or a live h2/h3 handle. Dead and
    /// expired connections are evicted along the way. Connections leased
    /// out or still dialing do not appear here; they keep the entry alive
    /// through their own `Arc` instead.
    fn has_live_connections(&self, idle_timeout: Duration) -> bool {
        {
            let mut idle = self.h1_idle.lock().expect("pool state poisoned");
            idle.retain(|idle| {
                !idle.sender.is_closed() && idle.idle_since.elapsed() < idle_timeout
            });
            if !idle.is_empty() {
                return true;
            }
        }
        #[cfg(feature = "http2")]
        {
            let mut h2 = self.h2.lock().expect("pool state poisoned");
            if h2.as_ref().is_some_and(|handle| !handle.usable()) {
                *h2 = None;
            }
            if h2.is_some() {
                return true;
            }
        }
        #[cfg(http3)]
        let live = self.has_live_h3();
        #[cfg(not(http3))]
        let live = false;
        live
    }

    /// Whether the entry holds a usable h3 handle or h3 knowledge the next
    /// request would need: an unexpired Alt-Svc or HTTPS answer — a negative
    /// one included — or an active QUIC backoff, all of which suppress work
    /// the request would otherwise repeat. Dead handles and expired values
    /// are evicted as they are read.
    #[cfg(http3)]
    fn has_live_h3(&self) -> bool {
        let live = {
            let mut h3 = self.h3.lock().expect("pool state poisoned");
            if h3
                .as_ref()
                .is_some_and(|pooled| pooled.evictable(&self.idle_timeout))
            {
                *h3 = None;
            }
            h3.is_some()
        };
        live || self.knowledge().is_live(Instant::now())
    }

    /// The origin's h3 knowledge. The lock is never held across an await.
    #[cfg(http3)]
    fn knowledge(&self) -> std::sync::MutexGuard<'_, H3Knowledge> {
        self.knowledge.lock().expect("pool state poisoned")
    }

    /// The UDP port an h3 dial to this origin should race for; see
    /// [`H3Knowledge::candidate`].
    #[cfg(http3)]
    fn h3_candidate(&self, now: Instant) -> Option<u16> {
        self.knowledge().candidate(now)
    }

    /// Store a response's `Alt-Svc` value; see
    /// [`H3Knowledge::insert_alt_svc`].
    #[cfg(http3)]
    pub(crate) fn insert_alt_svc(&self, origin_host: &str, value: &str, now: Instant) {
        self.knowledge().insert_alt_svc(origin_host, value, now);
    }

    /// Store the `Alt-Svc` fields of a response's `headers`, joined as one
    /// list.
    #[cfg(http3)]
    pub(crate) fn record_alt_svc(&self, origin_host: &str, headers: &http::HeaderMap) {
        if let Some(joined) = joined_alt_svc(headers) {
            self.insert_alt_svc(origin_host, &joined, Instant::now());
        }
    }

    /// Mark an HTTPS record lookup in flight and hand out the guard that
    /// owns it, when one is owed — none issued, or the cached answer is
    /// stale. `None` means a lookup is running or the fresh answer stands.
    #[cfg(http3)]
    pub(crate) fn begin_h3_discovery(self: &Arc<Self>, now: Instant) -> Option<DiscoveryGuard> {
        self.knowledge()
            .begin_discovery(now)
            .then(|| DiscoveryGuard(self.clone()))
    }

    /// Cache an HTTPS record answer, as a finished lookup would — tests seed
    /// discovery with it.
    #[cfg(all(http3, test))]
    pub(crate) fn insert_https_rr(&self, rr: HttpsRr) {
        self.knowledge().insert_https_rr(rr);
    }

    /// The cached HTTPS record answer — tests read it to see discovery ran.
    #[cfg(all(http3, test))]
    pub(crate) fn https_rr(&self) -> Option<HttpsRr> {
        self.knowledge().https_rr()
    }

    /// A QUIC handshake to this origin failed; no h3 attempt until the
    /// backoff lapses.
    #[cfg(http3)]
    pub(crate) fn mark_h3_broken(&self, now: Instant) {
        self.knowledge().mark_broken(now);
    }

    /// When QUIC backoff ends for this origin, if it is active — tests read
    /// it to see a failed handshake put the origin into backoff.
    #[cfg(all(http3, test))]
    pub(crate) fn h3_broken_until(&self) -> Option<Instant> {
        self.knowledge().broken_until()
    }

    /// How long a racing QUIC dial is given to finish.
    #[cfg(http3)]
    pub(crate) fn h3_connect_timeout(&self) -> Duration {
        self.knowledge().connect_timeout()
    }

    /// Override the QUIC dial deadline and failure backoff — the race tests
    /// shorten the deadline so a dead UDP port falls back fast.
    #[cfg(all(http3, test))]
    pub(crate) fn set_h3_timeouts(&self, connect_timeout: Duration, backoff: Duration) {
        self.knowledge().set_timeouts(connect_timeout, backoff);
    }

    /// Store `connection` as the origin's shared h3 handle unless a live,
    /// unexpired one is already stored — a second racer's win replaces only
    /// a dead or idle-bound handle.
    #[cfg(http3)]
    pub(crate) fn insert_h3(&self, connection: H3Connection) {
        let mut h3 = self.h3.lock().expect("pool state poisoned");
        if h3
            .as_ref()
            .is_none_or(|pooled| pooled.evictable(&self.idle_timeout))
        {
            *h3 = Some(PooledH3 {
                connection,
                idle_since: Instant::now(),
            });
        }
    }

    /// The stored h3 handle, if any — tests observe whether a dead one was
    /// evicted at checkout.
    #[cfg(all(http3, test))]
    pub(crate) fn h3_connection(&self) -> Option<H3Connection> {
        self.h3
            .lock()
            .expect("pool state poisoned")
            .as_ref()
            .map(|pooled| pooled.connection.clone())
    }
}

impl fmt::Debug for OriginEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OriginEntry").finish_non_exhaustive()
    }
}

/// An h1 connection resting between requests. It holds no slot permit: the
/// slot goes back to `h1_slots` when the connection is parked and is
/// re-acquired when it is leased again.
struct IdleH1 {
    sender: http1::SendRequest<http_kit::Body>,
    /// How the connection was reached; reapplied to every reused request.
    via: Via,
    idle_since: Instant,
}

/// Whether [`Pool::checkout`] may reuse a pooled connection.
pub enum Reuse {
    /// Anything pooled is fair game: a live h2 handle or an idle h1
    /// connection.
    Pooled,
    /// Nothing pooled: dial a fresh connection. The one retry after a
    /// pooled connection refused a request goes out this way — reusing
    /// another connection from the same pool could hit the same failure.
    FreshDial,
}

/// Whether a checkout may serve or dial HTTP/3 for the origin. The pool
/// never sees proxy rules — the caller computes this once per request.
#[cfg(http3)]
#[derive(Clone, Copy, Debug)]
pub enum H3 {
    /// The request reaches the origin directly: a known h3-capable origin
    /// upgrades on this checkout.
    Allowed,
    /// The request goes through a proxy or is plaintext: QUIC is never
    /// dialed and a pooled h3 handle is never handed out.
    Blocked,
}

/// What [`Pool::checkout`] found for an origin.
pub enum Checkout {
    /// A clone of the origin's live h3 handle, ready to send.
    #[cfg(http3)]
    H3(H3Connection),
    /// A clone of the origin's live h2 handle, ready to send.
    #[cfg(feature = "http2")]
    H2(H2Handle),
    /// An idle h1 connection, exclusively leased until the response body ends.
    H1(H1Lease),
    /// Nothing reusable: dial a new connection holding this permit.
    /// `h3_port` is the UDP port the dial should race a QUIC handshake on —
    /// `Some` when the origin has advertised h3.
    Dial {
        /// The permit the dial's outcome is recorded under.
        permit: DialPermit,
        /// The advertised h3 port, when the origin is known to speak h3.
        #[cfg(http3)]
        h3_port: Option<u16>,
    },
}

#[cfg(http3)]
impl Checkout {
    /// The port a `Dial` should race a QUIC handshake on, if the origin has
    /// advertised h3.
    pub(crate) const fn h3_port(&self) -> Option<u16> {
        match self {
            Self::Dial { h3_port, .. } => *h3_port,
            _ => None,
        }
    }
}

impl fmt::Debug for Checkout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(http3)]
            Self::H3(_) => f.write_str("Checkout::H3"),
            #[cfg(feature = "http2")]
            Self::H2(_) => f.write_str("Checkout::H2"),
            Self::H1(_) => f.write_str("Checkout::H1"),
            Self::Dial { .. } => f.write_str("Checkout::Dial"),
        }
    }
}

/// An h1 connection leased from the pool. Returned to the origin's idle set
/// by [`release`](Self::release) — which the backend calls when the response
/// body ends or is dropped — or dropped, closing the connection and freeing
/// its slot.
pub struct H1Lease {
    sender: http1::SendRequest<http_kit::Body>,
    entry: Arc<OriginEntry>,
    via: Via,
    permit: SemaphoreGuardArc,
    generation: u64,
}

impl H1Lease {
    /// How the leased connection was reached: origin-form requests when
    /// `Direct`, absolute-form plus `Proxy-Authorization` through a proxy.
    pub const fn via(&self) -> &Via {
        &self.via
    }

    /// Send `request` on the leased connection. On success the response comes
    /// back with the lease — the connection stays out of the pool until it is
    /// released or dropped. On failure the lease is consumed, freeing its
    /// slot; when the connection refused the request before anything was
    /// written, the request comes back inside the error
    /// (`TrySendError::take_message`) so it can go out on a fresh dial.
    // The `Err` variant is large because it can carry the unsent request,
    // which is exactly the payload the caller needs for a retry.
    #[allow(clippy::result_large_err)]
    pub async fn send(
        mut self,
        request: Request<http_kit::Body>,
    ) -> Result<(Response<Incoming>, Self), TrySendError<Request<http_kit::Body>>> {
        self.sender
            .try_send_request(request)
            .await
            .map(|response| (response, self))
    }

    /// Return the connection to the origin's idle set; a dead one is
    /// discarded instead. The slot permit is freed either way.
    pub fn release(self) {
        let Self {
            sender,
            entry,
            via,
            permit,
            generation,
        } = self;
        // The lock is never held across an await, so a healthy connection is
        // always parked — never dropped because the mutex happened to be
        // contended. Connections opened before a network switch are discarded
        // instead of parked onto the new path.
        if !sender.is_closed() && generation == entry.generation.load(Ordering::Acquire) {
            entry
                .h1_idle
                .lock()
                .expect("pool state poisoned")
                .push(IdleH1 {
                    sender,
                    via,
                    idle_since: Instant::now(),
                });
        }
        drop(permit);
    }
}

impl fmt::Debug for H1Lease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("H1Lease").finish_non_exhaustive()
    }
}

/// The right to dial one connection to an origin, handed out by
/// [`Pool::checkout`] when nothing was reusable. Passed to
/// [`Pool::insert_h1`], [`Pool::insert_h2`] or [`Pool::insert_h3`] once the
/// dial's handshake has learned the protocol, or dropped on failure so the
/// next waiter dials.
pub struct DialPermit {
    entry: Arc<OriginEntry>,
    hold: DialHold,
    generation: u64,
}

#[cfg(http3)]
impl DialPermit {
    /// The origin state this permit dials under — the backend hands it to the
    /// detached QUIC loser so a finished handshake still lands in the pool.
    pub(crate) fn entry(&self) -> Arc<OriginEntry> {
        self.entry.clone()
    }
}

/// What a [`DialPermit`] keeps held while the dial runs.
enum DialHold {
    /// `dialing`: the origin is or may be h2, so this dial's result serves
    /// every waiter queued on the lock.
    Coalesced(MutexGuardArc<()>),
    /// One `h1_slots` permit: the origin is known to speak h1.
    H1(SemaphoreGuardArc),
}

impl fmt::Debug for DialPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DialPermit").finish_non_exhaustive()
    }
}

impl Pool {
    /// An empty pool with the default idle timeout.
    #[allow(clippy::missing_const_for_fn)] // `HashMap::new` is not const on this toolchain
    pub fn new() -> Self {
        Self {
            origins: Mutex::new(HashMap::new()),
            idle_timeout: IDLE_TIMEOUT,
            generation: AtomicU64::new(0),
        }
    }

    /// Evicts stale idle HTTP/1.1 and pooled HTTP/2 connections and clears
    /// stale HTTP/3 discovery backoff after a network transition to
    /// `generation`. Live HTTP/3 connections are left for `quinn::Endpoint::rebind`
    /// to migrate.
    pub(crate) fn on_network_change(&self, generation: u64) {
        self.generation.store(generation, Ordering::Release);
        let origins = self.origins.lock().expect("pool state poisoned");
        for entry in origins.values() {
            entry.generation.store(generation, Ordering::Release);
            entry.h1_idle.lock().expect("pool state poisoned").clear();
            #[cfg(feature = "http2")]
            {
                let h2_handle = entry.h2.lock().expect("pool state poisoned").take();
                if let Some(handle) = h2_handle {
                    handle.flag_going_away();
                }
            }
            #[cfg(http3)]
            entry.knowledge().reset_for_network_change();
        }
    }

    /// Check out a connection for `origin`: a clone of a live h3 or h2
    /// handle, a lease on an idle h1 connection, or a [`DialPermit`] to dial
    /// a new one. `reuse` says whether pooled connections may be reused;
    /// `FreshDial` skips them so the retry after a refused request opens a
    /// new connection. `h3` — computed by the caller from the proxy rules —
    /// gates every h3 path: an origin that has advertised h3 yields a dial
    /// whose permit carries the QUIC port to race, even when idle TCP
    /// connections could serve the request instead.
    pub async fn checkout(&self, origin: Origin, reuse: Reuse, #[cfg(http3)] h3: H3) -> Checkout {
        let entry = self.entry(&origin);
        let pooled = matches!(reuse, Reuse::Pooled);
        loop {
            #[cfg(http3)]
            if matches!(h3, H3::Allowed) {
                if pooled && let Some(connection) = live_h3(&entry) {
                    return Checkout::H3(connection);
                }
                if entry.h3_candidate(Instant::now()).is_some() {
                    // The origin advertised h3: this checkout dials even when
                    // a TCP connection could answer — the dial races QUIC
                    // against it. `dialing` coalesces concurrent upgrades; a
                    // waiter re-checks and finds the stored handle.
                    let dialing = entry.dialing.lock_arc().await;
                    if pooled && let Some(connection) = live_h3(&entry) {
                        return Checkout::H3(connection);
                    }
                    match entry.h3_candidate(Instant::now()) {
                        Some(h3_port) => {
                            let generation = entry.generation.load(Ordering::Acquire);
                            return Checkout::Dial {
                                permit: DialPermit {
                                    entry,
                                    hold: DialHold::Coalesced(dialing),
                                    generation,
                                },
                                h3_port: Some(h3_port),
                            };
                        }
                        // A dial we waited on marked QUIC broken or the
                        // advertisement expired — fall through to TCP.
                        None => drop(dialing),
                    }
                }
            }
            #[cfg(feature = "http2")]
            if pooled && let Some(handle) = live_h2(&entry) {
                return Checkout::H2(handle);
            }
            // An idle h1 connection exists only after `insert_h1` recorded
            // the protocol, so `h1_idle` only has to be consulted on the
            // known-h1 path.
            if matches!(
                *entry.protocol.lock().expect("pool state poisoned"),
                Some(Protocol::Http1)
            ) {
                // A known-h1 origin: h1 connections are exclusive, so
                // parallel requests dial in parallel up to the slot limit,
                // then wait for a connection to come back. The slot is
                // acquired first and pairs with a parked connection if one
                // is reusable, or with the dial's permit otherwise.
                let permit = entry.h1_slots.acquire_arc().await;
                if !pooled {
                    let generation = entry.generation.load(Ordering::Acquire);
                    return Checkout::Dial {
                        permit: DialPermit {
                            entry,
                            hold: DialHold::H1(permit),
                            generation,
                        },
                        #[cfg(http3)]
                        h3_port: None,
                    };
                }
                match self.lease_idle(&entry, permit).await {
                    Ok(lease) => return Checkout::H1(lease),
                    Err(permit) => {
                        let generation = entry.generation.load(Ordering::Acquire);
                        return Checkout::Dial {
                            permit: DialPermit {
                                entry,
                                hold: DialHold::H1(permit),
                                generation,
                            },
                            #[cfg(http3)]
                            h3_port: None,
                        };
                    }
                }
            }

            // A new or h2-speaking origin: `dialing` coalesces concurrent
            // dials so one handshake serves every waiter.
            let dialing = entry.dialing.lock_arc().await;
            #[cfg(feature = "http2")]
            if pooled && let Some(handle) = live_h2(&entry) {
                return Checkout::H2(handle);
            }
            if matches!(
                *entry.protocol.lock().expect("pool state poisoned"),
                Some(Protocol::Http1)
            ) {
                // The dial ahead of this one learned the origin speaks h1;
                // take the semaphore path instead of holding `dialing`.
                drop(dialing);
                continue;
            }
            let generation = entry.generation.load(Ordering::Acquire);
            return Checkout::Dial {
                permit: DialPermit {
                    entry,
                    hold: DialHold::Coalesced(dialing),
                    generation,
                },
                #[cfg(http3)]
                h3_port: None,
            };
        }
    }

    /// Record that `permit`'s dial negotiated h1: the origin is remembered as
    /// h1-speaking and the connection comes back as a lease holding its slot.
    pub async fn insert_h1(
        permit: DialPermit,
        sender: http1::SendRequest<http_kit::Body>,
        via: Via,
    ) -> H1Lease {
        let entry = permit.entry;
        let generation = permit.generation;
        *entry.protocol.lock().expect("pool state poisoned") = Some(Protocol::Http1);
        let slot = match permit.hold {
            DialHold::H1(slot) => slot,
            DialHold::Coalesced(dialing) => {
                // The protocol is learned; release the waiters and account
                // this connection under the h1 limit.
                drop(dialing);
                entry.h1_slots.acquire_arc().await
            }
        };
        H1Lease {
            sender,
            entry,
            via,
            permit: slot,
            generation,
        }
    }

    /// Record that `permit`'s dial opened an h3 connection: the handle becomes
    /// the origin's shared connection. `permit` still holds `dialing`, so the
    /// waiters re-check and find the handle as soon as it is stored.
    #[cfg(http3)]
    pub fn insert_h3(permit: DialPermit, connection: H3Connection) {
        permit.entry.insert_h3(connection);
        drop(permit);
    }

    /// Record that `permit`'s dial negotiated h2: the handle becomes the
    /// origin's shared connection. `permit` still holds `dialing`, so the
    /// waiters re-check and find the handle as soon as it is stored.
    #[cfg(feature = "http2")]
    pub fn insert_h2(permit: DialPermit, sender: http2::SendRequest<http_kit::Body>) {
        *permit.entry.protocol.lock().expect("pool state poisoned") = Some(Protocol::Http2);
        if permit.generation == permit.entry.generation.load(Ordering::Acquire) {
            *permit.entry.h2.lock().expect("pool state poisoned") = Some(H2Handle {
                sender,
                going_away: Arc::new(AtomicBool::new(false)),
            });
        }
        // Idle h1 connections the dial replaces can never be checked out
        // again; drop them rather than leaving their drivers parked.
        permit
            .entry
            .h1_idle
            .lock()
            .expect("pool state poisoned")
            .clear();
        drop(permit);
    }

    /// The entry for `origin`, created on first contact. Inserting a new
    /// origin sweeps the table: an entry referenced only by the map that
    /// holds no live connection is finished and removed.
    pub(crate) fn entry(&self, origin: &Origin) -> Arc<OriginEntry> {
        let mut origins = self.origins.lock().expect("pool state poisoned");
        if let Some(entry) = origins.get(origin) {
            return entry.clone();
        }
        let entry = Arc::new(OriginEntry::new(
            origin,
            self.generation.load(Ordering::Acquire),
            #[cfg(http3)]
            self.idle_timeout,
        ));
        origins.insert(origin.clone(), entry.clone());
        origins.retain(|_, entry| {
            Arc::strong_count(entry) > 1 || entry.has_live_connections(self.idle_timeout)
        });
        entry
    }

    /// Lease the next reusable idle h1 connection for `entry` under the
    /// caller's slot `permit`. Dead and expired entries are evicted along the
    /// way; `Err(permit)` hands the slot back when nothing was reusable.
    async fn lease_idle(
        &self,
        entry: &Arc<OriginEntry>,
        permit: SemaphoreGuardArc,
    ) -> Result<H1Lease, SemaphoreGuardArc> {
        loop {
            let (idle, generation) = {
                let mut idle = entry.h1_idle.lock().expect("pool state poisoned");
                idle.retain(|idle| {
                    !idle.sender.is_closed() && idle.idle_since.elapsed() < self.idle_timeout
                });
                (idle.pop(), entry.generation.load(Ordering::Acquire))
            };
            let Some(IdleH1 {
                mut sender, via, ..
            }) = idle
            else {
                return Err(permit);
            };
            // The sender is out of the idle set, so this wait holds no pool
            // lock. A connection that died while parked makes `ready` error;
            // it is dropped and the loop looks at the next.
            if sender.ready().await.is_ok() {
                return Ok(H1Lease {
                    sender,
                    entry: entry.clone(),
                    via,
                    permit,
                    generation,
                });
            }
        }
    }
}

/// A cloneable h2 connection handle: `sender` multiplexes requests over the
/// shared connection, and `going_away` lets any handout flag the connection
/// as ending. A remote GOAWAY makes a send fail but leaves the connection
/// alive — and `is_closed` false — until the connection task finishes, so
/// the flag is what keeps a refused handle out of the pool meanwhile.
#[cfg(feature = "http2")]
#[derive(Clone)]
pub struct H2Handle {
    sender: http2::SendRequest<http_kit::Body>,
    going_away: Arc<AtomicBool>,
}

#[cfg(feature = "http2")]
impl H2Handle {
    /// The h2 send handle.
    pub const fn sender(&mut self) -> &mut http2::SendRequest<http_kit::Body> {
        &mut self.sender
    }

    /// Mark the connection as going away: liveness checks evict it instead
    /// of handing it out again.
    pub fn flag_going_away(&self) {
        self.going_away.store(true, Ordering::Relaxed);
    }

    /// Whether the handle may still be handed out: not flagged going-away
    /// and not closed.
    fn usable(&self) -> bool {
        !self.going_away.load(Ordering::Relaxed) && !self.sender.is_closed()
    }
}

/// A clone of `entry`'s live h2 handle, or `None` — a dead or going-away one
/// is evicted so the next checkout re-dials. `is_closed` catches a connection
/// whose task ended; `going_away` catches one the server is closing that a
/// refused send already observed.
#[cfg(feature = "http2")]
fn live_h2(entry: &OriginEntry) -> Option<H2Handle> {
    let mut h2 = entry.h2.lock().expect("pool state poisoned");
    match h2.as_ref() {
        Some(handle) if !handle.usable() => {
            *h2 = None;
            None
        }
        Some(handle) => Some(handle.clone()),
        None => None,
    }
}

/// A pooled h3 connection and when the pool last handed it out. QUIC
/// keep-alives mean an idle connection no longer closes itself, so the pool
/// bounds it instead: `idle_since` refreshes on every hand-out and a handle
/// unused for the pool's idle window is evicted — dropping the last clone
/// ends the h3 driver, which closes the QUIC connection.
#[cfg(http3)]
struct PooledH3 {
    connection: H3Connection,
    idle_since: Instant,
}

#[cfg(http3)]
impl PooledH3 {
    /// Whether the handle should leave the pool: the connection is dead or
    /// has gone unhanded-out for longer than `idle_timeout`.
    fn evictable(&self, idle_timeout: &Duration) -> bool {
        self.connection.is_closed() || self.idle_since.elapsed() >= *idle_timeout
    }
}

/// A clone of `entry`'s live h3 handle, or `None` — a dead or idle-expired
/// one is evicted so the next checkout re-dials. A surviving hand-out
/// refreshes `idle_since`: a connection serving requests is not idle.
#[cfg(http3)]
fn live_h3(entry: &OriginEntry) -> Option<H3Connection> {
    let mut h3 = entry.h3.lock().expect("pool state poisoned");
    if h3
        .as_ref()
        .is_some_and(|pooled| pooled.evictable(&entry.idle_timeout))
    {
        *h3 = None;
    }
    h3.as_mut().map(|pooled| {
        pooled.idle_since = Instant::now();
        pooled.connection.clone()
    })
}

impl fmt::Debug for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pool").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        io::Read as _,
        net::TcpListener,
        sync::Mutex,
        thread,
        time::{Duration, Instant},
    };

    use async_net::TcpStream;
    use futures_executor::block_on;
    use http::uri::Scheme;
    use hyper::client::conn::http1;

    use super::{Checkout, IdleH1, Origin, Pool, Reuse};
    #[cfg(http3)]
    use super::{H3, HttpsRr};
    use crate::transport::{
        connect::{Protocol, Via},
        hyper_io::HyperIo,
        stream::Stream,
    };

    /// A real h1 sender on a loopback connection the peer holds open.
    async fn h1_sender() -> http1::SendRequest<http_kit::Body> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("test server must bind");
        let address = listener.local_addr().expect("test address must exist");
        thread::spawn(move || {
            let (mut socket, _) = listener.accept().expect("test connection must arrive");
            // Hold the connection until the client goes away.
            let mut buffer = [0_u8; 128];
            while socket.read(&mut buffer).unwrap_or(0) > 0 {}
        });
        let tcp = TcpStream::connect(address)
            .await
            .expect("test must connect");
        let (mut sender, driver) = http1::handshake(HyperIo(Stream::Tcp(
            crate::transport::stream::RawTcp::Tcp(tcp),
        )))
        .await
        .expect("h1 handshake must succeed");
        thread::spawn(move || {
            let _ = async_io::block_on(driver);
        });
        // A pooled connection is only leased once its driver reports ready —
        // wait until this one has parked on the dispatch channel, the state a
        // production connection is in when it returns to idle.
        sender
            .ready()
            .await
            .expect("fresh connection must be ready");
        sender
    }

    fn origin() -> Origin {
        Origin {
            scheme: Scheme::HTTP,
            host: "127.0.0.1".to_owned(),
            port: 9,
        }
    }

    /// Park `sender` on the entry for `origin`, as a completed h1 dial would.
    fn park_idle(pool: &Pool, origin: &Origin, sender: http1::SendRequest<http_kit::Body>) {
        let entry = pool.entry(origin);
        *entry.protocol.lock().expect("pool state poisoned") = Some(Protocol::Http1);
        entry
            .h1_idle
            .lock()
            .expect("pool state poisoned")
            .push(IdleH1 {
                sender,
                via: Via::Direct,
                idle_since: Instant::now(),
            });
    }

    #[test]
    fn fresh_idle_connections_are_leased() {
        block_on(async {
            let pool = Pool::new();
            let origin = origin();
            park_idle(&pool, &origin, h1_sender().await);
            assert!(
                matches!(
                    pool.checkout(
                        origin,
                        Reuse::Pooled,
                        #[cfg(http3)]
                        H3::Blocked
                    )
                    .await,
                    Checkout::H1(_)
                ),
                "a live idle connection must be leased, not dialed past"
            );
        });
    }

    #[test]
    fn fresh_dial_skips_idle_connections() {
        block_on(async {
            let pool = Pool::new();
            let origin = origin();
            park_idle(&pool, &origin, h1_sender().await);
            assert!(
                matches!(
                    pool.checkout(
                        origin,
                        Reuse::FreshDial,
                        #[cfg(http3)]
                        H3::Blocked
                    )
                    .await,
                    Checkout::Dial { .. }
                ),
                "a fresh-dial checkout must ignore idle connections"
            );
        });
    }

    #[test]
    fn expired_idle_connections_are_evicted() {
        block_on(async {
            let pool = Pool {
                origins: Mutex::new(HashMap::new()),
                idle_timeout: Duration::ZERO,
                generation: super::AtomicU64::new(0),
            };
            let origin = origin();
            park_idle(&pool, &origin, h1_sender().await);
            let entry = pool.entry(&origin);
            assert!(
                matches!(
                    pool.checkout(
                        origin,
                        Reuse::Pooled,
                        #[cfg(http3)]
                        H3::Blocked
                    )
                    .await,
                    Checkout::Dial { .. }
                ),
                "an expired idle connection must be evicted, not leased"
            );
            assert!(
                entry
                    .h1_idle
                    .lock()
                    .expect("pool state poisoned")
                    .is_empty(),
                "the expired entry must be gone"
            );
        });
    }

    #[test]
    fn released_leases_return_to_idle() {
        block_on(async {
            let pool = Pool::new();
            let origin = origin();
            let Checkout::Dial { permit, .. } = pool
                .checkout(
                    origin.clone(),
                    Reuse::Pooled,
                    #[cfg(http3)]
                    H3::Blocked,
                )
                .await
            else {
                panic!("an empty pool must hand out a dial permit");
            };
            Pool::insert_h1(permit, h1_sender().await, Via::Direct)
                .await
                .release();
            assert!(
                matches!(
                    pool.checkout(
                        origin,
                        Reuse::Pooled,
                        #[cfg(http3)]
                        H3::Blocked
                    )
                    .await,
                    Checkout::H1(_)
                ),
                "a released connection must come back out of idle"
            );
        });
    }

    #[test]
    fn finished_origins_are_swept_on_insert() {
        block_on(async {
            let pool = Pool {
                origins: Mutex::new(HashMap::new()),
                idle_timeout: Duration::ZERO,
                generation: super::AtomicU64::new(0),
            };
            for port in [9_u16, 10, 11] {
                let origin = Origin { port, ..origin() };
                park_idle(&pool, &origin, h1_sender().await);
            }
            // An entry kept alive by something else — here a checkout's dial
            // permit — must survive the sweep.
            let held = Origin {
                port: 12,
                ..origin()
            };
            let Checkout::Dial { permit, .. } = pool
                .checkout(
                    held.clone(),
                    Reuse::Pooled,
                    #[cfg(http3)]
                    H3::Blocked,
                )
                .await
            else {
                panic!("an empty origin must hand out a dial permit");
            };

            pool.entry(&Origin {
                port: 13,
                ..origin()
            });
            let origins = pool.origins.lock().expect("pool state poisoned");
            assert!(
                !origins.contains_key(&origin())
                    && !origins.contains_key(&Origin {
                        port: 10,
                        ..origin()
                    })
                    && !origins.contains_key(&Origin {
                        port: 11,
                        ..origin()
                    }),
                "expired, unreferenced entries must be swept"
            );
            assert!(
                origins.contains_key(&held),
                "an entry still referenced by a permit must survive"
            );
            assert!(
                origins.contains_key(&Origin {
                    port: 13,
                    ..origin()
                }),
                "the newly inserted origin must survive"
            );
            assert_eq!(origins.len(), 2);
            drop(origins);
            drop(permit);
        });
    }

    /// An https origin, for the h3 paths that only exist under TLS.
    #[cfg(http3)]
    fn https_origin() -> Origin {
        Origin {
            scheme: Scheme::HTTPS,
            ..origin()
        }
    }

    #[cfg(http3)]
    #[test]
    fn h3_candidate_prefers_alt_svc_over_https_rr() {
        let pool = Pool::new();
        let entry = pool.entry(&https_origin());
        let now = Instant::now();
        entry.insert_https_rr(HttpsRr {
            h3: true,
            port: Some(8443),
            expires: now + Duration::from_secs(60),
        });
        assert_eq!(
            entry.h3_candidate(now),
            Some(8443),
            "an h3 HTTPS record alone names its port"
        );
        entry.insert_alt_svc("127.0.0.1", r#"h3=":9443"; ma=60"#, now);
        assert_eq!(
            entry.h3_candidate(now),
            Some(9443),
            "a fresh Alt-Svc wins over the DNS answer"
        );
    }

    #[cfg(http3)]
    #[test]
    fn expired_knowledge_is_evicted_on_read() {
        let pool = Pool::new();
        let entry = pool.entry(&https_origin());
        let now = Instant::now();
        let stale = now
            .checked_sub(Duration::from_secs(60))
            .expect("test instant is far from the epoch");
        entry.insert_https_rr(HttpsRr {
            h3: true,
            port: Some(8443),
            expires: stale,
        });
        assert_eq!(entry.h3_candidate(now), None);
        assert!(
            entry.https_rr().is_none(),
            "a stale record must be dropped on read"
        );
    }

    #[cfg(http3)]
    #[test]
    fn backoff_hides_the_candidate() {
        let pool = Pool::new();
        let entry = pool.entry(&https_origin());
        let now = Instant::now();
        entry.insert_alt_svc("127.0.0.1", r#"h3=":9443"; ma=60"#, now);
        entry.mark_h3_broken(now);
        assert_eq!(
            entry.h3_candidate(now),
            None,
            "an origin under QUIC backoff must not be offered h3"
        );
        assert!(entry.h3_broken_until().is_some());
    }

    /// An h3-capable origin's concurrent checkouts coalesce: the first takes
    /// the `dialing` lock and races, the second waits and then rides the
    /// stored handle.
    #[cfg(http3)]
    #[test]
    fn concurrent_h3_checkouts_coalesce() {
        block_on(async {
            use crate::backend::test_support;
            let server = test_support::H3Server::start(&test_support::TestCa::new());
            // The transport owns the QUIC endpoint; it must outlive the
            // connection.
            let (_transport, connection) = test_support::h3_connection(&server).await;

            let pool = Pool::new();
            let origin = https_origin();
            pool.entry(&origin).insert_alt_svc(
                &origin.host,
                &format!(r#"h3=":{}"; ma=60"#, server.addr().port()),
                Instant::now(),
            );

            let first = pool.checkout(origin.clone(), Reuse::Pooled, H3::Allowed);
            let second = pool.checkout(origin.clone(), Reuse::Pooled, H3::Allowed);
            futures_util::pin_mut!(first);
            futures_util::pin_mut!(second);

            let Checkout::Dial { h3_port, permit } = first.await else {
                panic!("an h3-capable origin must dial with a QUIC port")
            };
            assert_eq!(h3_port, Some(server.addr().port()));
            let pending = futures_util::future::poll_fn(|cx| {
                std::task::Poll::Ready(second.as_mut().poll(cx).is_pending())
            })
            .await;
            assert!(
                pending,
                "the second checkout must wait on `dialing`, not race its own"
            );
            Pool::insert_h3(permit, connection);
            assert!(
                matches!(second.await, Checkout::H3(_)),
                "once the dial lands its h3 handle, the waiter must ride it"
            );
        });
    }

    /// A pooled h3 connection is bounded by the pool's idle window: QUIC
    /// keep-alives would otherwise hold it open indefinitely. Here the
    /// window is zero, so a live-but-unused handle must be evicted on read.
    #[cfg(http3)]
    #[test]
    fn idle_h3_connections_are_evicted() {
        block_on(async {
            use crate::backend::test_support;
            let server = test_support::H3Server::start(&test_support::TestCa::new());
            let (_transport, connection) = test_support::h3_connection(&server).await;

            let pool = Pool {
                origins: Mutex::new(HashMap::new()),
                idle_timeout: Duration::ZERO,
                generation: super::AtomicU64::new(0),
            };
            let origin = https_origin();
            let entry = pool.entry(&origin);
            entry.insert_h3(connection);
            assert!(
                matches!(
                    pool.checkout(origin, Reuse::Pooled, H3::Allowed).await,
                    Checkout::Dial { h3_port: None, .. }
                ),
                "an idle-expired h3 connection must be evicted, not reused"
            );
            assert!(
                entry.h3_connection().is_none(),
                "the expired handle must be gone"
            );
        });
    }

    /// h3 knowledge, not just connections, keeps an entry alive through the
    /// sweep: an entry holding only an unexpired Alt-Svc survives, one whose
    /// Alt-Svc expired on arrival does not.
    #[cfg(http3)]
    #[test]
    fn h3_knowledge_survives_the_origin_sweep() {
        let pool = Pool::new();
        let now = Instant::now();
        let fresh = Origin {
            port: 20,
            ..https_origin()
        };
        let stale = Origin {
            port: 21,
            ..https_origin()
        };
        // Each `entry` Arc drops at the end of its statement, leaving the
        // map as the only owner — the sweep's eviction case.
        pool.entry(&fresh)
            .insert_alt_svc(&fresh.host, r#"h3=":9443"; ma=60"#, now);
        pool.entry(&stale)
            .insert_alt_svc(&stale.host, r#"h3=":9443"; ma=0"#, now);

        pool.entry(&Origin {
            port: 22,
            ..https_origin()
        });

        let origins = pool.origins.lock().expect("pool state poisoned");
        assert!(
            origins.contains_key(&fresh),
            "an unexpired Alt-Svc must keep its entry"
        );
        assert!(
            !origins.contains_key(&stale),
            "an expired Alt-Svc must not keep its entry"
        );
        drop(origins);
    }

    /// `begin_h3_discovery` issues one lookup at a time, stands down while a
    /// fresh answer is cached, re-issues once it expires — and a lookup lost
    /// without an answer (a dropped task) leaves the origin reissuable.
    #[cfg(http3)]
    #[test]
    fn h3_discovery_is_issued_once_and_recovers() {
        let pool = Pool::new();
        let entry = pool.entry(&https_origin());
        let now = Instant::now();

        let guard = entry
            .begin_h3_discovery(now)
            .expect("the first lookup must be issued");
        assert!(
            entry.begin_h3_discovery(now).is_none(),
            "a lookup in flight must not be issued again"
        );

        drop(guard);
        let guard = entry
            .begin_h3_discovery(now)
            .expect("a lookup dropped without an answer must be reissuable");

        guard.insert_https_rr(HttpsRr {
            h3: false,
            port: None,
            expires: now + Duration::from_secs(60),
        });
        assert!(
            entry.begin_h3_discovery(now).is_none(),
            "a fresh answer must not be re-queried"
        );

        entry.insert_https_rr(HttpsRr {
            h3: false,
            port: None,
            expires: now,
        });
        assert!(
            entry.begin_h3_discovery(now).is_some(),
            "an expired answer must be re-queried"
        );
    }

    #[test]
    fn on_network_change_evicts_idle_h1_discards_stale_release_and_clears_h3_backoff() {
        block_on(async {
            let pool = Pool::new();
            let origin = origin();
            let entry = pool.entry(&origin);

            #[cfg(http3)]
            let h3_entry = {
                let h3_entry = pool.entry(&https_origin());
                h3_entry.mark_h3_broken(Instant::now());
                assert!(h3_entry.h3_broken_until().is_some());
                h3_entry
            };

            {
                // Checkout and obtain an H1 lease at generation 0.
                let Checkout::Dial { permit, .. } = pool
                    .checkout(
                        origin.clone(),
                        Reuse::Pooled,
                        #[cfg(http3)]
                        H3::Blocked,
                    )
                    .await
                else {
                    panic!("empty pool must dial");
                };
                let lease = Pool::insert_h1(permit, h1_sender().await, Via::Direct).await;
                park_idle(&pool, &origin, h1_sender().await);
                assert_eq!(entry.h1_idle.lock().unwrap().len(), 1);

                pool.on_network_change(1);
                assert!(
                    entry.h1_idle.lock().unwrap().is_empty(),
                    "idle H1 connections must be evicted on network change"
                );

                // Releasing the pre-switch lease must discard it rather than re-parking.
                lease.release();
            }

            assert!(
                entry.h1_idle.lock().unwrap().is_empty(),
                "pre-switch leased H1 must not be parked onto the new generation"
            );

            #[cfg(http3)]
            {
                let _keep = h3_entry;
                let h3_entry = pool.entry(&https_origin());
                assert!(
                    h3_entry.h3_broken_until().is_none(),
                    "QUIC failure backoff must clear on network change"
                );
            }
        });
    }
}
