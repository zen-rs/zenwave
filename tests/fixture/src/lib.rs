//! Shared test utilities for running against a local httpbin-like server.
//!
//! The real httpbin/httpbingo services are flaky or rate-limited in CI, so we
//! run a lightweight local replacement that implements just the endpoints the
//! test suite needs. Native tests share the in-process server in `fixture`;
//! the wasm lanes reach the standalone build of it (`tests/fixture-server`)
//! through `ZENWAVE_TEST_BASE_URL`, baked in at compile time by
//! `scripts/test-wasm.sh`.

#[cfg(not(target_arch = "wasm32"))]
#[path = "fixture.rs"]
mod fixture;
#[cfg(not(target_arch = "wasm32"))]
#[allow(unused_imports)]
pub use fixture::*;

// `src/backend/hyper/test_support.rs` and `tests/onecrl_tests.rs` reach the
// TLS stream types through this crate, so the parent manifest needs no
// dev-dependency entry whose usage domain cannot be feature-scoped. The
// adapter lives in tree rather than as `futures-rustls`: a resolved-but-
// inactive copy of that crate in this package would read as an unused
// dependency in the parent under `cargo::unused_dependencies`.
#[cfg(not(target_arch = "wasm32"))]
mod tls_stream;
#[cfg(not(target_arch = "wasm32"))]
pub use tls_stream::{TlsAcceptor, TlsConnector, TlsStream};

#[cfg(not(target_arch = "wasm32"))]
pub mod proxy;

/// A hostname for the TLS fixture that no resolver knows: only the test
/// proxies map it to the loopback server. Proxy tests reach the fixture
/// through this name because `CFNetwork` never proxies a literal loopback
/// address, and every backend must hand the name to the proxy unresolved.
#[allow(dead_code)]
pub const FIXTURE_HOST: &str = "zenwave-fixture.test";

/// Resolve a destination the way the test proxies do: the fixture hostname is
/// the loopback server, anything else goes to the system resolver.
#[allow(dead_code)]
pub fn resolve_for_proxy(host: &str, port: u16) -> (String, u16) {
    if host == FIXTURE_HOST {
        ("127.0.0.1".to_owned(), port)
    } else {
        (host.to_owned(), port)
    }
}
#[cfg(not(target_arch = "wasm32"))]
pub mod socks5;
#[cfg(not(target_arch = "wasm32"))]
pub mod tls;

#[cfg(target_arch = "wasm32")]
mod local {
    /// The fixture URL is baked in at compile time: a browser has no runtime
    /// environment to consult, and falling back to a public service would make
    /// the lanes depend on it silently. The empty fallback keeps `cargo
    /// clippy --all-targets` compiling without the fixture; the first test to
    /// read it panics instead.
    const HTTPBIN_BASE: &str = match option_env!("ZENWAVE_TEST_BASE_URL") {
        Some(base) => base,
        None => "",
    };

    pub fn httpbin_base() -> String {
        assert!(
            !HTTPBIN_BASE.is_empty(),
            "ZENWAVE_TEST_BASE_URL must be set when running the wasm tests; \
             scripts/test-wasm.sh starts the fixture and exports it"
        );
        HTTPBIN_BASE.trim_end_matches('/').to_string()
    }

    pub fn httpbin_uri(path: &str) -> String {
        format!("{}/{}", httpbin_base(), path.trim_start_matches('/'))
    }

    /// The fixture URL with the `ws://` scheme, for websocket tests.
    #[allow(dead_code)]
    pub fn websocket_uri(path: &str) -> String {
        httpbin_uri(path).replacen("http://", "ws://", 1)
    }

    /// The fixture URL with the `https://` scheme, for WebTransport URI tests.
    #[allow(dead_code)]
    pub fn webtransport_uri(path: &str) -> String {
        httpbin_uri(path).replacen("http://", "https://", 1)
    }
}

#[cfg(target_arch = "wasm32")]
#[allow(unused_imports)]
pub use local::*;
