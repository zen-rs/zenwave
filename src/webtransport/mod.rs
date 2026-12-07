//! Cross-platform WebTransport client support (requires the `webtransport`
//! feature).
//!
//! # Supported Platforms
//!
//! - **Browser / WebAssembly (`wasm32-unknown-unknown`)**: uses the browser's
//!   W3C `WebTransport` API directly through typed `wasm-bindgen` bindings (no
//!   `--cfg=web_sys_unstable_apis` required). On hosts without
//!   `globalThis.WebTransport` (such as Cloudflare Workers), connecting fails
//!   fast with [`WebTransportError::Unsupported`].
//! - **Native desktop & mobile (Linux, macOS, Windows, iOS, Android)**:
//!   uses `quinn` on `async-io`, reusing [`Transport`](crate::Transport)'s
//!   shared QUIC endpoint and `rustls` platform verifier (plus W3C
//!   `serverCertificateHashes`).
//! - **Native thread-per-core & WASI (`native-backend` + `native-http3`)**:
//!   [`native_h3::connect_on`] drives WebTransport over `http-kit-h3` on a
//!   caller-supplied `http-kit-io` socket, resolver, timer, and local executor
//!   (including `wasm32-wasip2` and `wasm32-wasip3`).

use alloc::boxed::Box;
use alloc::string::String;

pub use http_kit::wt::{CloseInfo, CongestionControl, WebTransportConfig};
use http_kit::{HttpError, StatusCode};
use thiserror::Error;

use crate::error::WebTransportErrorKind;

#[cfg(any(wt_quinn, wt_h3))]
mod cert_hash;
#[cfg(wt_quinn)]
mod qpack;

#[cfg(wt_browser)]
mod wasm;
#[cfg(wt_browser)]
pub use wasm::{RecvStream, SendStream, WebTransportSession, connect, connect_with};

#[cfg(wt_quinn)]
mod quinn_impl;
#[cfg(wt_quinn)]
pub use quinn_impl::{RecvStream, SendStream, WebTransportSession, connect, connect_with};

/// WebTransport client over `http-kit-h3` for thread-per-core runtimes and
/// WASI (`native-backend` + `native-http3` + `webtransport`).
#[cfg(wt_h3)]
pub mod native_h3;
#[cfg(all(wt_h3, not(wt_quinn)))]
pub use native_h3::{RecvStream, SendStream, WebTransportSession, connect_on};

#[cfg(test)]
mod tests;

/// Errors produced while establishing or using a WebTransport session.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WebTransportError {
    /// Failed to parse the target URI.
    #[error("invalid WebTransport URI: {0}")]
    InvalidUri(#[from] http::uri::InvalidUri),

    /// Target URI scheme is not `https`.
    #[error("unsupported WebTransport scheme `{0}` (expected `https`)")]
    UnsupportedScheme(String),

    /// Target URI is missing a required component such as scheme or host.
    #[error("{0}")]
    InvalidTarget(&'static str),

    /// Host runtime or remote server does not support WebTransport.
    #[error("WebTransport is not supported by this runtime or server")]
    Unsupported,

    /// Remote server rejected the Extended `CONNECT` handshake with a non-2xx
    /// HTTP status.
    #[error("WebTransport handshake rejected with HTTP {0}")]
    Rejected(StatusCode),

    /// Underlying transport or connection failure.
    #[error("WebTransport connection failed: {0}")]
    ConnectionFailed(String),

    /// Session closed cleanly or abruptly with application close information.
    #[error("WebTransport session closed (code {}: {})", .0.code, .0.reason)]
    Closed(CloseInfo),

    /// Peer reset a receive stream with an application error code.
    #[error("WebTransport stream reset by peer (code {0})")]
    StreamReset(u32),

    /// Peer stopped reading from a send stream with an application error code.
    #[error("WebTransport stream stopped by peer (code {0})")]
    StreamStopped(u32),

    /// Datagram exceeded the current maximum datagram payload size.
    #[error("WebTransport datagram of {len} bytes exceeds maximum payload size ({max} bytes)")]
    DatagramTooLarge {
        /// Size of the rejected datagram payload in bytes.
        len: usize,
        /// Maximum payload size in bytes currently accepted.
        max: usize,
    },

    /// HTTP/3 or WebTransport framing protocol error.
    #[error("WebTransport protocol error: {0}")]
    Protocol(String),

    /// Underlying zenwave transport error (e.g. proxy rejection, TLS config).
    #[error(transparent)]
    Transport(Box<crate::Error>),
}

impl HttpError for WebTransportError {
    fn status(&self) -> StatusCode {
        match self {
            Self::InvalidUri(_) | Self::UnsupportedScheme(_) | Self::InvalidTarget(_) => {
                StatusCode::BAD_REQUEST
            }
            Self::Unsupported => StatusCode::NOT_IMPLEMENTED,
            Self::Rejected(status) => *status,
            Self::DatagramTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            Self::ConnectionFailed(_)
            | Self::Closed(_)
            | Self::StreamReset(_)
            | Self::StreamStopped(_)
            | Self::Protocol(_)
            | Self::Transport(_) => StatusCode::BAD_GATEWAY,
        }
    }
}

impl From<WebTransportError> for crate::Error {
    fn from(error: WebTransportError) -> Self {
        match error {
            WebTransportError::InvalidUri(e) => Self::InvalidUri(e.to_string()),
            WebTransportError::Transport(e) => *e,
            other => Self::WebTransport(WebTransportErrorKind::from(other)),
        }
    }
}

/// Parses an RFC 8941 Structured Field String from `wt-protocol`
/// (e.g. `"chat-v1"` -> `Some("chat-v1")`).
#[cfg(any(wt_quinn, wt_h3))]
pub(crate) fn parse_selected_protocol(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed)
        .trim();
    if inner.is_empty() {
        None
    } else {
        Some(inner.replace("\\\"", "\"").replace("\\\\", "\\"))
    }
}
