//! Integration tests for Multipath TCP (`TransportBuilder::mptcp`) across
//! `HyperBackend`, `NativeBackend` (`Compio` & `Tokio`), and `AppleBackend`.

#![cfg(all(
    not(target_arch = "wasm32"),
    not(target_os = "none"),
    feature = "std",
    any(
        feature = "hyper-backend",
        feature = "native-compio",
        feature = "native-tokio",
        all(target_vendor = "apple", feature = "apple-backend"),
    )
))]

use std::{
    io::{Read as _, Write as _},
    net::{SocketAddr, TcpListener},
    thread,
};

const CJK_BODY: &str = "你好，世界。こんにちは、世界。안녕하세요, 세계.";

/// Starts a minimal HTTP/1.1 server on loopback returning `200 OK` with
/// [`CJK_BODY`].
fn start_http_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback HTTP server");
    let addr = listener.local_addr().expect("local addr");

    thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let mut pending = Vec::new();
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            pending.extend_from_slice(&buf[..n]);
                            if let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                                pending.drain(..end + 4);
                                let body = CJK_BODY.as_bytes();
                                let response = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                    body.len()
                                );
                                if stream.write_all(response.as_bytes()).is_err()
                                    || stream.write_all(body).is_err()
                                    || stream.flush().is_err()
                                {
                                    return;
                                }
                            }
                        }
                    }
                }
            });
        }
    });

    addr
}

/// Starts a minimal loopback HTTPS (HTTP/1.1 over TLS) server with a throwaway
/// CA and returns `(addr, ca_der)`.
#[cfg(any(
    feature = "hyper-backend",
    feature = "native-compio",
    feature = "native-tokio"
))]
fn start_https_server() -> (SocketAddr, Vec<u8>) {
    use std::sync::Arc;

    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use time::{Duration as TimeDelta, OffsetDateTime};

    let now = OffsetDateTime::now_utc();
    let ca_key = KeyPair::generate().expect("CA key");
    let mut ca = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(DnType::CommonName, "zenwave MPTCP test CA");
    ca.not_before = now - TimeDelta::days(1);
    ca.not_after = now + TimeDelta::days(30);
    let ca_der = ca
        .self_signed(&ca_key)
        .expect("self-sign CA")
        .der()
        .to_vec();
    let issuer = Issuer::new(ca, ca_key);

    let leaf_key = KeyPair::generate().expect("leaf key");
    let mut leaf = CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
        .expect("leaf params");
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf.not_before = now - TimeDelta::days(1);
    leaf.not_after = now + TimeDelta::days(30);
    let leaf = leaf.signed_by(&leaf_key, &issuer).expect("sign leaf");

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("default TLS versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .expect("server cert");
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let server_config = Arc::new(server_config);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback HTTPS server");
    let addr = listener.local_addr().expect("local addr");

    thread::spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
            let server_config = Arc::clone(&server_config);
            thread::spawn(move || {
                let Ok(conn) = rustls::ServerConnection::new(server_config) else {
                    return;
                };
                let mut tls = rustls::StreamOwned::new(conn, stream);
                let mut buf = [0u8; 4096];
                let mut pending = Vec::new();
                loop {
                    match tls.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            pending.extend_from_slice(&buf[..n]);
                            if let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                                pending.drain(..end + 4);
                                let body = CJK_BODY.as_bytes();
                                let response = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                );
                                if tls.write_all(response.as_bytes()).is_err()
                                    || tls.write_all(body).is_err()
                                    || tls.flush().is_err()
                                {
                                    return;
                                }
                                return;
                            }
                        }
                    }
                }
            });
        }
    });

    (addr, ca_der)
}

#[cfg(feature = "hyper-backend")]
mod hyper_mptcp {
    use super::*;
    use zenwave::{
        Client as _, MptcpPolicy, MultipathService, Proxy, ResponseExt as _, Transport,
        backend::HyperBackend,
    };

    #[test]
    fn hyper_preferred_mptcp_completes_http_and_https() {
        futures_executor::block_on(async {
            let plain_addr = start_http_server();
            let (tls_addr, ca_der) = start_https_server();

            let transport = Transport::builder()
                .proxy(Proxy::none())
                .extra_root_certificate_der(ca_der)
                .mptcp(MptcpPolicy::Preferred(MultipathService::Handover))
                .build()
                .expect("build transport");
            assert_eq!(
                transport.mptcp(),
                MptcpPolicy::Preferred(MultipathService::Handover)
            );
            let mut client = HyperBackend::new(transport);

            let response = client
                .get(format!("http://{plain_addr}/mptcp"))
                .expect("build HTTP request")
                .await
                .expect("HTTP request over MPTCP transport succeeds");
            assert_eq!(response.status(), 200);
            assert_eq!(response.into_string().await.expect("HTTP body"), CJK_BODY);

            let response = client
                .get(format!("https://localhost:{}/mptcp", tls_addr.port()))
                .expect("build HTTPS request")
                .await
                .expect("HTTPS request over MPTCP transport succeeds");
            assert_eq!(response.status(), 200);
            assert_eq!(response.into_string().await.expect("HTTPS body"), CJK_BODY);
        });
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
    #[test]
    fn hyper_required_mptcp_fails_on_unsupported_platform() {
        futures_executor::block_on(async {
            let http_addr = start_http_server();
            let transport = Transport::builder()
                .proxy(Proxy::none())
                .mptcp(MptcpPolicy::Required(MultipathService::Handover))
                .build()
                .expect("build transport");
            let mut client = HyperBackend::new(transport);

            let err = client
                .get(format!("http://{http_addr}/mptcp"))
                .expect("build request")
                .await
                .expect_err("Required MPTCP must fail on unsupported platform");
            assert!(
                matches!(err, zenwave::Error::Connect(_)),
                "expected connect error, got {err:?}"
            );
        });
    }
}

#[cfg(any(feature = "native-compio", feature = "native-tokio"))]
mod native_mptcp {
    use super::*;
    use zenwave::{
        Client as _, MptcpPolicy, MultipathService, Proxy, ResponseExt as _, Transport,
        backend::{Driver, NativeBackend},
    };

    async fn run_native_mptcp_roundtrip<D: Driver>() {
        let plain_addr = start_http_server();
        let (tls_addr, ca_der) = start_https_server();

        let transport = Transport::builder()
            .proxy(Proxy::none())
            .extra_root_certificate_der(ca_der)
            .mptcp(MptcpPolicy::Preferred(MultipathService::Interactive))
            .build()
            .expect("build transport");
        assert_eq!(
            transport.mptcp(),
            MptcpPolicy::Preferred(MultipathService::Interactive)
        );
        let mut client = NativeBackend::with_driver::<D>(transport);

        let response = client
            .get(format!("http://{plain_addr}/mptcp"))
            .expect("build HTTP request")
            .await
            .expect("native HTTP request over MPTCP transport succeeds");
        assert_eq!(response.status(), 200);
        assert_eq!(response.into_string().await.expect("HTTP body"), CJK_BODY);

        let response = client
            .get(format!("https://localhost:{}/mptcp", tls_addr.port()))
            .expect("build HTTPS request")
            .await
            .expect("native HTTPS request over MPTCP transport succeeds");
        assert_eq!(response.status(), 200);
        assert_eq!(response.into_string().await.expect("HTTPS body"), CJK_BODY);
    }

    #[cfg(feature = "native-compio")]
    #[test]
    fn native_compio_preferred_mptcp_completes_http_and_https() {
        futures_executor::block_on(run_native_mptcp_roundtrip::<zenwave::backend::Compio>());
    }

    #[cfg(feature = "native-tokio")]
    #[test]
    fn native_tokio_preferred_mptcp_completes_http_and_https() {
        futures_executor::block_on(run_native_mptcp_roundtrip::<zenwave::backend::Tokio>());
    }
}

#[cfg(all(target_vendor = "apple", feature = "apple-backend"))]
mod apple_mptcp {
    use super::*;
    use zenwave::{
        Client as _, MptcpPolicy, MultipathService, Proxy, ResponseExt as _, Transport,
        backend::AppleBackend,
    };

    #[test]
    fn apple_backend_preferred_mptcp_completes_request() {
        futures_executor::block_on(async {
            let addr = start_http_server();
            let transport = Transport::builder()
                .proxy(Proxy::none())
                .mptcp(MptcpPolicy::Preferred(MultipathService::Handover))
                .build()
                .expect("build transport");
            assert_eq!(
                transport.mptcp(),
                MptcpPolicy::Preferred(MultipathService::Handover)
            );
            let mut client = AppleBackend::new(transport);

            let response = client
                .get(format!("http://{addr}/mptcp"))
                .expect("build request")
                .await
                .expect("AppleBackend preferred MPTCP request succeeds");
            assert_eq!(response.status(), 200);
            assert_eq!(response.into_string().await.expect("body"), CJK_BODY);
        });
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn apple_backend_required_mptcp_reports_unsupported_on_macos() {
        futures_executor::block_on(async {
            let addr = start_http_server();
            let transport = Transport::builder()
                .proxy(Proxy::none())
                .mptcp(MptcpPolicy::Required(MultipathService::Handover))
                .build()
                .expect("build transport");
            let mut client = AppleBackend::new(transport);

            let err = client
                .get(format!("http://{addr}/mptcp"))
                .expect("build request")
                .await
                .expect_err("NSURLSession multipathServiceType is unavailable on macOS");
            assert!(
                matches!(err, zenwave::Error::Exchange(_)),
                "expected exchange error, got {err:?}"
            );
        });
    }
}
