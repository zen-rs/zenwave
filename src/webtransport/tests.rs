//! End-to-end WebTransport client tests covering native `quinn` (`wt_quinn`)
//! and `http-kit-h3` (`wt_h3` + `native-compio`), including cross-implementation
//! interop between `quinn` and `http-kit-h3` (`quiche`).

#[cfg(wt_quinn)]
mod quinn_tests {
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::Arc,
        time::Duration,
    };

    use bytes::{Buf as _, Bytes, BytesMut};
    use futures_util::{AsyncReadExt as _, AsyncWriteExt as _};
    use http::StatusCode;
    use http_kit::wt::{
        Capsule, CloseInfo, HEADER_WT_AVAILABLE_PROTOCOLS, HEADER_WT_PROTOCOL,
        SETTINGS_ENABLE_CONNECT_PROTOCOL, SETTINGS_ENABLE_WEBTRANSPORT, SETTINGS_H3_DATAGRAM,
        SETTINGS_WEBTRANSPORT_MAX_SESSIONS, WEBTRANSPORT_BI_STREAM_FRAME_TYPE,
        WEBTRANSPORT_UNI_STREAM_TYPE, WireError, app_error_to_h3, decode_capsule, decode_datagram,
        decode_varint, encode_bi_stream_header, encode_capsule, encode_datagram,
        encode_uni_stream_header, encode_varint, h3_error_to_app,
    };
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use sha2::{Digest as _, Sha256};
    use time::{Duration as TimeDelta, OffsetDateTime};

    use crate::{
        Proxy, Transport,
        transport::spawn_thread,
        webtransport::{WebTransportConfig, WebTransportError, connect_with, qpack},
    };

    /// Real CJK payload covering Chinese, Japanese, and Korean.
    const CJK: &[&str] = &["你好，世界。", "こんにちは、世界。", "안녕하세요, 세계."];

    const FRAME_DATA: u64 = 0x00;
    const FRAME_HEADERS: u64 = 0x01;
    const FRAME_SETTINGS: u64 = 0x04;
    const UNI_STREAM_CONTROL: u64 = 0x00;
    const UNI_STREAM_QPACK_ENCODER: u64 = 0x02;
    const UNI_STREAM_QPACK_DECODER: u64 = 0x03;

    struct TestPki {
        ca_pem: Vec<u8>,
        leaf_der: Vec<u8>,
        #[cfg(all(wt_h3, feature = "native-compio"))]
        leaf_pem: Vec<u8>,
        leaf_sha256: [u8; 32],
        key_der: Vec<u8>,
        #[cfg(all(wt_h3, feature = "native-compio"))]
        key_pem: Vec<u8>,
    }

    impl TestPki {
        fn generate(validity_days: i64) -> Self {
            let now = OffsetDateTime::now_utc();
            let ca_key = KeyPair::generate().expect("ca key");
            let mut ca_params = CertificateParams::default();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca_params
                .distinguished_name
                .push(DnType::CommonName, "WT Test CA");
            ca_params.not_before = now - TimeDelta::hours(1);
            ca_params.not_after = now + TimeDelta::days(365);
            let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
            let issuer = Issuer::new(ca_params, ca_key);

            let leaf_key = KeyPair::generate().expect("leaf key");
            let mut leaf_params =
                CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
                    .expect("leaf params");
            leaf_params
                .distinguished_name
                .push(DnType::CommonName, "localhost");
            leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            leaf_params.not_before = now - TimeDelta::hours(1);
            leaf_params.not_after = now + TimeDelta::days(validity_days);
            let leaf_cert = leaf_params
                .signed_by(&leaf_key, &issuer)
                .expect("leaf cert");
            let leaf_der = leaf_cert.der().as_ref().to_vec();
            let leaf_sha256: [u8; 32] = Sha256::digest(&leaf_der).into();

            Self {
                ca_pem: ca_cert.pem().into_bytes(),
                leaf_der,
                #[cfg(all(wt_h3, feature = "native-compio"))]
                leaf_pem: leaf_cert.pem().into_bytes(),
                leaf_sha256,
                key_der: leaf_key.serialize_der(),
                #[cfg(all(wt_h3, feature = "native-compio"))]
                key_pem: leaf_key.serialize_pem().into_bytes(),
            }
        }

        fn transport(&self) -> Transport {
            Transport::builder()
                .proxy(Proxy::none())
                .extra_root_certificates_pem(&self.ca_pem)
                .expect("add extra root")
                .build()
                .expect("build transport")
        }
    }

    #[derive(Clone, Copy)]
    enum ServerMode {
        Echo,
        RejectForbidden,
        NoWebTransportSettings,
        CloseImmediately(u32),
    }

    struct MockWtServer {
        endpoint: quinn::Endpoint,
        addr: SocketAddr,
    }

    impl MockWtServer {
        fn start(pki: &TestPki, mode: ServerMode) -> Self {
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut tls = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("versions")
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(pki.leaf_der.clone())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.key_der.clone())),
                )
                .expect("server cert");
            tls.alpn_protocols = vec![b"h3".to_vec()];
            let quic_tls =
                quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("quic tls");
            let mut transport_cfg = quinn::TransportConfig::default();
            transport_cfg.datagram_receive_buffer_size(Some(64 * 1024));
            let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
            server_cfg.transport_config(Arc::new(transport_cfg));

            let udp =
                std::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                    .expect("bind udp");
            let addr = udp.local_addr().expect("local addr");
            let runtime = Arc::new(crate::transport::quic::AsyncIoRuntime {
                spawn: Arc::new(spawn_thread),
            });
            let endpoint = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(server_cfg),
                udp,
                runtime,
            )
            .expect("quinn server endpoint");
            let accept_ep = endpoint.clone();
            spawn_thread(Box::pin(async move {
                while let Some(incoming) = accept_ep.accept().await {
                    spawn_thread(Box::pin(async move {
                        if let Ok(conn) = incoming.await {
                            serve_conn(conn, mode).await;
                        }
                    }));
                }
            }));
            Self { endpoint, addr }
        }

        fn uri(&self, path: &str) -> String {
            format!("https://localhost:{}{path}", self.addr.port())
        }
    }

    impl Drop for MockWtServer {
        fn drop(&mut self) {
            self.endpoint.close(0u32.into(), b"shutdown");
        }
    }

    async fn read_varint(recv: &mut quinn::RecvStream, buf: &mut BytesMut) -> Option<u64> {
        loop {
            match decode_varint(buf) {
                Ok((val, n)) => {
                    buf.advance(n);
                    return Some(val);
                }
                Err(WireError::UnexpectedEof) => {
                    let mut b = [0u8; 1];
                    match recv.read(&mut b).await {
                        Ok(Some(1)) => buf.extend_from_slice(&b),
                        _ => return None,
                    }
                }
                Err(_) => return None,
            }
        }
    }

    async fn read_exact(
        recv: &mut quinn::RecvStream,
        buf: &mut BytesMut,
        len: usize,
    ) -> Option<Bytes> {
        while buf.len() < len {
            let need = len - buf.len();
            let mut chunk = vec![0u8; need.min(4096)];
            match recv.read(&mut chunk).await {
                Ok(Some(n)) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                _ => return None,
            }
        }
        Some(buf.split_to(len).freeze())
    }

    async fn send_server_settings(
        conn: &quinn::Connection,
        enable_wt: bool,
    ) -> Option<(quinn::SendStream, quinn::SendStream, quinn::SendStream)> {
        let mut ctrl = conn.open_uni().await.ok()?;
        let mut out = BytesMut::new();
        encode_varint(UNI_STREAM_CONTROL, &mut out).ok()?;
        let mut payload = BytesMut::new();
        let pairs: &[(u64, u64)] = if enable_wt {
            &[
                (SETTINGS_ENABLE_CONNECT_PROTOCOL, 1),
                (SETTINGS_H3_DATAGRAM, 1),
                (SETTINGS_ENABLE_WEBTRANSPORT, 1),
                (SETTINGS_WEBTRANSPORT_MAX_SESSIONS, 4),
            ]
        } else {
            &[]
        };
        for &(id, val) in pairs {
            encode_varint(id, &mut payload).ok()?;
            encode_varint(val, &mut payload).ok()?;
        }
        encode_varint(FRAME_SETTINGS, &mut out).ok()?;
        encode_varint(payload.len() as u64, &mut out).ok()?;
        out.extend_from_slice(&payload);
        ctrl.write_all(&out).await.ok()?;

        let mut enc = conn.open_uni().await.ok()?;
        let enc_byte = u8::try_from(UNI_STREAM_QPACK_ENCODER).ok()?;
        enc.write_all(&[enc_byte]).await.ok()?;
        let mut dec = conn.open_uni().await.ok()?;
        let dec_byte = u8::try_from(UNI_STREAM_QPACK_DECODER).ok()?;
        dec.write_all(&[dec_byte]).await.ok()?;
        Some((ctrl, enc, dec))
    }

    async fn serve_conn(conn: quinn::Connection, mode: ServerMode) {
        let enable_wt = !matches!(mode, ServerMode::NoWebTransportSettings);
        let Some(_keep_uni) = send_server_settings(&conn, enable_wt).await else {
            return;
        };
        if !enable_wt {
            let _ = conn.closed().await;
            return;
        }

        // Wait for the client's Extended CONNECT stream.
        let Ok((mut connect_send, mut connect_recv)) = conn.accept_bi().await else {
            return;
        };
        let session_id: u64 = connect_recv.id().into();
        let mut cbuf = BytesMut::new();
        let Some(FRAME_HEADERS) = read_varint(&mut connect_recv, &mut cbuf).await else {
            return;
        };
        let Some(hlen) = read_varint(&mut connect_recv, &mut cbuf).await else {
            return;
        };
        let Ok(hlen) = usize::try_from(hlen) else {
            return;
        };
        let Some(hpayload) = read_exact(&mut connect_recv, &mut cbuf, hlen).await else {
            return;
        };
        let req_headers = qpack::decode_headers(&hpayload).unwrap_or_default();

        let status = match mode {
            ServerMode::RejectForbidden => "403",
            _ => "200",
        };
        let mut resp_pairs: Vec<(&[u8], &[u8])> = vec![(b":status", status.as_bytes())];
        let negotiated = req_headers
            .get(HEADER_WT_AVAILABLE_PROTOCOLS)
            .and_then(|v| v.to_str().ok())
            .filter(|v| v.contains("chat-v1"))
            .map(|_| b"\"chat-v1\"".as_slice());
        if let Some(proto) = negotiated {
            resp_pairs.push((HEADER_WT_PROTOCOL.as_bytes(), proto));
        }
        let block = qpack::encode_headers(&resp_pairs);
        let mut frame = BytesMut::new();
        encode_varint(FRAME_HEADERS, &mut frame).unwrap();
        encode_varint(block.len() as u64, &mut frame).unwrap();
        frame.extend_from_slice(&block);
        let _ = connect_send.write_all(&frame).await;

        if matches!(mode, ServerMode::RejectForbidden) {
            let _ = connect_send.finish();
            let _ = conn.closed().await;
            return;
        }
        if let ServerMode::CloseImmediately(code) = mode {
            let mut cap = BytesMut::new();
            encode_capsule(
                &Capsule::CloseSession(CloseInfo::new(code, "server-bye")),
                &mut cap,
            )
            .unwrap();
            let mut df = BytesMut::new();
            encode_varint(FRAME_DATA, &mut df).unwrap();
            encode_varint(cap.len() as u64, &mut df).unwrap();
            df.extend_from_slice(&cap);
            let _ = connect_send.write_all(&df).await;
            let _ = connect_send.finish();
            let _ = conn.closed().await;
            return;
        }

        spawn_echo_loops(conn.clone(), session_id);

        // Wait for CLOSE_WEBTRANSPORT_SESSION capsule or EOF on connect_recv.
        let mut cap_buf = BytesMut::new();
        while let Some(ft) = read_varint(&mut connect_recv, &mut cbuf).await {
            let Some(fl) = read_varint(&mut connect_recv, &mut cbuf).await else {
                break;
            };
            let Ok(fl) = usize::try_from(fl) else {
                break;
            };
            let Some(pl) = read_exact(&mut connect_recv, &mut cbuf, fl).await else {
                break;
            };
            if ft == FRAME_DATA {
                cap_buf.extend_from_slice(&pl);
                if let Ok((Capsule::CloseSession(_), _)) = decode_capsule(&cap_buf) {
                    let _ = connect_send.finish();
                    break;
                }
            }
        }
    }

    fn spawn_echo_loops(conn: quinn::Connection, session_id: u64) {
        // Bidirectional streams: echo normal data; if payload == b"reset-me", reset with code 30.
        let bi_conn = conn.clone();
        spawn_thread(Box::pin(async move {
            while let Ok((mut send, mut recv)) = bi_conn.accept_bi().await {
                spawn_thread(Box::pin(async move {
                    let mut buf = BytesMut::new();
                    if read_varint(&mut recv, &mut buf).await
                        != Some(WEBTRANSPORT_BI_STREAM_FRAME_TYPE)
                    {
                        return;
                    }
                    if read_varint(&mut recv, &mut buf).await != Some(session_id) {
                        return;
                    }
                    let mut data = buf.to_vec();
                    let mut tmp = [0u8; 4096];
                    while let Ok(Some(n)) = recv.read(&mut tmp).await {
                        data.extend_from_slice(&tmp[..n]);
                    }
                    if data == b"reset-me" {
                        let _ = send.reset(quinn::VarInt::from_u64(app_error_to_h3(30)).unwrap());
                        return;
                    }
                    let _ = send.write_all(&data).await;
                    let _ = send.finish();
                }));
            }
        }));

        // Unidirectional streams: echo back on a server-opened uni stream.
        let uni_conn = conn.clone();
        spawn_thread(Box::pin(async move {
            while let Ok(mut recv) = uni_conn.accept_uni().await {
                let uni_reply = uni_conn.clone();
                spawn_thread(Box::pin(async move {
                    let mut buf = BytesMut::new();
                    let Some(ty) = read_varint(&mut recv, &mut buf).await else {
                        return;
                    };
                    if ty != WEBTRANSPORT_UNI_STREAM_TYPE {
                        return;
                    }
                    if read_varint(&mut recv, &mut buf).await != Some(session_id) {
                        return;
                    }
                    let mut data = buf.to_vec();
                    let mut tmp = [0u8; 4096];
                    while let Ok(Some(n)) = recv.read(&mut tmp).await {
                        data.extend_from_slice(&tmp[..n]);
                    }
                    if data == b"open-server-bi" {
                        if let Ok((mut s, mut r)) = uni_reply.open_bi().await {
                            let mut hdr = BytesMut::new();
                            encode_bi_stream_header(session_id, &mut hdr).unwrap();
                            let _ = s.write_all(&hdr).await;
                            let _ = s.write_all(b"from-server-bi").await;
                            let _ = s.finish();
                            let _ = r.read_to_end(1024).await;
                        }
                        return;
                    }
                    if let Ok(mut out) = uni_reply.open_uni().await {
                        let mut hdr = BytesMut::new();
                        encode_uni_stream_header(session_id, &mut hdr).unwrap();
                        let _ = out.write_all(&hdr).await;
                        let _ = out.write_all(&data).await;
                        let _ = out.finish();
                    }
                }));
            }
        }));

        // Datagrams: echo back under the same session_id.
        spawn_thread(Box::pin(async move {
            while let Ok(raw) = conn.read_datagram().await {
                if let Ok((qsid, payload)) = decode_datagram(raw)
                    && qsid * 4 == session_id
                    && let Ok(out) = encode_datagram(session_id, &payload)
                {
                    let _ = conn.send_datagram(out);
                }
            }
        }));

        let _ = h3_error_to_app;
    }

    fn run_async<F: std::future::Future>(fut: F) -> F::Output {
        async_io::block_on(fut)
    }

    #[test]
    fn quinn_webtransport_streams_datagrams_protocols_and_reset_code() {
        let pki = TestPki::generate(7);
        let server = MockWtServer::start(&pki, ServerMode::Echo);
        let transport = pki.transport();

        run_async(async {
            let config = WebTransportConfig::default().with_protocols(["other", "chat-v1"]);
            let session = connect_with(server.uri("/wt"), &transport, config)
                .await
                .expect("connect webtransport");
            assert_eq!(session.protocol(), Some("chat-v1"));

            // Bidirectional stream echo with CJK via AsyncRead / AsyncWrite.
            let (mut send, mut recv) = session.open_bi().await.expect("open_bi");
            let cjk_payload = CJK.concat();
            send.write_all(cjk_payload.as_bytes()).await.expect("write");
            send.close().await.expect("close");
            let mut echoed = Vec::new();
            recv.read_to_end(&mut echoed).await.expect("read");
            assert_eq!(echoed, cjk_payload.as_bytes());

            // Unidirectional client -> server -> client echo.
            let mut uni_out = session.open_uni().await.expect("open_uni");
            uni_out
                .write_chunk(Bytes::from_static(CJK[1].as_bytes()))
                .await
                .expect("uni write");
            uni_out.finish().await.expect("uni finish");
            let mut uni_in = session.accept_uni().await.expect("accept_uni");
            let chunk = uni_in
                .read_chunk(1024)
                .await
                .expect("read_chunk")
                .expect("data");
            assert_eq!(chunk.as_ref(), CJK[1].as_bytes());

            // Server-initiated bidirectional stream.
            let mut trigger = session.open_uni().await.expect("trigger");
            trigger
                .write_chunk(Bytes::from_static(b"open-server-bi"))
                .await
                .expect("trigger write");
            trigger.finish().await.expect("trigger finish");
            let (mut s_bi, mut r_bi) = session.accept_bi().await.expect("accept_bi");
            let msg = r_bi
                .read_chunk(1024)
                .await
                .expect("server bi")
                .expect("bytes");
            assert_eq!(msg.as_ref(), b"from-server-bi");
            s_bi.finish().await.expect("finish server bi");

            // Datagrams + DatagramTooLarge.
            let max = session.max_datagram_size().expect("datagrams enabled");
            assert!(max > 0);
            let dgram = Bytes::from_static(CJK[2].as_bytes());
            session
                .send_datagram(dgram.clone())
                .await
                .expect("send dgram");
            assert_eq!(session.recv_datagram().await.expect("recv dgram"), dgram);
            let oversized = session.send_datagram(Bytes::from(vec![0u8; max + 1])).await;
            assert!(matches!(
                oversized,
                Err(WebTransportError::DatagramTooLarge { .. })
            ));

            // Stream reset crossing GREASE value (code 30).
            let (mut rs, mut rr) = session.open_bi().await.expect("open reset bi");
            rs.write_chunk(Bytes::from_static(b"reset-me"))
                .await
                .unwrap();
            rs.finish().await.unwrap();
            let err = rr.read_chunk(1024).await.expect_err("must see reset");
            assert!(
                matches!(err, WebTransportError::StreamReset(30)),
                "got {err:?}"
            );

            session.close(0, "done");
        });
    }

    #[test]
    fn quinn_webtransport_server_close_capsule() {
        let pki = TestPki::generate(7);
        let server = MockWtServer::start(&pki, ServerMode::CloseImmediately(42));
        let transport = pki.transport();

        run_async(async {
            let session =
                connect_with(server.uri("/wt"), &transport, WebTransportConfig::default())
                    .await
                    .expect("connect");
            let info = session.closed().await;
            assert_eq!(info.code, 42);
            assert_eq!(info.reason.as_str(), "server-bye");
        });
    }

    #[test]
    fn quinn_webtransport_certificate_hash_verification() {
        let short_pki = TestPki::generate(7);
        let short_server = MockWtServer::start(&short_pki, ServerMode::Echo);
        let long_pki = TestPki::generate(30);
        let long_server = MockWtServer::start(&long_pki, ServerMode::Echo);
        let plain_transport = Transport::builder()
            .proxy(Proxy::none())
            .build()
            .expect("plain transport");

        run_async(async {
            // Valid <= 14 day leaf with matching SHA-256 hash succeeds without trusting the CA.
            let ok_cfg = WebTransportConfig::default()
                .with_server_certificate_hashes([short_pki.leaf_sha256]);
            let session = connect_with(short_server.uri("/wt"), &plain_transport, ok_cfg)
                .await
                .expect("matching <=14d hash must succeed");
            session.close(0, "");

            // Wrong hash fails.
            let bad_cfg = WebTransportConfig::default().with_server_certificate_hashes([[0u8; 32]]);
            assert!(
                connect_with(short_server.uri("/wt"), &plain_transport, bad_cfg)
                    .await
                    .is_err()
            );

            // > 14 day leaf fails even with matching hash (W3C WebTransport §5.2).
            let expired_window_cfg = WebTransportConfig::default()
                .with_server_certificate_hashes([long_pki.leaf_sha256]);
            assert!(
                connect_with(long_server.uri("/wt"), &plain_transport, expired_window_cfg)
                    .await
                    .is_err()
            );
        });
    }

    #[test]
    fn quinn_webtransport_rejection_unsupported_and_validation() {
        let pki = TestPki::generate(7);
        let transport = pki.transport();

        run_async(async {
            // Rejected 403.
            let rej_server = MockWtServer::start(&pki, ServerMode::RejectForbidden);
            let err = connect_with(
                rej_server.uri("/wt"),
                &transport,
                WebTransportConfig::default(),
            )
            .await
            .expect_err("403 must fail");
            assert!(matches!(
                err,
                WebTransportError::Rejected(StatusCode::FORBIDDEN)
            ));

            // Peer without WebTransport SETTINGS.
            let unsup_server = MockWtServer::start(&pki, ServerMode::NoWebTransportSettings);
            let err = connect_with(
                unsup_server.uri("/wt"),
                &transport,
                WebTransportConfig::default(),
            )
            .await
            .expect_err("unsupported peer must fail");
            assert!(matches!(err, WebTransportError::Unsupported));

            // Invalid scheme and proxy rejection.
            let scheme_err = connect_with(
                "http://localhost:443/wt",
                &transport,
                WebTransportConfig::default(),
            )
            .await
            .expect_err("http scheme invalid");
            assert!(matches!(
                scheme_err,
                WebTransportError::UnsupportedScheme(_)
            ));

            let proxied = Transport::builder()
                .proxy(Proxy::builder().all("http://127.0.0.1:8888").build())
                .build()
                .expect("proxied transport");
            let proxy_err = connect_with(
                "https://example.com/wt",
                &proxied,
                WebTransportConfig::default(),
            )
            .await
            .expect_err("proxied WebTransport must fail fast");
            assert!(matches!(proxy_err, WebTransportError::Transport(_)));
        });

        let _ = Duration::from_secs(1);
    }

    #[cfg(all(wt_h3, feature = "native-compio"))]
    async fn handle_h3_wt_request(mut req: http_kit::Request) -> http_kit::Response {
        use http_kit::{Body, Response};
        use http_kit_h3::WebTransportRequest;

        let Some(wt) = req.extensions_mut().remove::<WebTransportRequest>() else {
            return Response::new(Body::empty());
        };
        let (accepted, pending) = wt.accept();
        compio::runtime::spawn(async move {
            let Ok(session) = pending.ready().await else {
                return;
            };
            if let Ok((mut s, mut r)) = session.accept_bi().await {
                let mut buf = Vec::new();
                if r.read_to_end(&mut buf).await.is_ok() {
                    let _ = s.write_all(&buf).await;
                    let _ = s.close().await;
                }
            }
            if let Ok(dgram) = session.recv_datagram().await {
                let _ = session.send_datagram(dgram).await;
            }
            let _ = session.closed().await;
        })
        .detach();
        let mut resp = Response::new(Body::empty());
        resp.headers_mut().insert(
            http::header::HeaderName::from_static(HEADER_WT_PROTOCOL),
            http::header::HeaderValue::from_static("\"skyzen-wt\""),
        );
        resp.extensions_mut().insert(accepted);
        resp
    }

    /// Cross-implementation interop: both `zenwave::webtransport` (`quinn`) and
    /// `zenwave::webtransport::native_h3` (`http-kit-h3` / `quiche`) talking to
    /// a real `http_kit_h3::Server` (the exact HTTP/3 + WebTransport server
    /// engine used by Skyzen).
    #[cfg(all(wt_h3, feature = "native-compio"))]
    #[test]
    fn quinn_and_native_h3_interop_with_http_kit_h3_server() {
        use executor_core::LocalExecutor as _;
        use http_kit_h3::{Identity, Server, ServerConfig};
        use http_kit_io::{Datagram as _, DatagramSocket as _};

        let pki = TestPki::generate(7);
        let transport = pki.transport();

        let runtime = compio::runtime::Runtime::new().expect("compio runtime");
        runtime.block_on(async {
            let io = http_kit_io::compio::Compio::default();
            let socket = io
                .bind_udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .expect("server udp");
            let port = socket.local_addr().expect("addr").port();
            let identity = Identity::from_pem(pki.leaf_pem.clone(), pki.key_pem.clone());
            let srv_cfg = ServerConfig::new(identity, 64 * 1024);
            let server = Server::new(socket, io.clone(), &srv_cfg).expect("h3 server");
            let (stop_tx, stop_rx) = futures_channel::oneshot::channel::<()>();

            let executor = &runtime;
            let service = handle_h3_wt_request;

            let server_task = executor.spawn_local(async move {
                let _ = server
                    .serve_until(&service, async move {
                        let _ = stop_rx.await;
                    })
                    .await;
            });

            let uri = format!("https://localhost:{port}/wt");

            // 1. `quinn` client <-> `http-kit-h3` (`quiche`) server!
            let q_session = connect_with(
                &uri,
                &transport,
                WebTransportConfig::default().with_protocols(["skyzen-wt"]),
            )
            .await
            .expect("quinn connects to http-kit-h3");
            assert_eq!(q_session.protocol(), Some("skyzen-wt"));
            let (mut qs, mut qr) = q_session.open_bi().await.expect("quinn open_bi");
            let cjk = CJK.concat();
            qs.write_all(cjk.as_bytes()).await.unwrap();
            qs.close().await.unwrap();
            let mut qbuf = Vec::new();
            qr.read_to_end(&mut qbuf).await.unwrap();
            assert_eq!(qbuf, cjk.as_bytes());
            q_session
                .send_datagram(Bytes::from_static(CJK[0].as_bytes()))
                .await
                .unwrap();
            assert_eq!(
                q_session.recv_datagram().await.unwrap().as_ref(),
                CJK[0].as_bytes()
            );
            q_session.close(0, "quinn-done");

            // 2. `native_h3::connect_on` (`http-kit-h3`) <-> `http-kit-h3` server with cert hash!
            let resolver = crate::dns::Getaddrinfo;
            let hash_cfg = WebTransportConfig::default()
                .with_server_certificate_hashes([pki.leaf_sha256])
                .with_protocols(["skyzen-wt"]);
            let plain_transport = Transport::builder().proxy(Proxy::none()).build().unwrap();
            let h3_session = crate::webtransport::native_h3::connect_on(
                &uri,
                &plain_transport,
                hash_cfg,
                io.clone(),
                &resolver,
                &executor,
            )
            .await
            .expect("native_h3 connects with cert hash");
            assert_eq!(h3_session.protocol(), Some("skyzen-wt"));
            let (mut hs, mut hr) = h3_session.open_bi().await.expect("h3 open_bi");
            hs.write_all(cjk.as_bytes()).await.unwrap();
            hs.close().await.unwrap();
            let mut hbuf = Vec::new();
            hr.read_to_end(&mut hbuf).await.unwrap();
            assert_eq!(hbuf, cjk.as_bytes());
            h3_session
                .send_datagram(Bytes::from_static(CJK[2].as_bytes()))
                .await
                .unwrap();
            assert_eq!(
                h3_session.recv_datagram().await.unwrap().as_ref(),
                CJK[2].as_bytes()
            );
            h3_session.close(0, "h3-done");

            let _ = stop_tx.send(());
            server_task.await;
        });
    }
}
