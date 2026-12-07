//! Integration tests for network path monitoring, stale connection eviction,
//! and `waits_for_connectivity` across `HyperBackend`, `NativeBackend`, and
//! `AppleBackend`.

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

#[cfg(any(
    feature = "hyper-backend",
    feature = "native-compio",
    feature = "native-tokio"
))]
use std::time::Duration;
use std::{
    io::{Read as _, Write as _},
    net::{SocketAddr, TcpListener},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};

const CJK_BODY: &str = "你好こんにちは안녕하세요";

/// Starts a minimal HTTP/1.1 keep-alive server that counts accepted TCP
/// connections and answers every request with `200 OK` and [`CJK_BODY`].
fn start_counting_keepalive_server() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind counting server");
    let addr = listener.local_addr().expect("local addr");
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_clone = Arc::clone(&accepts);

    thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            accepts_clone.fetch_add(1, Ordering::SeqCst);
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let mut pending = Vec::new();
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            pending.extend_from_slice(&buf[..n]);
                            while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n")
                            {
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

    (addr, accepts)
}

#[cfg(feature = "hyper-backend")]
mod hyper_network_path {
    use super::*;
    use zenwave::{
        Client as _, PathMonitor, PathStatus, Proxy, ResponseExt as _, Transport,
        backend::HyperBackend,
    };

    #[test]
    fn hyper_evicts_idle_h1_on_network_change() {
        let (addr, accepts) = start_counting_keepalive_server();
        let monitor = PathMonitor::manual();
        let transport = Transport::builder()
            .proxy(Proxy::none())
            .path_monitor(monitor)
            .build()
            .expect("transport builds");
        let mut backend = HyperBackend::new(transport.clone());
        let uri = format!("http://{addr}/ping");

        smol::block_on(async {
            let body1 = backend
                .get(&uri)
                .unwrap()
                .await
                .unwrap()
                .into_string()
                .await
                .unwrap();
            assert_eq!(body1, CJK_BODY);
            assert_eq!(accepts.load(Ordering::SeqCst), 1);

            // Second request reuses the pooled idle HTTP/1.1 connection.
            let body2 = backend
                .get(&uri)
                .unwrap()
                .await
                .unwrap()
                .into_string()
                .await
                .unwrap();
            assert_eq!(body2, CJK_BODY);
            assert_eq!(accepts.load(Ordering::SeqCst), 1);

            // Network change evicts the idle connection immediately.
            transport.notify_network_change();

            let body3 = backend
                .get(&uri)
                .unwrap()
                .await
                .unwrap()
                .into_string()
                .await
                .unwrap();
            assert_eq!(body3, CJK_BODY);
            assert_eq!(
                accepts.load(Ordering::SeqCst),
                2,
                "post-switch request must dial a fresh connection"
            );
        });
    }

    #[test]
    fn hyper_waits_for_connectivity_until_path_satisfied() {
        let (addr, accepts) = start_counting_keepalive_server();
        let monitor = PathMonitor::manual();
        monitor.set_status(PathStatus::Unsatisfied, false, false);

        let transport = Transport::builder()
            .proxy(Proxy::none())
            .path_monitor(monitor.clone())
            .waits_for_connectivity(true)
            .build()
            .expect("transport builds");
        let mut backend = HyperBackend::new(transport);
        let uri = format!("http://{addr}/wait");

        let accepts_check = Arc::clone(&accepts);
        let flipper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(60));
            assert_eq!(
                accepts_check.load(Ordering::SeqCst),
                0,
                "HyperBackend must not dial while path is Unsatisfied"
            );
            monitor.set_status(PathStatus::Satisfied, false, false);
        });

        smol::block_on(async {
            let body = backend
                .get(&uri)
                .unwrap()
                .await
                .unwrap()
                .into_string()
                .await
                .unwrap();
            assert_eq!(body, CJK_BODY);
            assert_eq!(accepts.load(Ordering::SeqCst), 1);
        });

        flipper.join().unwrap();
    }
}

#[cfg(any(feature = "native-compio", feature = "native-tokio"))]
mod native_network_path {
    use super::*;
    use zenwave::{
        Client as _, ConnectPhase, Error, PathMonitor, PathStatus, Proxy, ResponseExt as _,
        TimedOut, Transport,
        backend::{Driver, NativeBackend},
    };

    fn assert_evicts_idle_h1<D: Driver>() {
        let (addr, accepts) = start_counting_keepalive_server();
        let monitor = PathMonitor::manual();
        let transport = Transport::builder()
            .proxy(Proxy::none())
            .path_monitor(monitor)
            .build()
            .expect("transport builds");
        let mut backend = NativeBackend::with_driver::<D>(transport.clone());
        let uri = format!("http://{addr}/ping");

        smol::block_on(async {
            let body1 = backend
                .get(&uri)
                .unwrap()
                .await
                .unwrap()
                .into_string()
                .await
                .unwrap();
            assert_eq!(body1, CJK_BODY);
            assert_eq!(accepts.load(Ordering::SeqCst), 1);

            let body2 = backend
                .get(&uri)
                .unwrap()
                .await
                .unwrap()
                .into_string()
                .await
                .unwrap();
            assert_eq!(body2, CJK_BODY);
            assert_eq!(accepts.load(Ordering::SeqCst), 1);

            // Trigger network change and give the driver thread a brief moment
            // to process the watcher wakeup before issuing the next request.
            transport.notify_network_change();
            smol::Timer::after(Duration::from_millis(30)).await;

            let body3 = backend
                .get(&uri)
                .unwrap()
                .await
                .unwrap()
                .into_string()
                .await
                .unwrap();
            assert_eq!(body3, CJK_BODY);
            assert_eq!(
                accepts.load(Ordering::SeqCst),
                2,
                "NativeBackend must evict stale idle H1 connections on network change"
            );
        });
    }

    fn assert_waits_for_connectivity<D: Driver>() {
        let (addr, accepts) = start_counting_keepalive_server();
        let monitor = PathMonitor::manual();
        monitor.set_status(PathStatus::Unsatisfied, false, false);

        let transport = Transport::builder()
            .proxy(Proxy::none())
            .path_monitor(monitor.clone())
            .waits_for_connectivity(true)
            .build()
            .expect("transport builds");
        let mut backend = NativeBackend::with_driver::<D>(transport);
        let uri = format!("http://{addr}/wait");

        let accepts_check = Arc::clone(&accepts);
        let flipper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(60));
            assert_eq!(
                accepts_check.load(Ordering::SeqCst),
                0,
                "NativeBackend must hold dials while path is Unsatisfied"
            );
            monitor.set_status(PathStatus::Satisfied, false, false);
        });

        smol::block_on(async {
            let body = backend
                .get(&uri)
                .unwrap()
                .await
                .unwrap()
                .into_string()
                .await
                .unwrap();
            assert_eq!(body, CJK_BODY);
            assert_eq!(accepts.load(Ordering::SeqCst), 1);
        });

        flipper.join().unwrap();
    }

    fn assert_connect_timeout_while_offline<D: Driver>() {
        let (addr, accepts) = start_counting_keepalive_server();
        let monitor = PathMonitor::manual();
        monitor.set_status(PathStatus::Unsatisfied, false, false);

        let transport = Transport::builder()
            .proxy(Proxy::none())
            .path_monitor(monitor)
            .waits_for_connectivity(true)
            .connect_timeout(Duration::from_millis(80))
            .build()
            .expect("transport builds");
        let mut backend = NativeBackend::with_driver::<D>(transport);
        let uri = format!("http://{addr}/timeout");

        smol::block_on(async {
            let error = backend
                .get(&uri)
                .unwrap()
                .await
                .expect_err("offline wait must respect connect_timeout");
            assert!(
                matches!(
                    error,
                    Error::Timeout(TimedOut::Connect {
                        during: ConnectPhase::Queued
                    })
                ),
                "expected Queued connect timeout, got: {error:?}"
            );
            assert_eq!(accepts.load(Ordering::SeqCst), 0);
        });
    }

    #[cfg(feature = "native-compio")]
    #[test]
    fn native_compio_evicts_idle_h1_on_network_change() {
        assert_evicts_idle_h1::<zenwave::backend::Compio>();
    }

    #[cfg(feature = "native-compio")]
    #[test]
    fn native_compio_waits_for_connectivity_and_respects_timeout() {
        assert_waits_for_connectivity::<zenwave::backend::Compio>();
        assert_connect_timeout_while_offline::<zenwave::backend::Compio>();
    }

    #[cfg(feature = "native-tokio")]
    #[test]
    fn native_tokio_evicts_idle_h1_on_network_change() {
        assert_evicts_idle_h1::<zenwave::backend::Tokio>();
    }

    #[cfg(feature = "native-tokio")]
    #[test]
    fn native_tokio_waits_for_connectivity_and_respects_timeout() {
        assert_waits_for_connectivity::<zenwave::backend::Tokio>();
        assert_connect_timeout_while_offline::<zenwave::backend::Tokio>();
    }
}

#[cfg(all(target_vendor = "apple", feature = "apple-backend"))]
mod apple_network_path {
    use super::*;
    use zenwave::{Client as _, Proxy, ResponseExt as _, Transport, backend::AppleBackend};

    #[test]
    fn apple_backend_applies_waits_for_connectivity_and_completes_request() {
        let (addr, _) = start_counting_keepalive_server();
        let transport = Transport::builder()
            .proxy(Proxy::none())
            .waits_for_connectivity(true)
            .build()
            .expect("transport builds");
        assert!(transport.waits_for_connectivity());
        let mut backend = AppleBackend::new(transport);
        let uri = format!("http://{addr}/apple");

        smol::block_on(async {
            let body = backend
                .get(&uri)
                .unwrap()
                .await
                .unwrap()
                .into_string()
                .await
                .unwrap();
            assert_eq!(body, CJK_BODY);
        });
    }
}
