# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.14.0](https://github.com/zen-rs/zenwave/compare/v0.13.0...v0.14.0) - 2026-12-09

### Other

- *(deps)* [**breaking**] update http-kit crates to 0.9.0
- *(release)* set explicit v-prefixed git_tag_name in release-plz.toml

## [0.13.0](https://github.com/zen-rs/zenwave/compare/zenwave-v0.12.0...zenwave-v0.13.0) - 2026-12-07

### Added

- *(transport)* add cross-platform MPTCP support via zenpath
- network path monitoring and switching across backends
- *(webtransport)* add cross-platform WebTransport client support
- feat!(download): concurrent Range downloads with progressor support
- *(embedded)* add lean ECDSA TLS 1.3 provider and wire ESP32-C6 HW crypto
- *(embedded)* HTTP/1.1 keep-alive reuse and bounded no_std TLS session store
- *(embedded)* drop url outside cookie, reuse buffers, and split embedded-tls12
- *(embedded)* add no_std + alloc backend and ESP32-C6 patch guide
- *(native)* add HTTP/2 support over http-kit-h2
- *(backend)* enable native-http3 on WASI targets
- *(tls)* make the ring crypto provider optional behind rustls-ring
- add WASI Preview 3 HTTP client backend
- [**breaking**] per-request timeouts
- [**breaking**] typed connect, exchange, timeout and configuration failures
- the native backend builds for wasm32-wasip2

### Fixed

- *(native)* avoid unused LastLeg binding when unix_socket is disabled
- gate lints and imports across feature slices
- *(download)* allow unused_async on clockless WASI targets
- *(test)* read request path before dropping parts under http3-only builds
- *(http)* size H2 and H3 receive windows for high-BDP links
- *(native)* keep native-ring from activating the rustls feature
- fail a dial's expired waiters with the phase it reached
- bound a dial by the requests waiting for it
- *(tls)* import Cause for the WASI verifier
- *(transport)* report the WASI root store's failures as trust-store errors
- *(transport)* bound a TCP attempt only by the caller's connect timeout
- *(error)* leave native-tls verification failures unclassified

### Other

- *(test)* remove temporary wasm fixture port pin after stow 0.22.7
- *(wasm)* assert InvalidUri for empty authority and InvalidTarget for relative URI
- *(wasm)* enable webtransport in wasm-pack tests and pin fixture port
- *(workerd)* update http-kit lockfile for wt feature
- *(native)* expect ErrorKind::ConnectionRefused on Windows compio 0.20
- *(deps)* update compio to 0.20.0-beta.2 branch
- Merge remote-tracking branch 'origin/main' into feat/concurrent-download-235
- restore wasm-pack Safari lane with native arm64 wasm-pack
- *(test)* bump http-kit in nested lockfiles and switch esp32c6 lane to stow
- Merge branch 'main' into feat/esp32c6-smoke
- Merge remote-tracking branch 'origin/main' into ci/stow
- drop the wasm-pack Safari lane
- warm up safaridriver before the wasm-pack Safari tests
- *(embedded)* add esp-emu ESP32-C6 smoke lane and fill in the embedded guide
- diagnose the safaridriver startup failure on arm64 runners
- restore the Safari lane with a user-TCC automation grant
- retry the Safari lane on macos-latest
- pin the Safari lane to macos-15
- drop the Intel macOS runner; drop leftover rust-cache inputs
- Merge remote-tracking branch 'origin/main' into ci/stow
- cache builds with stow instead of Swatinem/rust-cache
- deny cargo::unused_dependencies
- extract the shared fixture into zenwave-test-fixture ([#221](https://github.com/zen-rs/zenwave/pull/221))
- Skip engine-only combinations in the powerset: the engine's deps are dead beside backends that bring their own TLS
- fmt
- Skip the no-builtin-provider test under native-ring as well
- Scope webpki-roots to WASI, the only target that compiles it
- Resolve webpki-roots where the engine verifier compiles it and give native-http3 the dns runtime's async-net
- Move rustls-pki-types and hyper-util to unconditional deps: proxy and transport code reference them on every target
- fmt
- Restore rustls-pki-types and hyper-util as unconditional deps and give test code its own async-net and http-body-util
- replace the cargo-machete job with cargo::unused_dependencies
- *(onecrl)* move the snapshot pin to 1795116559417
- *(wasm)* build WASI BoringSSL and ring with wasi-sdk-34
- apply nightly clippy fix for wasm32-wasip3
- Merge remote-tracking branch 'origin/main' into deps/208-fork-sources
- *(deps)* take executor-core from main
- *(deps)* take http-kit, compio and executor-core from git
- take compio from the branch http-kit builds on
- name the refusal each runtime reports for a closed port
- Merge remote-tracking branch 'origin/main' into feat/194-typed-failures
- Merge remote-tracking branch 'origin/main' into feat/196-native-wasip2
- Merge remote-tracking branch 'origin/main' into feat/194-typed-failures
- *(onecrl)* move the snapshot pin to 1794348206673
- build the native backend for wasm32-wasip2

## [0.12.0](https://github.com/zen-rs/zenwave/compare/v0.11.0...v0.12.0) - 2026-11-11

### Added

- *(deps)* [**breaking**] build on the released http-kit 0.8
- [**breaking**] the native backend takes its sockets, resolver and clock from the caller

### Fixed

- *(deps)* require http-kit-io 0.6.1, which returns file slots without spawning at teardown
- follow http-kit's compio driver value and bound TLS-accepting test helpers
- compile the HTTPS-record lookup only where something calls it

### Other

- *(native)* pass the offer as an option

## [0.11.0](https://github.com/zen-rs/zenwave/compare/v0.10.2...v0.11.0) - 2026-11-11

### Added

- *(native)* [**breaking**] pipe-aware bodies and a spliceable Switched
- *(native)* kernel TLS on Linux behind native-kernel-tls

### Other

- *(native)* give the kernel TLS request its host, gate the mode on a driver
- approve bot pull requests' held CI instead of dispatching it
- restore the job lines the tier removal joined
- release from main and retire dev

## [0.10.2](https://github.com/zen-rs/zenwave/compare/v0.10.1...v0.10.2) - 2026-11-11

### Fixed

- *(hyper)* race QUIC dials over the streaming resolution

### Other

- Merge pull request #182 from zen-rs/fix/177-hyper-quic-resolve

## [0.10.1](https://github.com/zen-rs/zenwave/compare/v0.10.0...v0.10.1) - 2026-11-11

### Added

- *(native)* connect and read timeouts on the transport

### Fixed

- *(native)* race QUIC dials over the streaming resolution
- *(native)* gate the h3 OCSP test helpers on a runtime
- *(native)* pass the stapled OCSP response to the HTTP/3 verifier
- *(transport)* answer localhost without the system resolver and honour the resolution delay
- *(hyper)* carry HTTP/3 trailers through the body in both directions

### Other

- *(native)* show the stapled OCSP response to the verifier over TLS as over HTTP/3
- *(native)* read timeout through http-kit-h1's client config
- Merge remote-tracking branch 'origin/dev' into feat/169-native-timeouts

## [0.10.0](https://github.com/zen-rs/zenwave/compare/v0.9.1...v0.10.0) - 2026-11-10

### Added

- hand the stream a 101 switched to the native backend's caller

### Fixed

- *(hyper)* record Alt-Svc at the call site so finish_response needs no self
- [**breaking**] return error statuses as responses, with an opt-in layer to fail on them
- build `native-backend` without a driver runtime

### Other

- Merge remote-tracking branch 'origin/dev' into feat/159-native-upgrade
- build the status tests only with a default backend
- Merge remote-tracking branch 'origin/dev' into fix/160-error-status-layer

## [0.9.1](https://github.com/zen-rs/zenwave/compare/v0.9.0...v0.9.1) - 2026-11-10

### Added

- *(native)* unix sockets, TLS through HTTPS proxies, verified h3 and a true QUIC/TCP race
- *(backend)* native backend on http-kit-h1 and http-kit-h3 over http-kit-io

### Fixed

- compile the pool's route items only with a pooling backend
- gate the QUIC-only debug import and give the h3 test CAs distinct names

### Other

- test the native backend on compio and tokio and clippy its feature powerset
- *(native)* h1, TLS and h3 against in-process http-kit servers on compio and tokio
- *(transport)* share routing, happy eyeballs, SOCKS5 and h3 discovery across connectors

## [0.9.0](https://github.com/zen-rs/zenwave/compare/v0.8.0...v0.9.0) - 2026-11-10

### Added

- [**breaking**] clients are SendEndpoint, their middleware SendMiddleware

### Fixed

- adapt to http-kit's frame-based Body
- *(redirect)* preserve method and body across 307/308 hops ([#149](https://github.com/zen-rs/zenwave/pull/149))

### Other

- depend on http-kit 0.5
- drop the typos check

## [0.8.0](https://github.com/zen-rs/zenwave/compare/v0.7.1...v0.8.0) - 2026-10-29

### Added

- *(cookie)* reject Domain attributes naming a public suffix
- *(onecrl)* opt-in refresh past the compiled baseline
- *(tls)* refuse OneCRL-listed certificates on the webpki verifiers
- *(tls)* distrust compromised CA keys ahead of platform verification ([#102](https://github.com/zen-rs/zenwave/pull/102))
- *(transport)* connect over unix domain sockets ([#100](https://github.com/zen-rs/zenwave/pull/100))

### Fixed

- *(deps)* require http-kit 0.4.4
- *(build)* watch packaged assets only where they exist
- *(h3)* return a response the server sent before reading the whole request
- *(deps)* hold test_executors at 0.4 and wasm-streams at 0.5
- *(wasm)* lint the wasm32 build in CI and clear its warnings
- *(websocket)* close oversized wasm messages with a script-legal code
- *(websocket)* enforce message size limits on wasm32
- *(deps)* distrust the compromised eMudhra intermediates and update dependencies
- *(cookie)* [**breaking**] scope cookies per RFC 6265 and handle them on every redirect hop
- *(retry)* [**breaking**] retry only transient failures
- *(onecrl)* verify every refresh-test handshake and satisfy Linux clippy
- *(transport)* compile unix socket support only where unix sockets exist
- *(transport)* allow unix_socket to go unused off unix
- *(transport)* unix socket support builds clean off unix and on the iOS simulator
- *(redirect)* follow only redirect statuses, return 304 and other 3xx unchanged ([#98](https://github.com/zen-rs/zenwave/pull/98))
- *(pool)* never reuse an h2 connection the server sent GOAWAY on ([#96](https://github.com/zen-rs/zenwave/pull/96))
- *(transport)* keep QUIC connections alive through the idle timeout ([#94](https://github.com/zen-rs/zenwave/pull/94))

### Other

- Merge remote-tracking branch 'origin/dev' into fix/138-build-rerun
- Merge remote-tracking branch 'origin/dev' into fix/136-h3-flakes
- *(hyper)* stop asserting how the GOAWAY test's connection ends
- *(hyper)* count QUIC dials by connection ID in the backoff test
- Merge pull request #135 from zen-rs/fix/122-goaway-hang
- *(hyper)* keep the GOAWAY fixture's h2 connection polled while reading a body
- Merge pull request #126 from zen-rs/fix/120-deps-emudhra
- Merge pull request #131 from zen-rs/fix/125-wasm-clippy
- run CI on pull requests only, tiered by base branch
- Merge remote-tracking branch 'origin/dev' into fix/120-deps-emudhra
- Merge remote-tracking branch 'origin/dev' into fix/125-wasm-clippy
- Merge pull request #124 from zen-rs/fix/119-cookie-scoping
- Merge remote-tracking branch 'origin/dev' into fix/120-deps-emudhra
- Merge origin/dev into fix/125-wasm-clippy
- Merge pull request #127 from zen-rs/fix/118-wasm-ws-limits
- Merge remote-tracking branch 'origin/dev' into fix/119-cookie-scoping
- *(unix)* bind the test listeners before spawning their servers
- *(cookie)* drop the 0.0.0.0 Secure-over-http fixture test
- Merge remote-tracking branch 'origin/dev' into fix/120-deps-emudhra
- *(retry)* count attempts above the backend
- Merge pull request #116 from zen-rs/feat/111-onecrl-refresh
- *(onecrl)* give the test changeset endpoint a path
- *(onecrl)* name the refresh stage that failed when a chain stays accepted
- move the OneCRL snapshot pin on a schedule
- *(test)* run the OneCRL tests on the hyper rustls lane
- Merge pull request #112 from zen-rs/feat/109-onecrl-baseline
- *(tls)* refuse OneCRL-listed chains over real handshakes
- *(release)* package the pinned OneCRL snapshot
- Merge remote-tracking branch 'origin/revert/102-compromised-ca-blocklist' into fix/unix-socket-ci
- Revert "feat(tls): distrust compromised CA keys ahead of platform verification ([#102](https://github.com/zen-rs/zenwave/pull/102))"

## [0.7.1](https://github.com/zen-rs/zenwave/compare/v0.7.0...v0.7.1) - 2026-09-23

### Fixed

- *(retry)* replay a copy of the request on every attempt ([#90](https://github.com/zen-rs/zenwave/pull/90))

## [0.7.0](https://github.com/zen-rs/zenwave/compare/v0.6.1...v0.7.0) - 2026-09-21

### Added

- add HTTP/3 discovery and connection racing
- pool hyper connections per origin in the transport
- *(hyper)* negotiate ALPN and speak HTTP/2 over TLS

### Fixed

- tell cargo-machete the fixture binary's dependencies are used
- address review findings on h3 discovery
- refuse non-HTTP schemes when building a request
- *(pool)* lossless lease release, fresh-dial retries, origin sweeping
- *(rustls)* allow unnecessary_wraps on negotiated_alpn
- *(native-tls)* propagate negotiated_alpn errors
- *(transport)* gate Protocol::Http2 behind the http2 feature
- *(transport)* allow Http2OrHttp1 unused without hyper-backend

### Other

- publish from the push event, waiting for the commit's checks
- Merge pull request #81 from zen-rs/ci/release-pr-on-dev
- open the release pull request against dev
- let release-plz's pull request reach main
- serve the wasm and workerd lanes from the local fixture
- extract the httpbin fixture for reuse and answer CORS preflights
- abandon a body the server never finishes
- prove pooled h1 reuse with fixture accept counts
- serve the local httpbin fixture with hyper's server
- note the per-origin connection pool in AGENTS.md
- Merge remote-tracking branch 'origin/dev' into feat/connection-pool
- restore trailing newlines
- Merge remote-tracking branch 'origin/dev' into feat/alpn-http2
- run tests with cargo nextest ([#63](https://github.com/zen-rs/zenwave/pull/63))
- publish to crates.io via OIDC trusted publishing ([#61](https://github.com/zen-rs/zenwave/pull/61))
- gate pull requests into main so only dev may merge ([#62](https://github.com/zen-rs/zenwave/pull/62))
- *(websocket)* drain the server socket through the close handshake
- *(release)* turn the semver check back on ([#59](https://github.com/zen-rs/zenwave/pull/59))

## [0.6.1](https://github.com/zen-rs/zenwave/compare/v0.6.0...v0.6.1) - 2026-09-11

### Fixed

- make the TLS engine features additive
- *(android)* keep rustls-platform-verifier off wasm32 as well
- *(android)* verify against the system trust anchors on disk

### Other

- Merge remote-tracking branch 'origin/main' into android/system-anchors

## [0.6.0](https://github.com/zen-rs/zenwave/compare/v0.5.3...v0.6.0) - 2026-09-03

### Added

- [**breaking**] build the default client from a Transport
- [**breaking**] apple backend follows Transport
- [**breaking**] curl backend follows Transport
- [**breaking**] transport-level proxy rules for hyper and websockets
- [**breaking**] unify TLS behind Transport with platform-verified rustls and extra roots

### Fixed

- compile the TLS engine only when hyper or websockets consume it
- *(curl)* check revocation best-effort so Schannel accepts CAs without a CRL

### Other

- Merge pull request #50 from zen-rs/main
- install cargo-audit as a prebuilt binary
- *(android)* tell cargo-machete about the fixtures included via #[path]
- *(android)* instrumented app exercising the platform verifier on a real device
- run the iOS suite with simctl spawn, document App Transport Security
- engineless feature slice with a single backend
- keep the slow backend far behind the timeout it must lose to
- clippy the feature powerset on three OSes, run the suite on an iOS simulator and an Android device
- keep the Transport doctest compiling on wasm32
- pick explicit TLS engines now that rustls and native-tls are exclusive

## [0.5.3](https://github.com/zen-rs/zenwave/compare/v0.5.2...v0.5.3) - 2026-09-02

### Fixed

- *(wasm)* find fetch on globalThis, not only on window

### Other

- run zenwave inside a real Cloudflare Worker, and take fetch from globalThis
- Merge pull request #26 from zen-rs/main

## [0.5.2](https://github.com/zen-rs/zenwave/compare/v0.5.1...v0.5.2) - 2026-09-02

### Fixed

- *(wasm)* hand fetch the request body as bytes, never a ReadableStream

### Other

- Merge pull request #22 from zen-rs/main

## [0.5.1](https://github.com/zen-rs/zenwave/compare/v0.5.0...v0.5.1) - 2026-08-29

### Fixed

- use wasm-streams 0.5 so wasm32 links with skyzen

### Other

- leave crate version to release-plz
- Merge pull request #14 from zen-rs/fix/wasm-streams-0.5
- Rewrite README, add AGENTS.md, remove stale AGENT.md

## [0.5.0](https://github.com/zen-rs/zenwave/compare/v0.4.0...v0.5.0) - 2026-07-18

### Other

- Fix cross-target redirect regression test
- stream response bodies incrementally

## [0.4.0](https://github.com/zen-rs/zenwave/compare/v0.3.0...v0.4.0) - 2026-07-11

### Other

- Reduce hyper error size
- Fix nightly async trait lint
- Fix release automation and pending dev changes
- Add mobile target CI checks
- Switch Async Runtime to Smol
- Add native WebSocket TLS support
- Delete BROWSER_TEST_STATUS.md
- Implement RFC 8305 Happy Eyeballs
- Enable redirects by default
- Polish request builder formatting
- Restore fallible request builder construction
- Use origin-form URIs in hyper backend requests
