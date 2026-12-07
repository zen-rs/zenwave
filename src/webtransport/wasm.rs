//! Browser / WASM WebTransport client over the W3C `WebTransport` API.
//!
//! Uses lightweight, direct `#[wasm_bindgen]` extern bindings so downstream
//! `wasm32-unknown-unknown` builds require **no**
//! `--cfg=web_sys_unstable_apis` compiler flag.

use core::{
    fmt,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
use std::{io, sync::Arc};

use async_lock::Mutex;
use futures_io::{AsyncRead, AsyncWrite};
use http_kit::utils::{ByteStr, Bytes};
use js_sys::{Array, Object, Promise, Reflect, Uint8Array};
use wasm_bindgen::{JsCast as _, JsValue, prelude::wasm_bindgen};
use wasm_bindgen_futures::JsFuture;

use super::{CloseInfo, CongestionControl, WebTransportConfig, WebTransportError};
use crate::{Transport, single_threaded::SingleThreaded};

// Direct W3C WebTransport and WHATWG Streams JS bindings (no unstable web-sys cfg needed).
#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_name = WebTransport)]
    #[derive(Clone, Debug)]
    type JsWebTransport;

    #[wasm_bindgen(constructor, catch, js_class = "WebTransport")]
    fn new_with_options(url: &str, options: &JsValue) -> Result<JsWebTransport, JsValue>;

    #[wasm_bindgen(method, getter, js_class = "WebTransport")]
    fn ready(this: &JsWebTransport) -> Promise;

    #[wasm_bindgen(method, getter, js_class = "WebTransport")]
    fn closed(this: &JsWebTransport) -> Promise;

    #[wasm_bindgen(method, js_class = "WebTransport")]
    fn close(this: &JsWebTransport, close_info: &JsValue);

    #[wasm_bindgen(method, getter, js_class = "WebTransport")]
    fn datagrams(this: &JsWebTransport) -> JsDatagramDuplex;

    #[wasm_bindgen(method, js_class = "WebTransport", js_name = createBidirectionalStream)]
    fn create_bidirectional_stream(this: &JsWebTransport) -> Promise;

    #[wasm_bindgen(method, getter, js_class = "WebTransport", js_name = incomingBidirectionalStreams)]
    fn incoming_bidirectional_streams(this: &JsWebTransport) -> JsReadableStream;

    #[wasm_bindgen(method, js_class = "WebTransport", js_name = createUnidirectionalStream)]
    fn create_unidirectional_stream(this: &JsWebTransport) -> Promise;

    #[wasm_bindgen(method, getter, js_class = "WebTransport", js_name = incomingUnidirectionalStreams)]
    fn incoming_unidirectional_streams(this: &JsWebTransport) -> JsReadableStream;

    #[derive(Clone, Debug)]
    type JsDatagramDuplex;

    #[wasm_bindgen(method, getter)]
    fn readable(this: &JsDatagramDuplex) -> JsReadableStream;

    #[wasm_bindgen(method, getter)]
    fn writable(this: &JsDatagramDuplex) -> JsWritableStream;

    #[wasm_bindgen(method, getter, js_name = maxDatagramSize)]
    fn max_datagram_size(this: &JsDatagramDuplex) -> u32;

    #[derive(Clone, Debug)]
    type JsBidirectionalStream;

    #[wasm_bindgen(method, getter)]
    fn readable(this: &JsBidirectionalStream) -> JsReadableStream;

    #[wasm_bindgen(method, getter)]
    fn writable(this: &JsBidirectionalStream) -> JsWritableStream;

    #[derive(Clone, Debug)]
    type JsReadableStream;

    #[wasm_bindgen(method, js_name = getReader)]
    fn get_reader(this: &JsReadableStream) -> JsStreamReader;

    #[derive(Clone, Debug)]
    type JsWritableStream;

    #[wasm_bindgen(method, js_name = getWriter)]
    fn get_writer(this: &JsWritableStream) -> JsStreamWriter;

    #[derive(Clone, Debug)]
    type JsStreamReader;

    #[wasm_bindgen(method)]
    fn read(this: &JsStreamReader) -> Promise;

    #[wasm_bindgen(method)]
    fn cancel(this: &JsStreamReader, reason: &JsValue) -> Promise;

    #[derive(Clone, Debug)]
    type JsStreamWriter;

    #[wasm_bindgen(method, getter)]
    fn ready(this: &JsStreamWriter) -> Promise;

    #[wasm_bindgen(method)]
    fn write(this: &JsStreamWriter, chunk: &JsValue) -> Promise;

    #[wasm_bindgen(method)]
    fn close(this: &JsStreamWriter) -> Promise;

    #[wasm_bindgen(method)]
    fn abort(this: &JsStreamWriter, reason: &JsValue) -> Promise;
}

/// Establish a WebTransport session from the browser environment with default
/// configuration.
///
/// # Errors
///
/// Returns [`WebTransportError::Unsupported`] if the host runtime (such as
/// `workerd`) does not expose `globalThis.WebTransport`, or an error if the
/// URI or handshake fails.
pub fn connect(
    uri: impl AsRef<str>,
) -> impl Future<Output = Result<WebTransportSession, WebTransportError>> + Send {
    SingleThreaded(async move {
        connect_with(uri, &Transport::system(), WebTransportConfig::default()).await
    })
}

/// Establish a WebTransport session from the browser environment.
///
/// The browser owns trust and proxying, so `_transport` carries no state here;
/// `config.server_certificate_hashes`, `config.congestion_control`,
/// `config.allow_pooling`, and `config.protocols` are forwarded to the W3C
/// `WebTransport` constructor.
///
/// # Errors
///
/// Returns [`WebTransportError::Unsupported`] if `globalThis.WebTransport` is
/// unavailable, or an error if the URI is invalid or the handshake fails.
pub fn connect_with<U>(
    uri: U,
    _transport: &Transport,
    config: WebTransportConfig,
) -> impl Future<Output = Result<WebTransportSession, WebTransportError>> + Send + use<U>
where
    U: AsRef<str>,
{
    SingleThreaded(async move {
        let parsed: http::Uri = uri.as_ref().parse()?;
        match parsed.scheme_str() {
            Some("https") => {}
            Some(other) => return Err(WebTransportError::UnsupportedScheme(other.to_owned())),
            None => {
                return Err(WebTransportError::InvalidTarget(
                    "WebTransport URI is missing a scheme",
                ));
            }
        }
        if parsed.host().is_none_or(str::is_empty) {
            return Err(WebTransportError::InvalidTarget(
                "WebTransport URI is missing a host",
            ));
        }

        let wt_ctor = Reflect::get(&js_sys::global(), &JsValue::from_str("WebTransport"))
            .unwrap_or(JsValue::UNDEFINED);
        if wt_ctor.is_undefined() || wt_ctor.is_null() {
            return Err(WebTransportError::Unsupported);
        }

        let options = build_options(&config);
        let wt = JsWebTransport::new_with_options(uri.as_ref(), &options)
            .map_err(|e| map_js_error(&e))?;
        JsFuture::from(wt.ready())
            .await
            .map_err(|e| map_js_error(&e))?;

        let protocol = Reflect::get(&wt, &JsValue::from_str("protocol"))
            .ok()
            .and_then(|v| v.as_string())
            .filter(|s| !s.is_empty());
        let datagrams = wt.datagrams();
        let bi_reader = wt.incoming_bidirectional_streams().get_reader();
        let uni_reader = wt.incoming_unidirectional_streams().get_reader();
        let dgram_reader = datagrams.readable().get_reader();
        let dgram_writer = datagrams.writable().get_writer();

        let inner = Arc::new(SingleThreaded(SessionState {
            wt,
            protocol,
            bi_reader: Mutex::new(bi_reader),
            uni_reader: Mutex::new(uni_reader),
            dgram_reader: Mutex::new(dgram_reader),
            dgram_writer: Mutex::new(dgram_writer),
        }));
        Ok(WebTransportSession { inner })
    })
}

struct SessionState {
    wt: JsWebTransport,
    protocol: Option<String>,
    bi_reader: Mutex<JsStreamReader>,
    uni_reader: Mutex<JsStreamReader>,
    dgram_reader: Mutex<JsStreamReader>,
    dgram_writer: Mutex<JsStreamWriter>,
}

/// A live browser WebTransport session.
#[derive(Clone)]
pub struct WebTransportSession {
    inner: Arc<SingleThreaded<SessionState>>,
}

impl fmt::Debug for WebTransportSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebTransportSession")
            .field("protocol", &self.inner.protocol)
            .finish_non_exhaustive()
    }
}

impl WebTransportSession {
    /// Negotiated application subprotocol from `wt.protocol`, if any.
    #[must_use]
    pub fn protocol(&self) -> Option<&str> {
        self.inner.protocol.as_deref()
    }
    /// Open a new bidirectional WebTransport stream.
    ///
    /// # Errors
    ///
    /// Returns an error if the session closed or the browser rejected the stream.
    pub fn open_bi(
        &self,
    ) -> impl Future<Output = Result<(SendStream, RecvStream), WebTransportError>> + Send + '_ {
        SingleThreaded(async move {
            let val = JsFuture::from(self.inner.wt.create_bidirectional_stream())
                .await
                .map_err(|e| map_js_error(&e))?;
            let bidi: JsBidirectionalStream = val.unchecked_into();
            Ok((
                SendStream::new(bidi.writable().get_writer()),
                RecvStream::new(bidi.readable().get_reader()),
            ))
        })
    }

    /// Accept the next server-initiated bidirectional WebTransport stream.
    ///
    /// # Errors
    ///
    /// Returns [`WebTransportError::Closed`] once the session ends.
    pub fn accept_bi(
        &self,
    ) -> impl Future<Output = Result<(SendStream, RecvStream), WebTransportError>> + Send + '_ {
        SingleThreaded(async move {
            let reader = self.inner.bi_reader.lock().await;
            let result = JsFuture::from(reader.read())
                .await
                .map_err(|e| map_js_error(&e))?;
            drop(reader);
            if is_done(&result) {
                return Err(WebTransportError::Closed(CloseInfo::clean()));
            }
            let val =
                Reflect::get(&result, &JsValue::from_str("value")).map_err(|e| map_js_error(&e))?;
            let bidi: JsBidirectionalStream = val.unchecked_into();
            Ok((
                SendStream::new(bidi.writable().get_writer()),
                RecvStream::new(bidi.readable().get_reader()),
            ))
        })
    }

    /// Open a new unidirectional WebTransport send stream.
    ///
    /// # Errors
    ///
    /// Returns an error if the session closed or stream creation failed.
    pub fn open_uni(
        &self,
    ) -> impl Future<Output = Result<SendStream, WebTransportError>> + Send + '_ {
        SingleThreaded(async move {
            let val = JsFuture::from(self.inner.wt.create_unidirectional_stream())
                .await
                .map_err(|e| map_js_error(&e))?;
            let writable: JsWritableStream = val.unchecked_into();
            Ok(SendStream::new(writable.get_writer()))
        })
    }

    /// Accept the next server-initiated unidirectional WebTransport receive stream.
    ///
    /// # Errors
    ///
    /// Returns [`WebTransportError::Closed`] once the session ends.
    pub fn accept_uni(
        &self,
    ) -> impl Future<Output = Result<RecvStream, WebTransportError>> + Send + '_ {
        SingleThreaded(async move {
            let reader = self.inner.uni_reader.lock().await;
            let result = JsFuture::from(reader.read())
                .await
                .map_err(|e| map_js_error(&e))?;
            drop(reader);
            if is_done(&result) {
                return Err(WebTransportError::Closed(CloseInfo::clean()));
            }
            let val =
                Reflect::get(&result, &JsValue::from_str("value")).map_err(|e| map_js_error(&e))?;
            let readable: JsReadableStream = val.unchecked_into();
            Ok(RecvStream::new(readable.get_reader()))
        })
    }

    /// Send an unreliable WebTransport datagram.
    ///
    /// # Errors
    ///
    /// Returns [`WebTransportError::DatagramTooLarge`] if `payload` exceeds
    /// [`max_datagram_size`](Self::max_datagram_size), or an error if the
    /// session closed.
    pub fn send_datagram(
        &self,
        payload: Bytes,
    ) -> impl Future<Output = Result<(), WebTransportError>> + Send + '_ {
        SingleThreaded(async move {
            if let Some(max) = self.max_datagram_size()
                && payload.len() > max
            {
                return Err(WebTransportError::DatagramTooLarge {
                    len: payload.len(),
                    max,
                });
            }
            let writer = self.inner.dgram_writer.lock().await;
            let ready_fut = writer.ready();
            drop(writer);
            JsFuture::from(ready_fut)
                .await
                .map_err(|e| map_js_error(&e))?;
            let arr = Uint8Array::from(&payload[..]);
            let writer = self.inner.dgram_writer.lock().await;
            let write_fut = writer.write(&arr.into());
            drop(writer);
            JsFuture::from(write_fut)
                .await
                .map_err(|e| map_js_error(&e))?;
            Ok(())
        })
    }

    /// Receive the next unreliable WebTransport datagram.
    ///
    /// # Errors
    ///
    /// Returns [`WebTransportError::Closed`] once the session ends.
    pub fn recv_datagram(
        &self,
    ) -> impl Future<Output = Result<Bytes, WebTransportError>> + Send + '_ {
        SingleThreaded(async move {
            let reader = self.inner.dgram_reader.lock().await;
            let result = JsFuture::from(reader.read())
                .await
                .map_err(|e| map_js_error(&e))?;
            drop(reader);
            if is_done(&result) {
                return Err(WebTransportError::Closed(CloseInfo::clean()));
            }
            let val =
                Reflect::get(&result, &JsValue::from_str("value")).map_err(|e| map_js_error(&e))?;
            let arr: Uint8Array = val.unchecked_into();
            Ok(Bytes::from(arr.to_vec()))
        })
    }

    /// Maximum datagram payload size reported by the browser.
    #[must_use]
    pub fn max_datagram_size(&self) -> Option<usize> {
        let size = self.inner.wt.datagrams().max_datagram_size() as usize;
        (size > 0).then_some(size)
    }

    /// Gracefully close the session with `code` and `reason`.
    pub fn close(&self, code: u32, reason: impl Into<ByteStr>) {
        let reason = reason.into();
        let info = Object::new();
        let _ = Reflect::set(&info, &JsValue::from_str("closeCode"), &JsValue::from(code));
        let _ = Reflect::set(
            &info,
            &JsValue::from_str("reason"),
            &JsValue::from_str(&reason),
        );
        self.inner.wt.close(&info.into());
    }

    /// Resolves with [`CloseInfo`] once the session closes.
    pub fn closed(&self) -> impl Future<Output = CloseInfo> + Send + '_ {
        SingleThreaded(async move {
            match JsFuture::from(self.inner.wt.closed()).await {
                Ok(val) => {
                    let code = Reflect::get(&val, &JsValue::from_str("closeCode"))
                        .ok()
                        .and_then(|v| v.as_f64())
                        .map_or(0, f64_to_u32);
                    let reason = Reflect::get(&val, &JsValue::from_str("reason"))
                        .ok()
                        .and_then(|v| v.as_string())
                        .unwrap_or_default();
                    CloseInfo::new(code, reason)
                }
                Err(err) => CloseInfo::new(0, format_js_error(&err)),
            }
        })
    }
}

/// Sending half of a browser WebTransport stream.
pub struct SendStream {
    writer: SingleThreaded<JsStreamWriter>,
    in_flight: Option<SingleThreaded<JsFuture>>,
    in_flight_len: usize,
    finished: bool,
}

impl fmt::Debug for SendStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendStream").finish_non_exhaustive()
    }
}

impl SendStream {
    const fn new(writer: JsStreamWriter) -> Self {
        Self {
            writer: SingleThreaded(writer),
            in_flight: None,
            in_flight_len: 0,
            finished: false,
        }
    }

    /// Write a chunk of bytes with backpressure (`writer.ready()`).
    ///
    /// # Errors
    ///
    /// Returns [`WebTransportError::StreamStopped`] or a connection error.
    pub fn write_chunk(
        &mut self,
        chunk: Bytes,
    ) -> impl Future<Output = Result<(), WebTransportError>> + Send + '_ {
        SingleThreaded(async move {
            if self.finished {
                return Err(WebTransportError::Closed(CloseInfo::clean()));
            }
            JsFuture::from(self.writer.ready())
                .await
                .map_err(|e| map_js_write_error(&e))?;
            if chunk.is_empty() {
                return Ok(());
            }
            let arr = Uint8Array::from(&chunk[..]);
            JsFuture::from(self.writer.write(&arr.into()))
                .await
                .map_err(|e| map_js_write_error(&e))?;
            Ok(())
        })
    }

    /// Cleanly finish the stream (`FIN`).
    ///
    /// # Errors
    ///
    /// Returns an error if closing the writer fails.
    pub fn finish(&mut self) -> impl Future<Output = Result<(), WebTransportError>> + Send + '_ {
        SingleThreaded(async move {
            if self.finished {
                return Ok(());
            }
            self.finished = true;
            JsFuture::from(self.writer.close())
                .await
                .map_err(|e| map_js_write_error(&e))?;
            Ok(())
        })
    }

    /// Abruptly reset the send half with WebTransport application error `code`.
    pub fn reset(&mut self, code: u32) {
        if !self.finished {
            self.finished = true;
            let _ = self.writer.abort(&JsValue::from(code));
        }
    }
}

impl AsyncWrite for SendStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.finished {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WebTransport send stream is finished",
            )));
        }
        if this.in_flight.is_none() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let arr = Uint8Array::from(buf);
            let promise = this.writer.write(&arr.into());
            this.in_flight = Some(SingleThreaded(JsFuture::from(promise)));
            this.in_flight_len = buf.len();
        }
        let fut = this.in_flight.as_mut().expect("in_flight set");
        match Pin::new(fut).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(_)) => {
                this.in_flight = None;
                let written = this.in_flight_len;
                this.in_flight_len = 0;
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(err)) => {
                this.in_flight = None;
                this.finished = true;
                Poll::Ready(Err(io::Error::other(map_js_write_error(&err))))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if let Some(fut) = this.in_flight.as_mut() {
            match Pin::new(fut).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(_)) => {
                    this.in_flight = None;
                    this.in_flight_len = 0;
                }
                Poll::Ready(Err(err)) => {
                    this.in_flight = None;
                    this.finished = true;
                    return Poll::Ready(Err(io::Error::other(map_js_write_error(&err))));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.as_mut().poll_flush(cx).is_pending() {
            return Poll::Pending;
        }
        let this = &mut *self;
        if !this.finished {
            this.finished = true;
            let _ = this.writer.close();
        }
        Poll::Ready(Ok(()))
    }
}

/// Receiving half of a browser WebTransport stream.
pub struct RecvStream {
    reader: SingleThreaded<JsStreamReader>,
    buffered: Bytes,
    in_flight: Option<SingleThreaded<JsFuture>>,
    done: bool,
}

impl fmt::Debug for RecvStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecvStream").finish_non_exhaustive()
    }
}

impl RecvStream {
    const fn new(reader: JsStreamReader) -> Self {
        Self {
            reader: SingleThreaded(reader),
            buffered: Bytes::new(),
            in_flight: None,
            done: false,
        }
    }

    /// Read up to `max_len` bytes, returning `Ok(None)` on clean `FIN`.
    ///
    /// # Errors
    ///
    /// Returns [`WebTransportError::StreamReset`] or a connection error.
    pub fn read_chunk(
        &mut self,
        max_len: usize,
    ) -> impl Future<Output = Result<Option<Bytes>, WebTransportError>> + Send + '_ {
        SingleThreaded(async move {
            if !self.buffered.is_empty() {
                let take = max_len.min(self.buffered.len());
                return Ok(Some(self.buffered.split_to(take)));
            }
            if self.done {
                return Ok(None);
            }
            let result = JsFuture::from(self.reader.read())
                .await
                .map_err(|e| map_js_read_error(&e))?;
            if is_done(&result) {
                self.done = true;
                return Ok(None);
            }
            let val = Reflect::get(&result, &JsValue::from_str("value"))
                .map_err(|e| map_js_read_error(&e))?;
            let arr: Uint8Array = val.unchecked_into();
            let mut bytes = Bytes::from(arr.to_vec());
            if bytes.len() > max_len {
                let head = bytes.split_to(max_len);
                self.buffered = bytes;
                Ok(Some(head))
            } else {
                Ok(Some(bytes))
            }
        })
    }

    /// Send `STOP_SENDING` with WebTransport application error `code`.
    pub fn stop(&mut self, code: u32) {
        if !self.done {
            self.done = true;
            let _ = self.reader.cancel(&JsValue::from(code));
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
        if this.done || buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.in_flight.is_none() {
            this.in_flight = Some(SingleThreaded(JsFuture::from(this.reader.read())));
        }
        let fut = this.in_flight.as_mut().expect("in_flight set");
        match Pin::new(fut).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(result)) => {
                this.in_flight = None;
                if is_done(&result) {
                    this.done = true;
                    return Poll::Ready(Ok(0));
                }
                let Ok(val) = Reflect::get(&result, &JsValue::from_str("value")) else {
                    this.done = true;
                    return Poll::Ready(Err(io::Error::other("missing WebTransport chunk value")));
                };
                let arr: Uint8Array = val.unchecked_into();
                let mut bytes = Bytes::from(arr.to_vec());
                let take = buf.len().min(bytes.len());
                let head = bytes.split_to(take);
                buf[..take].copy_from_slice(&head);
                if !bytes.is_empty() {
                    this.buffered = bytes;
                }
                Poll::Ready(Ok(take))
            }
            Poll::Ready(Err(err)) => {
                this.in_flight = None;
                this.done = true;
                Poll::Ready(Err(io::Error::other(map_js_read_error(&err))))
            }
        }
    }
}

fn build_options(config: &WebTransportConfig) -> JsValue {
    let opts = Object::new();
    let _ = Reflect::set(
        &opts,
        &JsValue::from_str("allowPooling"),
        &JsValue::from_bool(config.allow_pooling),
    );
    let cc = match config.congestion_control {
        CongestionControl::Default => "default",
        CongestionControl::Throughput => "throughput",
        CongestionControl::LowLatency => "low-latency",
    };
    let _ = Reflect::set(
        &opts,
        &JsValue::from_str("congestionControl"),
        &JsValue::from_str(cc),
    );
    if !config.server_certificate_hashes.is_empty() {
        let hashes = Array::new();
        for digest in &config.server_certificate_hashes {
            let entry = Object::new();
            let _ = Reflect::set(
                &entry,
                &JsValue::from_str("algorithm"),
                &JsValue::from_str("sha-256"),
            );
            let value = Uint8Array::from(&digest[..]);
            let _ = Reflect::set(&entry, &JsValue::from_str("value"), &value.into());
            hashes.push(&entry.into());
        }
        let _ = Reflect::set(
            &opts,
            &JsValue::from_str("serverCertificateHashes"),
            &hashes.into(),
        );
    }
    if !config.protocols.is_empty() {
        let protos = Array::new();
        for p in &config.protocols {
            protos.push(&JsValue::from_str(p));
        }
        let _ = Reflect::set(&opts, &JsValue::from_str("protocols"), &protos.into());
    }
    opts.into()
}

fn is_done(result: &JsValue) -> bool {
    Reflect::get(result, &JsValue::from_str("done"))
        .ok()
        .and_then(|v| v.as_bool())
        .unwrap_or(true)
}

fn f64_to_u32(n: f64) -> u32 {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    {
        if n.is_finite() && n >= 0.0 && n <= f64::from(u32::MAX) {
            n as u32
        } else {
            0
        }
    }
}

fn extract_stream_error_code(err: &JsValue) -> Option<u32> {
    let source = Reflect::get(err, &JsValue::from_str("source"))
        .ok()
        .and_then(|v| v.as_string())?;
    if source != "stream" {
        return None;
    }
    Reflect::get(err, &JsValue::from_str("streamErrorCode"))
        .ok()
        .and_then(|v| v.as_f64())
        .map(f64_to_u32)
}

fn map_js_read_error(err: &JsValue) -> WebTransportError {
    if let Some(code) = extract_stream_error_code(err) {
        return WebTransportError::StreamReset(code);
    }
    map_js_error(err)
}

fn map_js_write_error(err: &JsValue) -> WebTransportError {
    if let Some(code) = extract_stream_error_code(err) {
        return WebTransportError::StreamStopped(code);
    }
    map_js_error(err)
}

fn map_js_error(err: &JsValue) -> WebTransportError {
    WebTransportError::ConnectionFailed(format_js_error(err))
}

fn format_js_error(err: &JsValue) -> String {
    if let Some(s) = err.as_string() {
        return s;
    }
    if let Ok(msg) = Reflect::get(err, &JsValue::from_str("message"))
        && let Some(s) = msg.as_string()
    {
        return s;
    }
    format!("{err:?}")
}
