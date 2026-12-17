//! HTTP/3's QUIC streams over quinn, as h3-quinn 0.0.10 makes them (MIT, the same code in its
//! parts), with one thing more: the moment a client stops a request stream (STOP_SENDING) or the
//! connection ends can be waited for while nothing is being written. A download the client gave
//! up on while its upstream is quiet is then dropped at once, with the upstream stream, instead
//! of holding both until the connection ends.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use bytes::{Buf, Bytes};
use h3::error::Code;
use h3::quic::{self, ConnectionErrorIncoming, StreamErrorIncoming, StreamId, WriteBuf};
use quinn::{ReadError, VarInt};

type Boxed<T> = Pin<Box<dyn Future<Output = T> + Send + Sync>>;

/// Ends when the client stops the stream or the connection ends (or, after the stream was
/// finished, when all of it arrived).
pub type Stopped = Boxed<()>;

/// A connection's request streams and their ends, by stream id, till the request takes its own.
#[derive(Clone, Default)]
pub struct Watch(Arc<parking_lot::Mutex<HashMap<u64, Stopped>>>);

impl Watch {
    pub fn take(&self, id: StreamId) -> Option<Stopped> {
        self.0.lock().remove(&id.into_inner())
    }

    fn put(&self, id: u64, s: Stopped) {
        self.0.lock().insert(id, s);
    }

    fn forget(&self, id: u64) {
        self.0.lock().remove(&id);
    }
}

pub struct Connection {
    conn: quinn::Connection,
    watch: Watch,
    accept_bi: Option<Boxed<Result<(quinn::SendStream, quinn::RecvStream), quinn::ConnectionError>>>,
    accept_uni: Option<Boxed<Result<quinn::RecvStream, quinn::ConnectionError>>>,
    opener: OpenStreams,
}

impl Connection {
    pub fn new(conn: quinn::Connection, watch: Watch) -> Connection {
        let opener = OpenStreams { conn: conn.clone(), open_bi: None, open_uni: None };
        Connection { conn, watch, accept_bi: None, accept_uni: None, opener }
    }
}

impl<B: Buf> quic::Connection<B> for Connection {
    type RecvStream = RecvStream;
    type OpenStreams = OpenStreams;

    fn poll_accept_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<RecvStream, ConnectionErrorIncoming>> {
        let conn = &self.conn;
        let f = self.accept_uni.get_or_insert_with(|| {
            let c = conn.clone();
            Box::pin(async move { c.accept_uni().await })
        });
        let r = ready!(f.as_mut().poll(cx));
        self.accept_uni = None;
        Poll::Ready(r.map(RecvStream::new).map_err(conn_error))
    }

    fn poll_accept_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<BidiStream<B>, ConnectionErrorIncoming>> {
        let conn = &self.conn;
        let f = self.accept_bi.get_or_insert_with(|| {
            let c = conn.clone();
            Box::pin(async move { c.accept_bi().await })
        });
        let r = ready!(f.as_mut().poll(cx));
        self.accept_bi = None;
        let (send, recv) = r.map_err(conn_error)?;
        let stopped = send.stopped();
        let id = send.id().into();
        self.watch.put(id, Box::pin(async move {
            let _ = stopped.await;
        }));
        let mut send = SendStream::new(send);
        send.watched = Some((self.watch.clone(), id));
        Poll::Ready(Ok(BidiStream { send, recv: RecvStream::new(recv) }))
    }

    fn opener(&self) -> OpenStreams {
        OpenStreams { conn: self.conn.clone(), open_bi: None, open_uni: None }
    }
}

impl<B: Buf> quic::OpenStreams<B> for Connection {
    type SendStream = SendStream<B>;
    type BidiStream = BidiStream<B>;

    fn poll_open_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<BidiStream<B>, StreamErrorIncoming>> {
        self.opener.poll_open_bidi(cx)
    }

    fn poll_open_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<SendStream<B>, StreamErrorIncoming>> {
        self.opener.poll_open_send(cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(VarInt::from_u64(code.value()).unwrap_or(VarInt::MAX), reason);
    }
}

pub struct OpenStreams {
    conn: quinn::Connection,
    open_bi: Option<Boxed<Result<(quinn::SendStream, quinn::RecvStream), quinn::ConnectionError>>>,
    open_uni: Option<Boxed<Result<quinn::SendStream, quinn::ConnectionError>>>,
}

impl Clone for OpenStreams {
    fn clone(&self) -> OpenStreams {
        OpenStreams { conn: self.conn.clone(), open_bi: None, open_uni: None }
    }
}

impl OpenStreams {
    fn poll_open_bidi<B: Buf>(&mut self, cx: &mut Context<'_>) -> Poll<Result<BidiStream<B>, StreamErrorIncoming>> {
        let conn = &self.conn;
        let f = self.open_bi.get_or_insert_with(|| {
            let c = conn.clone();
            Box::pin(async move { c.open_bi().await })
        });
        let r = ready!(f.as_mut().poll(cx));
        self.open_bi = None;
        let (send, recv) = r.map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming { connection_error: conn_error(e) })?;
        Poll::Ready(Ok(BidiStream { send: SendStream::new(send), recv: RecvStream::new(recv) }))
    }

    fn poll_open_send<B: Buf>(&mut self, cx: &mut Context<'_>) -> Poll<Result<SendStream<B>, StreamErrorIncoming>> {
        let conn = &self.conn;
        let f = self.open_uni.get_or_insert_with(|| {
            let c = conn.clone();
            Box::pin(async move { c.open_uni().await })
        });
        let r = ready!(f.as_mut().poll(cx));
        self.open_uni = None;
        Poll::Ready(r.map(SendStream::new).map_err(|e| StreamErrorIncoming::ConnectionErrorIncoming { connection_error: conn_error(e) }))
    }
}

impl<B: Buf> quic::OpenStreams<B> for OpenStreams {
    type SendStream = SendStream<B>;
    type BidiStream = BidiStream<B>;

    fn poll_open_bidi(&mut self, cx: &mut Context<'_>) -> Poll<Result<BidiStream<B>, StreamErrorIncoming>> {
        OpenStreams::poll_open_bidi(self, cx)
    }

    fn poll_open_send(&mut self, cx: &mut Context<'_>) -> Poll<Result<SendStream<B>, StreamErrorIncoming>> {
        OpenStreams::poll_open_send(self, cx)
    }

    fn close(&mut self, code: Code, reason: &[u8]) {
        self.conn.close(VarInt::from_u64(code.value()).unwrap_or(VarInt::MAX), reason);
    }
}

fn conn_error(e: quinn::ConnectionError) -> ConnectionErrorIncoming {
    match e {
        quinn::ConnectionError::ApplicationClosed(c) => ConnectionErrorIncoming::ApplicationClose { error_code: c.error_code.into() },
        quinn::ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        e => ConnectionErrorIncoming::Undefined(Arc::new(e)),
    }
}

fn read_error(e: ReadError) -> StreamErrorIncoming {
    match e {
        ReadError::Reset(code) => StreamErrorIncoming::StreamTerminated { error_code: code.into_inner() },
        ReadError::ConnectionLost(e) => StreamErrorIncoming::ConnectionErrorIncoming { connection_error: conn_error(e) },
        e => StreamErrorIncoming::Unknown(Box::new(e)),
    }
}

fn write_error(e: quinn::WriteError) -> StreamErrorIncoming {
    match e {
        quinn::WriteError::Stopped(code) => StreamErrorIncoming::StreamTerminated { error_code: code.into_inner() },
        quinn::WriteError::ConnectionLost(e) => StreamErrorIncoming::ConnectionErrorIncoming { connection_error: conn_error(e) },
        e => StreamErrorIncoming::Unknown(Box::new(e)),
    }
}

fn stream_id(id: quinn::StreamId) -> StreamId {
    StreamId::try_from(u64::from(id)).expect("a QUIC stream id")
}

pub struct BidiStream<B: Buf> {
    send: SendStream<B>,
    recv: RecvStream,
}

impl<B: Buf> quic::BidiStream<B> for BidiStream<B> {
    type SendStream = SendStream<B>;
    type RecvStream = RecvStream;

    fn split(self) -> (SendStream<B>, RecvStream) {
        (self.send, self.recv)
    }
}

impl<B: Buf> quic::RecvStream for BidiStream<B> {
    type Buf = Bytes;

    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, code: u64) {
        self.recv.stop_sending(code)
    }

    fn recv_id(&self) -> StreamId {
        self.recv.recv_id()
    }
}

impl<B: Buf> quic::SendStream<B> for BidiStream<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, code: u64) {
        self.send.reset(code)
    }

    fn send_id(&self) -> StreamId {
        self.send.send_id()
    }
}

impl<B: Buf> quic::SendStreamUnframed<B> for BidiStream<B> {
    fn poll_send<D: Buf>(&mut self, cx: &mut Context<'_>, buf: &mut D) -> Poll<Result<usize, StreamErrorIncoming>> {
        self.send.poll_send(cx, buf)
    }
}

/// A read moves the stream into its future (its chunks are not copied) and gives it back.
type Read = Boxed<(quinn::RecvStream, Result<Option<quinn::Chunk>, ReadError>)>;

pub struct RecvStream {
    stream: Option<quinn::RecvStream>,
    id: StreamId,
    reading: Option<Read>,
}

impl RecvStream {
    fn new(stream: quinn::RecvStream) -> RecvStream {
        RecvStream { id: stream_id(stream.id()), stream: Some(stream), reading: None }
    }
}

impl quic::RecvStream for RecvStream {
    type Buf = Bytes;

    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        if self.reading.is_none() {
            let Some(mut s) = self.stream.take() else { return Poll::Ready(Ok(None)) };
            self.reading = Some(Box::pin(async move {
                let r = s.read_chunk(usize::MAX, true).await;
                (s, r)
            }));
        }
        let (s, r) = ready!(self.reading.as_mut().expect("a read").as_mut().poll(cx));
        self.reading = None;
        self.stream = Some(s);
        Poll::Ready(r.map(|c| c.map(|c| c.bytes)).map_err(read_error))
    }

    fn stop_sending(&mut self, code: u64) {
        match self.stream.as_mut() {
            Some(s) => {
                let _ = s.stop(VarInt::from_u64(code).unwrap_or(VarInt::MAX));
            }
            // A read in flight has the stream: dropped with it, which stops it too (code 0).
            None => self.reading = None,
        }
    }

    fn recv_id(&self) -> StreamId {
        self.id
    }
}

pub struct SendStream<B: Buf> {
    stream: quinn::SendStream,
    writing: Option<WriteBuf<B>>,
    /// A request stream's place in its connection's Watch: let go with the stream, whether a
    /// request took it or the stream ended before its headers.
    watched: Option<(Watch, u64)>,
}

impl<B: Buf> SendStream<B> {
    fn new(stream: quinn::SendStream) -> SendStream<B> {
        SendStream { stream, writing: None, watched: None }
    }
}

impl<B: Buf> Drop for SendStream<B> {
    fn drop(&mut self) {
        if let Some((w, id)) = self.watched.take() {
            w.forget(id);
        }
    }
}

impl<B: Buf> quic::SendStream<B> for SendStream<B> {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        if let Some(data) = self.writing.as_mut() {
            while data.has_remaining() {
                let n = ready!(Pin::new(&mut self.stream).poll_write(cx, data.chunk())).map_err(write_error)?;
                data.advance(n);
            }
        }
        self.writing = None;
        Poll::Ready(Ok(()))
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        if self.writing.is_some() {
            return Err(StreamErrorIncoming::ConnectionErrorIncoming { connection_error: ConnectionErrorIncoming::InternalError("a write while one is pending".into()) });
        }
        self.writing = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        Poll::Ready(self.stream.finish().map_err(|e| StreamErrorIncoming::Unknown(Box::new(e))))
    }

    fn reset(&mut self, code: u64) {
        let _ = self.stream.reset(VarInt::from_u64(code).unwrap_or(VarInt::MAX));
    }

    fn send_id(&self) -> StreamId {
        stream_id(self.stream.id())
    }
}

impl<B: Buf> quic::SendStreamUnframed<B> for SendStream<B> {
    fn poll_send<D: Buf>(&mut self, cx: &mut Context<'_>, buf: &mut D) -> Poll<Result<usize, StreamErrorIncoming>> {
        if self.writing.is_some() {
            return Poll::Ready(Err(StreamErrorIncoming::ConnectionErrorIncoming { connection_error: ConnectionErrorIncoming::InternalError("a write while one is pending".into()) }));
        }
        let n = ready!(Pin::new(&mut self.stream).poll_write(cx, buf.chunk())).map_err(write_error)?;
        buf.advance(n);
        Poll::Ready(Ok(n))
    }
}
