// Copyright 2020 - developers of the `grammers` project.
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime};
use std::{io, thread};

use grammers_mtproto::transport::Transport;
use grammers_mtproto::{MAX_REQUEST_SIZE, mtp};
use grammers_mtproto::{MsgId, authentication, connection};
use grammers_session::updates::UpdatesLike;
use grammers_tl_types::{self as tl, Deserializable, Identifiable, RemoteCall};
use tl::Serializable;
use tokio::io::AsyncReadExt;
use tokio::sync::oneshot;
use tokio::sync::oneshot::error::TryRecvError;
use tokio::time::{Instant, sleep_until};
use tracing::{debug, error, info, trace, warn};

use crate::RpcError;
use crate::errors::{InvocationError, ReadError};
use crate::net::{NetStream, ServerAddr};

/// Every how often are pings sent?
///
/// Whatever a [`PoolWatch::Running`] silence allows beyond this delay is the
/// time a working connection has to answer a ping.
pub const PING_DELAY: Duration = Duration::from_secs(5);

/// After how many seconds should the server close the connection when we send a ping?
///
/// What this value essentially means is that we have `NO_PING_DISCONNECT - PING_DELAY` seconds
/// to keep sending pings, or the server will close the connection.
///
/// Pings ensure the connection is kept active, and the delayed disconnect ensures the messages
/// are getting through consistently enough.
const NO_PING_DISCONNECT: i32 = 75;

/// Generate a "random" ping ID.
pub(crate) fn generate_random_id() -> i64 {
    static LAST_ID: AtomicI64 = AtomicI64::new(0);

    while LAST_ID.load(Ordering::SeqCst) == 0 {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("system time is before epoch")
            .as_nanos() as i64;

        if LAST_ID
            .compare_exchange(0, now, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            thread::yield_now();
        }
    }

    LAST_ID.fetch_add(1, Ordering::SeqCst)
}

/// One snapshot of the owner's policy for established pool sockets.
/// Direct senders use their own deadlines.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PoolWatch {
    Disabled,
    Running {
        /// Close a connection that owes a reply and has moved nothing for
        /// this long. Read again on every step.
        silence: Duration,
        /// Cumulative, non-overlapping waits, including the current one.
        total_pause: Duration,
        paused_until: Option<Instant>,
    },
    Stopped,
}

/// An optional process-wide gate supplied by the owner of a set of senders.
/// Observe errors at decode time even if the RPC consumer has been dropped.
/// Methods must not call back into the sender.
pub trait RequestGate: Send + Sync {
    fn observe(&self, error: &InvocationError);
    fn blocked_until(&self) -> Option<Instant>;

    /// Optional receive deadline for connections owned by the pool.
    fn pool_watch(&self) -> PoolWatch {
        PoolWatch::Disabled
    }

    /// Opt in before sending. Each frame then contains at most one
    /// upload.getFile, including requests that MTProto needs to resend.
    fn pace_file_frames(&self) -> bool {
        false
    }

    /// Return a future deadline if the frame must wait. With reserve=true
    /// and no deadline, charge this write attempt atomically across sockets.
    fn file_deadline(&self, _reserve: bool) -> Option<Instant> {
        None
    }
}

pub(crate) struct ReceiveDeadline {
    since: Instant,
    counted: Duration,
}

impl ReceiveDeadline {
    fn extend(&mut self, total: Duration, resume: Option<Instant>) {
        self.since += total.saturating_sub(self.counted);
        self.counted = total;
        if let Some(resume) = resume {
            self.since = self.since.max(resume);
        }
    }
}

/// Manages enqueuing requests, matching them to their response, and IO.
pub struct Sender<T: Transport, M: mtp::Mtp> {
    stream: NetStream,
    addr: ServerAddr,
    state: connection::State<T, M>,
    requests: Vec<Request>,
    next_ping: Instant,
    gate: Option<Arc<dyn RequestGate>>,
    pace_files: bool,
    last_input: Option<(usize, usize)>,
    moved: bool,
}

struct Request {
    body: Vec<u8>,
    file_part: bool,
    source: Source,
    state: RequestState,
    result: oneshot::Sender<Result<Vec<u8>, InvocationError>>,
}

enum Source {
    Direct,
    File,
    Pool,
    Keepalive,
}

#[derive(Clone, Debug)]
struct MsgIdPair {
    msg_id: MsgId,
    container_msg_id: MsgId,
}

enum RequestState {
    NotSerialized,
    Serialized(MsgIdPair),
    Sent(MsgIdPair),
}

impl MsgIdPair {
    fn new(msg_id: MsgId) -> Self {
        Self {
            msg_id,
            container_msg_id: msg_id, // by default, no container (so the last msg_id is itself)
        }
    }
}

impl<T: Transport, M: mtp::Mtp> Sender<T, M> {
    /// Create a new connection using the specified transport, MTP state and server address.
    ///
    /// Note that this does not attempt to invoke [`tl::functions::InitConnection`].
    /// It will simply open a new socket connection to the provided address.
    pub async fn connect(transport: T, mtp: M, addr: ServerAddr) -> Result<Self, io::Error> {
        Self::connect_observed(transport, mtp, addr, &|_| {}).await
    }

    pub(crate) async fn connect_observed(
        transport: T,
        mtp: M,
        addr: ServerAddr,
        stage: &impl Fn(&'static str),
    ) -> Result<Self, io::Error> {
        let stream = match &addr {
            ServerAddr::Tcp { .. } => {
                stage("tcp_connect");
                NetStream::connect(&addr).await?
            }
            #[cfg(feature = "proxy")]
            ServerAddr::Proxied { .. } => {
                stage("proxy_connect");
                NetStream::connect(&addr)
                    .await
                    .inspect_err(|err| stage(NetStream::proxy_failure_stage(err)))?
            }
        };
        Ok(Self {
            stream,
            addr,
            state: connection::State::new(transport, mtp),
            requests: vec![],
            next_ping: Instant::now() + PING_DELAY,
            gate: None,
            pace_files: false,
            last_input: None,
            moved: false,
        })
    }

    pub fn set_request_gate(&mut self, gate: Arc<dyn RequestGate>) {
        self.pace_files = gate.pace_file_frames();
        self.gate = Some(gate);
    }

    /// Bytes consumed in whole packets and bytes still awaiting a complete
    /// transport packet in the last successful step. Neither identifies an RPC.
    /// A write or timer event does not count as input.
    pub fn last_input(&self) -> Option<(usize, usize)> {
        self.last_input
    }

    /// Shutdown the connection.
    ///
    /// Any further [`Self::invoke`] or [`Self::step`] will return an error.
    /// This method is useful if one wants to explicitly handle on-close errors.
    pub async fn disconnect(&mut self) -> io::Result<()> {
        self.stream.disconnect().await
    }

    /// Serializes the given request, enqueues it to the internal buffer,
    /// and repeatedly calls [`Self::step`] until a response for it is received.
    pub async fn invoke<R: RemoteCall>(
        &mut self,
        request: &R,
    ) -> Result<R::Return, InvocationError> {
        let body = request.to_bytes();
        if body.len() > MAX_REQUEST_SIZE {
            return Err(InvocationError::Dropped("request body is too large"));
        }

        let (tx, rx) = oneshot::channel();
        self.enqueue_body(body, tx);
        self.step_until_receive(rx)
            .await
            .and_then(|vec| R::Return::from_bytes(&vec).map_err(|err| err.into()))
    }

    pub fn enqueue_body(
        &mut self,
        body: Vec<u8>,
        tx: oneshot::Sender<Result<Vec<u8>, InvocationError>>,
    ) {
        self.enqueue(body, tx, Source::Direct);
    }

    pub(crate) fn enqueue_from_pool(
        &mut self,
        body: Vec<u8>,
        tx: oneshot::Sender<Result<Vec<u8>, InvocationError>>,
    ) {
        if !tx.is_closed() {
            self.enqueue(body, tx, Source::Pool);
        }
    }

    /// Mark a file RPC even when initConnection wraps its constructor.
    pub fn enqueue_file_body(
        &mut self,
        body: Vec<u8>,
        tx: oneshot::Sender<Result<Vec<u8>, InvocationError>>,
    ) {
        self.enqueue(body, tx, Source::File);
    }

    fn enqueue(
        &mut self,
        body: Vec<u8>,
        tx: oneshot::Sender<Result<Vec<u8>, InvocationError>>,
        source: Source,
    ) {
        assert!(body.len() >= 4);
        let req_id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        debug!(
            "enqueueing request {} to be serialized",
            tl::name_for_id(req_id)
        );

        self.requests.push(Request {
            file_part: matches!(source, Source::File)
                || req_id == tl::functions::upload::GetFile::CONSTRUCTOR_ID,
            source,
            body,
            state: RequestState::NotSerialized,
            result: tx,
        });
    }

    async fn step_until_receive(
        &mut self,
        mut rx: oneshot::Receiver<Result<Vec<u8>, InvocationError>>,
    ) -> Result<Vec<u8>, InvocationError> {
        loop {
            self.step().await?;
            match rx.try_recv() {
                Ok(x) => break x,
                Err(TryRecvError::Empty) => continue,
                Err(TryRecvError::Closed) => {
                    panic!("request channel dropped before receiving a result")
                }
            }
        }
    }

    fn pool_watch(&self) -> PoolWatch {
        self.gate
            .as_ref()
            .map_or(PoolWatch::Disabled, |g| g.pool_watch())
    }

    fn pool_error(&mut self, kind: io::ErrorKind) -> ReadError {
        let err = ReadError::Io(kind.into());
        self.on_error(&err);
        err
    }

    /// Only input and progress on a frame too large for one write end the
    /// silence. An outbound ping does not. Never let a newly queued RPC
    /// renew the lifetime of an already stale socket.
    pub(crate) async fn pool_step(
        &mut self,
        deadline: &mut Option<ReceiveDeadline>,
    ) -> Result<Vec<UpdatesLike>, ReadError> {
        let (limit, waits, resume) = match self.pool_watch() {
            PoolWatch::Disabled => return self.step().await,
            PoolWatch::Stopped => return Err(self.pool_error(io::ErrorKind::ConnectionAborted)),
            PoolWatch::Running {
                silence,
                total_pause,
                paused_until,
            } => (silence, total_pause, paused_until),
        };
        let result = if let Some(timer) = deadline {
            timer.extend(waits, resume);
            let at = timer.since + limit;
            // Poll ready input first, including a late error or partial
            // reply. Once overdue, never serialize another request.
            let due = at <= Instant::now();
            match tokio::time::timeout_at(at, self.step_io(due)).await {
                Ok(result) => result?,
                Err(_) => {
                    // The owner may have paused or granted more time since.
                    if let PoolWatch::Running {
                        silence,
                        total_pause,
                        paused_until,
                    } = self.pool_watch()
                    {
                        timer.extend(total_pause, paused_until);
                        if timer.since + silence <= Instant::now() {
                            return Err(self.pool_error(io::ErrorKind::TimedOut));
                        }
                    }
                    return Ok(Vec::new());
                }
            }
        } else {
            self.step().await?
        };
        if (deadline.is_none() || self.moved)
            && let PoolWatch::Running {
                total_pause,
                paused_until,
                ..
            } = self.pool_watch()
        {
            *deadline = self
                .requests
                .iter()
                .any(|r| !matches!(r.state, RequestState::NotSerialized))
                .then(|| {
                    let now = Instant::now();
                    ReceiveDeadline {
                        since: now.max(paused_until.unwrap_or(now)),
                        counted: total_pause,
                    }
                });
        }
        Ok(result)
    }

    /// Step network events, writing and reading at the same time.
    ///
    /// Updates received during this step, if any, are returned.
    ///
    /// If an error is returned, the connection should be treated
    /// as dead and the sender instance recreated.
    pub async fn step(&mut self) -> Result<Vec<UpdatesLike>, ReadError> {
        self.step_io(false).await
    }

    async fn step_io(&mut self, read_only: bool) -> Result<Vec<UpdatesLike>, ReadError> {
        self.last_input = None;
        self.moved = false;
        // Continue reading (including longer wait notifications) and finish
        // any frame partially sent. Do not enqueue new RPCs or resend a
        // bad message until the shared deadline has elapsed.
        let gate = &self.gate;
        let blocked = gate
            .as_ref()
            .and_then(|g| g.blocked_until())
            .filter(|&t| t > Instant::now());
        if !read_only && blocked.is_none() {
            self.try_fill_write();
        }

        let (mut reader, writer) = self.stream.split();
        let started = self.state.frame_started();
        let file_frame = self.pace_files
            && !started
            && self
                .requests
                .iter()
                .any(|r| r.file_part && matches!(r.state, RequestState::Serialized(_)));
        let blocked = if file_frame && blocked.is_none() {
            self.gate.as_ref().and_then(|g| g.file_deadline(false))
        } else {
            blocked
        };
        let sleep = sleep_until(blocked.unwrap_or(self.next_ping));
        let (read, write) = self.state.io_buffers();
        // An incomplete frame exhausted the fixed-size input buffer. An empty
        // read would also return zero, falsely signalling a socket close.
        if read.is_empty() {
            let error = ReadError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "MTProto receive buffer full",
            ));
            self.on_error(&error);
            return Err(error);
        }

        trace!(
            "reading bytes and sending up to {} bytes via network",
            write.len()
        );
        let res = tokio::select! {
            n = reader.read(read) => {
                n.map_err(ReadError::Io).and_then(|n| self.on_net_read(n))
            }
            ready = writer.writable(), if !read_only && !write.is_empty() && (started || blocked.is_none()) => {
                // Another sender can learn of a pause while this socket is
                // awaiting readiness. Recheck just before the first byte.
                let paused = !started && self.gate.as_ref()
                    .and_then(|g| g.blocked_until()).is_some_and(|t| t > Instant::now());
                if paused || (file_frame && self.gate.as_ref()
                    .and_then(|g| g.file_deadline(true)).is_some()) {
                    Ok(Vec::new())
                } else {
                    match ready.and_then(|_| writer.try_write(write)) {
                        Ok(0) => Err(ReadError::Io(io::ErrorKind::WriteZero.into())),
                        Ok(n) => {
                            self.moved = started;
                            self.on_net_write(n);
                            Ok(Vec::new())
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(Vec::new()),
                        Err(e) => Err(ReadError::Io(e)),
                    }
                }
            }
            _ = sleep, if !read_only => {
                if blocked.is_none() && self.gate.as_ref()
                    .and_then(|g| g.blocked_until()).is_none_or(|t| t <= Instant::now()) {
                    self.on_ping_timeout();
                }
                Ok(Vec::new())
            }
        };

        match res {
            Ok(ok) => Ok(ok),
            Err(err) => {
                self.on_error(&err);
                Err(err)
            }
        }
    }

    /// Setup the write buffer for the transport, unless a write is already pending.
    fn try_fill_write(&mut self) {
        if !self.state.can_buffer_requests() {
            return;
        }

        // The caller may have timed out while the gate was paused. Do not
        // put stale pool RPCs on the wire. Internal pings have no listener,
        // and serialized frames and sent requests must retain their IDs
        // for stream integrity and late server errors.
        self.requests.retain(|r| {
            !(matches!(r.source, Source::Pool)
                && matches!(r.state, RequestState::NotSerialized)
                && r.result.is_closed())
        });
        let mut has_file = false;
        let mut defer_user_requests = false;
        for request in self
            .requests
            .iter_mut()
            .filter(|r| matches!(r.state, RequestState::NotSerialized))
        {
            if self.pace_files && request.file_part && has_file {
                defer_user_requests = true;
            }
            // Preserve application order. Only an internal ping may share
            // this frame across the backlog, still subject to the write gate.
            if defer_user_requests && !matches!(request.source, Source::Keepalive) {
                continue;
            }
            if let Some(msg_id) = self.state.buffer_request(&request.body) {
                has_file |= request.file_part;
                // Note how only NotSerialized become Serialized.
                // Nasty bugs that take ~2h to find occur otherwise!
                // (e.g. infinite loops leading to transport flood.)
                request.state = RequestState::Serialized(MsgIdPair::new(msg_id));
            } else {
                break;
            }
        }

        if let Some(container_msg_id) = self.state.pack_outgoing_buffer() {
            for request in self.requests.iter_mut() {
                match request.state {
                    RequestState::Serialized(ref mut pair) => {
                        pair.container_msg_id = container_msg_id;
                    }
                    RequestState::NotSerialized | RequestState::Sent(..) => {}
                }
            }
        }
    }

    /// Handle `n` more read bytes being ready to process by the transport.
    ///
    /// This won't cause `ReadError::Io`, but yet another enum would be overkill.
    fn on_net_read(&mut self, n: usize) -> Result<Vec<UpdatesLike>, ReadError> {
        self.state.handle_net_read(n)?;
        let available = self.state.buffered_input_len();

        // TODO the buffer might have multiple transport packets, what should happen with the
        // updates successfully read if subsequent packets fail to be deserialized properly?
        let mut updates = Vec::new();
        while let Some(result) = self.state.unpack_next() {
            self.process_mtp_buffer(result?, &mut updates);
        }
        let buffered = self.state.buffered_input_len();
        self.last_input = Some((available - buffered, buffered));
        self.moved = true;
        Ok(updates)
    }

    /// Handle `n` more written bytes being ready to process by the transport.
    fn on_net_write(&mut self, n: usize) {
        if self.state.handle_net_write(n) {
            for req in self.requests.iter_mut() {
                match &req.state {
                    RequestState::NotSerialized | RequestState::Sent(_) => {}
                    RequestState::Serialized(pair) => {
                        debug!(?pair, "sent request with");
                        req.state = RequestState::Sent(pair.clone());
                    }
                }
            }
        }
    }

    /// Handle a ping timeout, meaning we need to enqueue a new ping request.
    fn on_ping_timeout(&mut self) {
        let ping_id = generate_random_id();
        debug!("enqueueing keepalive ping {}", ping_id);
        let (tx, _rx) = oneshot::channel();
        self.enqueue(
            tl::functions::PingDelayDisconnect {
                ping_id,
                disconnect_delay: NO_PING_DISCONNECT,
            }
            .to_bytes(),
            tx,
            Source::Keepalive,
        );
        self.next_ping = Instant::now() + PING_DELAY;
    }

    /// Handle errors that occured while performing I/O.
    fn on_error(&mut self, error: &ReadError) {
        if let Some(gate) = &self.gate {
            gate.observe(&InvocationError::from(error.clone()));
        }
        warn!(
            "marking all {} request(s) as failed: {}",
            self.requests.len(),
            &error
        );

        self.requests
            .drain(..)
            .for_each(|r| drop(r.result.send(Err(InvocationError::from(error.clone())))));
    }

    /// Process the result of deserializing an MTP buffer.
    fn process_mtp_buffer(
        &mut self,
        results: Vec<mtp::Deserialization>,
        updates: &mut Vec<UpdatesLike>,
    ) {
        for result in results {
            match result {
                mtp::Deserialization::OwnUpdate { msg_id, update } => {
                    self.process_own_update(updates, msg_id, update)
                }
                mtp::Deserialization::Update(update) => self.process_update(updates, update),
                mtp::Deserialization::RpcResult(result) => self.process_result(result),
                mtp::Deserialization::RpcError(error) => self.process_error(error),
                mtp::Deserialization::BadMessage(bad_msg) => self.process_bad_message(bad_msg),
                mtp::Deserialization::Failure(failure) => self.process_deserialize_error(failure),
            }
        }
    }

    fn process_own_update(
        &mut self,
        updates: &mut Vec<UpdatesLike>,
        msg_id: MsgId,
        update: Vec<u8>,
    ) {
        match (
            UpdatesLike::from_bytes(&update),
            self.peek_request(msg_id).and_then(|request| {
                tl::functions::messages::SendMessage::from_boxed_bytes(&request.body).ok()
            }),
        ) {
            (
                Ok(UpdatesLike::Updates(tl::enums::Updates::UpdateShortSentMessage(u))),
                Some(request),
            ) => {
                // As far as I know, UpdateShortSentMessage can only occur from SendMessage.
                // If that's not the case, new variants with additional requests should be added.
                updates.push(UpdatesLike::ShortSentMessage { request, update: u })
            }
            (Ok(UpdatesLike::AffectedMessages(affected)), _) => {
                // Check if the original request targeted a channel (e.g. channels.deleteMessages).
                // If so, the pts belongs to that channel, not the common/user pts sequence.
                let channel_id = self
                    .peek_request(msg_id)
                    .and_then(|request| {
                        tl::functions::channels::DeleteMessages::from_boxed_bytes(&request.body)
                            .ok()
                    })
                    .and_then(|request| match request.channel {
                        tl::enums::InputChannel::Channel(c) => Some((c.channel_id, request.id)),
                        _ => None,
                    });
                if let Some((channel_id, message_ids)) = channel_id {
                    updates.push(UpdatesLike::AffectedChannelMessages {
                        affected,
                        channel_id,
                        message_ids,
                    });
                } else {
                    updates.push(UpdatesLike::AffectedMessages(affected));
                }
            }
            (Ok(u), _) => {
                // In the future, we might want to flag "updates produced by the client" somehow.
                // This would be the starting place to do it.
                updates.push(u);
            }
            (Err(e), _) => {
                // This shouldn't happen. We just made the request, so they shouldn't be stale.
                // If the request failed with a failed-to-deserialize error, callers will handle it.
                warn!("telegram responded with updates that failed to be deserialized: {e}")
            }
        }
    }

    fn process_update(&mut self, updates: &mut Vec<UpdatesLike>, update: Vec<u8>) {
        match UpdatesLike::from_bytes(&update) {
            Ok(u) => updates.push(u),
            Err(e) => {
                // These are to be treated as a gap.
                // > Manually obtaining updates through [get difference] is required in the following situations:
                // > […] Incorrect update: the client cannot deserialize the received data.
                warn!("telegram sent updates that failed to be deserialized: {e}");
                updates.push(UpdatesLike::MalformedUpdates);
            }
        }
    }

    fn process_result(&mut self, result: mtp::RpcResult) {
        if let Some(req) = self.pop_request(result.msg_id) {
            let x = result.body;
            assert!(x.len() >= 4);
            let res_id = u32::from_le_bytes([x[0], x[1], x[2], x[3]]);
            debug!(
                res_id = format_args!("{:x}", res_id),
                res_name = tl::name_for_id(res_id),
                request = ?result.msg_id,
                "got result",
            );
            drop(req.result.send(Ok(x)));
        } else {
            info!(
                result = ?result.msg_id,
                "got rpc result but no such request is saved",
            );
        }
    }

    fn process_error(&mut self, error: mtp::RpcResultError) {
        if let Some(req) = self.pop_request(error.msg_id) {
            debug!(error = ?error.error, "got rpc error");
            let x = req.body.as_slice();
            let error = InvocationError::Rpc(
                RpcError::from(error.error)
                    .with_caused_by(u32::from_le_bytes([x[0], x[1], x[2], x[3]])),
            );
            if let Some(gate) = &self.gate {
                gate.observe(&error);
            }
            drop(req.result.send(Err(error)));
        } else {
            // Service messages generated inside MTProto (for example
            // get_future_salts) have no entry in the user's request list.
            if let Some(gate) = &self.gate {
                gate.observe(&InvocationError::Rpc(RpcError::from(error.error)));
            }
            info!(
                error = ?error.msg_id,
                "got rpc error but no such request is saved",
            );
        }
    }

    fn process_bad_message(&mut self, bad_msg: mtp::BadMessage) {
        for i in (0..self.requests.len()).rev() {
            match &self.requests[i].state {
                RequestState::Serialized(pair)
                    if pair.msg_id == bad_msg.msg_id || pair.container_msg_id == bad_msg.msg_id =>
                {
                    panic!(
                        "bad msg for unsent request {:?}: {}",
                        bad_msg.msg_id,
                        bad_msg.description()
                    );
                }
                RequestState::Sent(pair)
                    if pair.msg_id == bad_msg.msg_id || pair.container_msg_id == bad_msg.msg_id =>
                {
                    if bad_msg.retryable() {
                        info!(
                            request = ?pair.msg_id,
                            "{}; re-sending request",
                            bad_msg.description(),
                        );

                        self.requests[i].state = RequestState::NotSerialized;
                    } else {
                        if bad_msg.fatal() {
                            error!(
                                request = ?pair.msg_id,
                                "{}; cannot retry request",
                                bad_msg.description(),
                            );
                        } else {
                            warn!(
                                request = ?pair.msg_id,
                                "{}; cannot retry request",
                                bad_msg.description(),
                            );
                        }
                        let req = self.requests.remove(i);
                        drop(req.result.send(Err(InvocationError::Dropped(
                            "response was non-retryable bad msg",
                        ))));
                    }
                }
                _ => {}
            }
        }
    }

    fn process_deserialize_error(&mut self, failure: mtp::DeserializationFailure) {
        if let Some(req) = self.pop_request(failure.msg_id) {
            debug!(error = ?failure.error, "got deserialization failure");
            let error = InvocationError::from(failure.error);
            if let Some(gate) = &self.gate {
                gate.observe(&error);
            }
            drop(req.result.send(Err(error)));
        } else {
            info!(
                error = ?failure.error,
                "got deserialization failure but no such request is saved",
            );
            if let Some(gate) = &self.gate {
                gate.observe(&InvocationError::from(failure.error));
            }
        }
    }

    fn peek_request(&mut self, msg_id: MsgId) -> Option<&Request> {
        self.requests.iter().find(|request| match request.state {
            RequestState::NotSerialized => false,
            RequestState::Serialized(MsgIdPair { msg_id: m, .. }) => m == msg_id,
            RequestState::Sent(MsgIdPair { msg_id: m, .. }) => m == msg_id,
        })
    }

    fn pop_request(&mut self, msg_id: MsgId) -> Option<Request> {
        for i in 0..self.requests.len() {
            match &self.requests[i].state {
                RequestState::Serialized(pair) if pair.msg_id == msg_id => {
                    panic!("got response {msg_id:?} for unsent request {pair:?}");
                }
                RequestState::Sent(pair) if pair.msg_id == msg_id => {
                    // A later request can still be waiting for its first frame.
                    // Moving the tail here would let it pass an earlier RPC.
                    return Some(self.requests.remove(i));
                }
                _ => {}
            }
        }

        None
    }
}

impl<T: Transport> Sender<T, mtp::Encrypted> {
    pub fn auth_key(&self) -> [u8; 256] {
        self.state.mtp.auth_key()
    }
}

/// Helper function to [`Sender::connect`] a plain transport and [`generate_auth_key`] on it.
pub async fn connect<T: Transport>(
    transport: T,
    addr: ServerAddr,
) -> Result<Sender<T, mtp::Encrypted>, InvocationError> {
    connect_fresh(transport, addr, None, None, &|_| {}).await
}

pub(crate) async fn connect_fresh<T: Transport>(
    transport: T,
    addr: ServerAddr,
    gate: Option<Arc<dyn RequestGate>>,
    salts: Option<Arc<dyn mtp::SaltStore>>,
    stage: &impl Fn(&'static str),
) -> Result<Sender<T, mtp::Encrypted>, InvocationError> {
    let mut sender = Sender::connect_observed(transport, mtp::Plain::new(), addr, stage).await?;
    stage("key_exchange");
    // Transport errors during DH must reach the same gate as encrypted RPCs.
    if let Some(gate) = gate {
        sender.set_request_gate(gate);
    }
    let mut sender = generate_auth_key(sender).await?;
    if let Some(store) = salts {
        sender.state.mtp = sender.state.mtp.with_salt_store(store);
    }
    Ok(sender)
}

/// How long one answer may take while a new key is made. A route that goes
/// silent in between does not recover, and a new connection usually works.
pub(crate) const ANSWER_LIMIT: Duration = Duration::from_secs(10);

pub(crate) async fn answered<T>(
    answer: impl Future<Output = Result<T, InvocationError>>,
) -> Result<T, InvocationError> {
    tokio::time::timeout(ANSWER_LIMIT, answer)
        .await
        .unwrap_or_else(|_| Err(io::Error::from(io::ErrorKind::TimedOut).into()))
}

/// Uses the input plain sender to carry the Authorization Key generation process,
/// and returns an encrypted sender reusing the same connection, transport and buffers.
/// Fails when the server leaves one of the requests unanswered.
pub async fn generate_auth_key<T: Transport>(
    mut sender: Sender<T, mtp::Plain>,
) -> Result<Sender<T, mtp::Encrypted>, InvocationError> {
    info!("generating new authorization key...");
    let (request, data) = authentication::step1()?;
    debug!("gen auth key: sending step 1");
    let response = answered(sender.invoke(&request)).await?;
    debug!("gen auth key: starting step 2");
    let (request, data) = authentication::step2(data, response)?;
    debug!("gen auth key: sending step 2");
    let response = answered(sender.invoke(&request)).await?;
    debug!("gen auth key: starting step 3");
    let (request, data) = authentication::step3(data, response)?;
    debug!("gen auth key: sending step 3");
    let response = answered(sender.invoke(&request)).await?;
    debug!("gen auth key: completing generation");
    let auth = authentication::create_key(data, response)?;
    info!("authorization key generated successfully");

    Ok(Sender {
        stream: sender.stream,
        addr: sender.addr,
        state: sender.state.into_encrypted(auth),
        requests: sender.requests,
        next_ping: Instant::now() + PING_DELAY,
        gate: sender.gate,
        pace_files: sender.pace_files,
        last_input: None,
        moved: false,
    })
}

/// Helper function to [`Sender::connect`] an encrypted transport with a previous Authorization Key.
pub async fn connect_with_auth<T: Transport>(
    transport: T,
    addr: ServerAddr,
    auth_key: [u8; 256],
) -> Result<Sender<T, mtp::Encrypted>, io::Error> {
    Sender::connect(transport, mtp::Encrypted::build().finish(auth_key), addr).await
}

#[cfg(test)]
mod pool_tests;

#[cfg(test)]
mod gate_tests {
    use super::*;
    use grammers_mtproto::transport::{Error::BadStatus, Full};
    use std::sync::Mutex;
    use tokio::io::AsyncWriteExt;
    use tokio::{net::TcpListener, time::timeout};

    #[derive(Default)]
    struct Events(Mutex<Vec<(u32, Option<u32>)>>);

    #[tokio::test]
    async fn read_progress_distinguishes_equal_partial_lengths_across_packets() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ServerAddr::Tcp {
            address: server.local_addr().unwrap(),
        };
        let mut sender = Sender::connect(Full::new(), mtp::Plain::new(), addr)
            .await
            .unwrap();
        let _peer = server.accept().await.unwrap();
        let mut transport = Full::new();
        let mut bytes = Vec::new();
        for id in [1i64, 5] {
            let mut packet = grammers_mtproto::DequeBuffer::with_capacity(140 << 10, 8);
            packet.extend_back(&0i64.to_le_bytes());
            packet.extend_back(&id.to_le_bytes());
            packet.extend_back(&(128i32 << 10).to_le_bytes());
            packet.extend_back(&vec![0; 128 << 10]);
            transport.pack(&mut packet);
            bytes.extend_from_slice(packet.as_ref());
        }
        // Drive the decoder directly to ensure both packet boundaries land
        // in the exact same places on every OS, regardless of TCP coalescing.
        let frame = bytes.len() / 2;
        let first = 80 << 10;
        let mut begin = 0;
        for (end, expected) in [
            (first, (0, first)),
            (frame + first, (frame, first)),
            (2 * frame, (frame, 0)),
        ] {
            sender.state.io_buffers().0[..end - begin].copy_from_slice(&bytes[begin..end]);
            sender.on_net_read(end - begin).unwrap();
            assert_eq!(sender.last_input(), Some(expected));
            begin = end;
        }
        let (tx, _rx) = oneshot::channel();
        sender.enqueue_body(vec![0; 8], tx);
        timeout(Duration::from_secs(2), sender.step())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sender.last_input(), None);
    }

    impl RequestGate for Events {
        fn blocked_until(&self) -> Option<Instant> {
            None
        }
        fn observe(&self, error: &InvocationError) {
            self.0.lock().unwrap().push(match error {
                InvocationError::Transport(BadStatus { status })
                | InvocationError::Deserialize(mtp::DeserializeError::Transport(BadStatus {
                    status,
                })) => (*status, None),
                InvocationError::Rpc(e) => (e.code as u32, e.value),
                _ => (0, None),
            });
        }
    }

    #[tokio::test]
    async fn the_first_plain_handshake_reports_transport_limits() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ServerAddr::Tcp {
            address: server.local_addr().unwrap(),
        };
        let events = Arc::new(Events::default());
        let rejecting = async {
            let (mut stream, _) = server.accept().await.unwrap();
            stream.read_u32_le().await.unwrap();
            stream.write_all(&(-429_i32).to_le_bytes()).await.unwrap();
            let mut buf = [0; 128];
            while let Ok(n) = stream.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
        };
        let fresh = connect_fresh(Full::new(), addr, Some(events.clone()), None, &|_| {});
        let (result, _) = timeout(Duration::from_secs(2), async {
            tokio::join!(fresh, rejecting)
        })
        .await
        .unwrap();
        assert!(result.is_err());
        assert_eq!(*events.0.lock().unwrap(), [(429, None)]);
    }

    #[tokio::test]
    async fn completing_or_correcting_a_paced_frame_preserves_unsent_order() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        for status in [None, Some(18), Some(48)] {
            let addr = ServerAddr::Tcp {
                address: server.local_addr().unwrap(),
            };
            let mut sender =
                Sender::connect(Full::new(), mtp::Encrypted::build().finish([7; 256]), addr)
                    .await
                    .unwrap();
            let _peer = server.accept().await.unwrap();
            sender.pace_files = true;
            for marker in 1..=3 {
                sender.enqueue_file_body(vec![marker; 8], oneshot::channel().0);
            }
            sender.try_fill_write();
            let len = sender.state.io_buffers().1.len();
            sender.on_net_write(len);
            let RequestState::Sent(pair) = &sender.requests[0].state else {
                panic!("unsent")
            };
            let msg_id = pair.msg_id;
            if let Some(code) = status {
                sender.process_bad_message(mtp::BadMessage { msg_id, code });
            } else {
                sender.pop_request(msg_id).unwrap();
            }
            sender.try_fill_write();
            let expected = if status == Some(48) { 1 } else { 2 };
            assert_eq!(sender.requests[0].body[0], expected);
            assert!(matches!(
                sender.requests[0].state,
                RequestState::Serialized(_)
            ));
            assert!(
                sender.requests[1..]
                    .iter()
                    .all(|r| matches!(r.state, RequestState::NotSerialized))
            );
        }
    }

    #[tokio::test]
    async fn paced_frames_are_separate_and_rechecked_after_serialization() {
        #[derive(Default)]
        struct Frames(Mutex<Vec<Instant>>);
        impl RequestGate for Frames {
            fn blocked_until(&self) -> Option<Instant> {
                None
            }
            fn observe(&self, _: &InvocationError) {}
            fn pace_file_frames(&self) -> bool {
                true
            }
            fn file_deadline(&self, reserve: bool) -> Option<Instant> {
                let now = Instant::now();
                let mut frames = self.0.lock().unwrap();
                if let Some(&prev) = frames.last() {
                    let until = prev + Duration::from_millis(80);
                    if until > now {
                        return Some(until);
                    }
                }
                if reserve {
                    frames.push(now);
                }
                None
            }
        }
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ServerAddr::Tcp {
            address: server.local_addr().unwrap(),
        };
        let mut sender =
            Sender::connect(Full::new(), mtp::Encrypted::build().finish([7; 256]), addr)
                .await
                .unwrap();
        let (_peer, _) = server.accept().await.unwrap();
        let frames = Arc::new(Frames::default());
        sender.set_request_gate(frames.clone());
        let (tx, _r1) = oneshot::channel();
        sender.enqueue_file_body(vec![0; 8], tx);
        let (tx, _r2) = oneshot::channel();
        sender.enqueue_body(
            tl::functions::upload::GetFile::CONSTRUCTOR_ID
                .to_le_bytes()
                .to_vec(),
            tx,
        );
        // An application ping must wait behind the second file. Only the
        // sender's own keepalive is allowed to pass that backlog.
        let (tx, _r3) = oneshot::channel();
        sender.enqueue_body(
            tl::functions::PingDelayDisconnect {
                ping_id: 1,
                disconnect_delay: NO_PING_DISCONNECT,
            }
            .to_bytes(),
            tx,
        );
        sender.on_ping_timeout();
        sender.try_fill_write();
        assert!(matches!(
            sender.requests[0].state,
            RequestState::Serialized(_)
        ));
        assert!(matches!(
            sender.requests[1].state,
            RequestState::NotSerialized
        ));
        assert!(matches!(
            sender.requests[2].state,
            RequestState::NotSerialized
        ));
        assert!(matches!(
            sender.requests[3].state,
            RequestState::Serialized(_)
        ));
        assert!(frames.0.lock().unwrap().is_empty());
        timeout(Duration::from_secs(3), async {
            while sender
                .requests
                .iter()
                .any(|r| !matches!(r.state, RequestState::Sent(_)))
            {
                sender.step().await.unwrap();
            }
        })
        .await
        .unwrap();
        let charges = frames.0.lock().unwrap();
        assert!(charges.len() >= 2);
        assert!(
            charges
                .windows(2)
                .all(|pair| pair[1].duration_since(pair[0]) >= Duration::from_millis(80))
        );
    }

    #[tokio::test]
    async fn hold_a_fully_serialized_but_unsent_frame_until_the_gate_reopens() {
        struct Pause(Instant);
        impl RequestGate for Pause {
            fn blocked_until(&self) -> Option<Instant> {
                Some(self.0)
            }
            fn observe(&self, _: &InvocationError) {}
        }
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ServerAddr::Tcp {
            address: server.local_addr().unwrap(),
        };
        let mut sender = Sender::connect(Full::new(), mtp::Plain::new(), addr)
            .await
            .unwrap();
        let (mut peer, _) = server.accept().await.unwrap();
        let (tx, _rx) = oneshot::channel();
        sender.enqueue_body(vec![0; 4], tx);
        sender.try_fill_write();
        assert!(!sender.state.can_buffer_requests());
        sender.set_request_gate(Arc::new(Pause(Instant::now() + Duration::from_secs(30))));
        assert!(
            timeout(Duration::from_millis(50), sender.step())
                .await
                .is_err()
        );
        assert_eq!(
            peer.try_read(&mut [0; 4]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        // A stale deadline must neither spin nor keep the frame blocked.
        sender.set_request_gate(Arc::new(Pause(Instant::now() - Duration::from_secs(1))));
        timeout(Duration::from_secs(2), sender.step())
            .await
            .unwrap()
            .unwrap();
        assert!(
            timeout(Duration::from_secs(2), peer.read_u32_le())
                .await
                .unwrap()
                .unwrap()
                > 0
        );
    }

    #[tokio::test]
    async fn pool_cancellation_preserves_keepalives_and_late_errors() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ServerAddr::Tcp {
            address: server.local_addr().unwrap(),
        };
        let mut sender = Sender::connect(Full::new(), mtp::Plain::new(), addr)
            .await
            .unwrap();
        let _peer = server.accept().await.unwrap();
        let events = Arc::new(Events::default());
        sender.set_request_gate(events.clone());

        let (tx, abandoned) = oneshot::channel();
        sender.enqueue_from_pool(vec![0; 4], tx);
        drop(abandoned);
        sender.on_ping_timeout();
        sender.try_fill_write();
        assert_eq!(sender.requests.len(), 1, "keep only the internal ping");
        assert!(matches!(
            sender.requests[0].state,
            RequestState::Serialized(_)
        ));
        timeout(Duration::from_secs(2), sender.step())
            .await
            .unwrap()
            .unwrap();

        for (code, message) in [
            (420, "FLOOD_WAIT_9"),
            (401, "SESSION_REVOKED"),
            (429, "FLOOD"),
        ] {
            let (tx, active) = oneshot::channel();
            sender.enqueue_from_pool(vec![0; 4], tx);
            sender.try_fill_write();
            drop(active);
            // Once serialized, a request must finish as part of its frame.
            timeout(Duration::from_secs(2), sender.step())
                .await
                .unwrap()
                .unwrap();
            sender.try_fill_write();
            let RequestState::Sent(pair) = &sender.requests[1].state else {
                panic!("lost sent request")
            };
            sender.process_error(mtp::RpcResultError {
                msg_id: pair.msg_id,
                error: tl::types::RpcError {
                    error_code: code,
                    error_message: message.to_owned(),
                },
            });
            assert_eq!(sender.requests.len(), 1);
        }
        assert_eq!(
            *events.0.lock().unwrap(),
            [(420, Some(9)), (401, None), (429, None)]
        );
    }

    #[tokio::test]
    async fn internal_service_errors_do_not_require_a_saved_user_request() {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ServerAddr::Tcp {
            address: server.local_addr().unwrap(),
        };
        let events = Arc::new(Events::default());
        let mut sender = Sender::connect(Full::new(), mtp::Plain::new(), addr)
            .await
            .unwrap();
        sender.set_request_gate(events.clone());
        let id = sender.state.buffer_request(&[0; 4]).unwrap();
        sender.process_error(mtp::RpcResultError {
            msg_id: id,
            error: tl::types::RpcError {
                error_code: 420,
                error_message: "FLOOD_WAIT_9".to_owned(),
            },
        });
        assert_eq!(*events.0.lock().unwrap(), [(420, Some(9))]);
    }
}
