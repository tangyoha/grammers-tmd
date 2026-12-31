// Copyright 2020 - developers of the `grammers` project.
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::num::NonZeroU32;
use std::ops::{ControlFlow, Deref};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{fmt, panic};

use grammers_mtproto::{MAX_REQUEST_SIZE, mtp, transport};
use grammers_session::Session;
use grammers_session::storages::{ErasedSession, erase};
use grammers_session::types::DcOption;
use grammers_session::updates::UpdatesLike;
use grammers_tl_types::{self as tl, Deserializable, enums};
use tokio::task::AbortHandle;
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinSet,
    time::sleep,
};
use tracing::{debug, info, warn};

use crate::configuration::{ConnectionParams, RetryContext};
use crate::errors::{InvocationError, ReadError};
use crate::{
    Sender, ServerAddr,
    sender::{answered, connect_fresh},
};

/// How long to wait after warning the user that the updates was dropped.
const UPDATES_DROPPED_LOG_COOLDOWN: Duration = Duration::from_secs(300);

/// A route can accept the socket and never answer, for example while a VPN is
/// switched. Give up then, as every other request waits behind the setup.
const SETUP_LIMIT: Duration = Duration::from_secs(30);

type InvokeResponse = Vec<u8>;
type Reply = oneshot::Sender<Result<InvokeResponse, InvocationError>>;
type DcSender = Sender<Box<dyn transport::Transport + Send>, mtp::Encrypted>;

enum Request {
    Invoke {
        dc_id: i32,
        body: Vec<u8>,
        tx: Reply,
    },
    CheckRetry {
        error: InvocationError,
        fail_count: NonZeroU32,
        slept_so_far: Duration,
        tx: oneshot::Sender<ControlFlow<InvocationError, Duration>>,
    },
    Disconnect {
        dc_id: i32,
    },
    Quit,
}

struct Rpc {
    body: Vec<u8>,
    tx: Reply,
}

struct ConnectionInfo {
    dc_id: i32,
    rpc_tx: mpsc::UnboundedSender<Rpc>,
    abort_handle: AbortHandle,
}

/// A fat [`SenderPoolHandle`] with additional metadata from its attached [`SenderPoolRunner`].
#[derive(Clone)]
pub struct SenderPoolFatHandle {
    /// The inner thin handle that self can be derefed into.
    ///
    /// The rest of fields can be dropped if they are no longer needed.
    pub thin: SenderPoolHandle,
    /// The session in use by the attached [`SenderPoolRunner`].
    ///
    /// The runner will read and persist datacenter options in it.
    pub session: Arc<ErasedSession>,
    /// Developer's [Application Identifier](https://core.telegram.org/myapp).
    ///
    /// The [`SenderPoolRunner`] will make use of this value when it needs
    /// to invoke [`tl::functions::InitConnection`] after creating a new connection.
    pub api_id: i32,
}

/// Cheaply cloneable handle to interact with its [`SenderPoolRunner`].
#[derive(Clone)]
pub struct SenderPoolHandle(mpsc::UnboundedSender<Request>);

/// Builder to configure the runner to drive I/O and linked handles.
pub struct SenderPool {
    /// The single mutable instance responsible for driving I/O.
    ///
    /// Connections are created on-demand, so any errors while the pool
    /// is running can only be retrieved with one of the [`SenderPool::handle`]s.
    pub runner: SenderPoolRunner,
    /// Starting fat handle attached to the [`SenderPool::runner`].
    ///
    /// Handles are the only way to interact with the runner once it's running.
    pub handle: SenderPoolFatHandle,
    /// The single mutable channel through which updates received
    /// from the network by the [`SenderPool::runner`] are delivered.
    ///
    /// Update handling must be processed in a sequential manner,
    /// so this is a separate instance with no way to clone it.
    pub updates: mpsc::Receiver<UpdatesLike>,
}

/// Manages and runs a pool of zero or more [`Sender`]s.
///
/// Use [`SenderPool::new`] to create an instance of this type and associated channels.
pub struct SenderPoolRunner {
    session: Arc<ErasedSession>,
    api_id: i32,
    connection_params: ConnectionParams,
    request_rx: mpsc::UnboundedReceiver<Request>,
    updates_tx: mpsc::Sender<UpdatesLike>,
    home_options_tx: Option<oneshot::Sender<Vec<tl::enums::DcOption>>>,
    first_setup: Option<watch::Sender<&'static str>>,
    request_gate: Option<Arc<dyn crate::RequestGate>>,
    salt_store: Option<Arc<dyn mtp::SaltStore>>,
    connections: Vec<ConnectionInfo>,
    connection_pool: JoinSet<Result<(), ReadError>>,
}

impl Deref for SenderPoolFatHandle {
    type Target = SenderPoolHandle;

    fn deref(&self) -> &Self::Target {
        &self.thin
    }
}

impl SenderPoolHandle {
    /// Communicate with the running [`SenderPoolRunner`] instance
    /// to invoke the request in the specified datacenter.
    pub async fn invoke_in_dc<R: tl::RemoteCall>(
        &self,
        dc_id: i32,
        request: &R,
    ) -> Result<R::Return, InvocationError> {
        self.do_invoke_in_dc(dc_id, request.to_bytes())
            .await
            .and_then(|body| R::Return::from_bytes(&body).map_err(|e| e.into()))
    }

    /// Communicate with the running [`SenderPoolRunner`] instance
    /// to invoke the serialized request body in the specified datacenter.
    pub async fn raw_invoke_in_dc(
        &self,
        dc_id: i32,
        body: Vec<u8>,
    ) -> Result<InvokeResponse, InvocationError> {
        if body.len() > MAX_REQUEST_SIZE {
            return Err(InvocationError::Dropped("request body is too large"));
        }

        let (tx, rx) = oneshot::channel();
        self.0
            .send(Request::Invoke { dc_id, body, tx })
            .map_err(|_| InvocationError::Dropped("SenderPoolRunner was dropped at send"))?;
        rx.await
            .map_err(|_| InvocationError::Dropped("SenderPoolRunner was dropped during receive"))?
    }

    /// Communicate with the running [`SenderPoolRunner`] instance
    /// to drop any active connections to the given datacenter.
    ///
    /// Has no effect if there was no connection to the datacenter.
    ///
    /// This is useful after datacenter migrations during sign in,
    /// when the old connection is known to not be needed anymore.
    pub fn disconnect_from_dc(&self, dc_id: i32) -> bool {
        self.0.send(Request::Disconnect { dc_id }).is_ok()
    }

    /// Communicate with the running [`SenderPoolRunner`] instance
    /// to drop all active connections and gracefully stop running.
    pub fn quit(&self) -> bool {
        self.0.send(Request::Quit).is_ok()
    }

    /// do [`Self::raw_invoke_in_dc`] with [`Self::check_retry`]
    pub(crate) async fn do_invoke_in_dc(
        &self,
        dc_id: i32,
        request_body: Vec<u8>,
    ) -> Result<Vec<u8>, InvocationError> {
        let mut fail_count = NonZeroU32::new(1).unwrap();
        let mut slept_so_far = Duration::default();

        loop {
            match self.raw_invoke_in_dc(dc_id, request_body.clone()).await {
                Ok(response) => break Ok(response),
                Err(e) => {
                    let error_info = format!("{}", e);
                    match self.check_retry(e, fail_count, slept_so_far).await {
                        ControlFlow::Continue(delay) => {
                            info!(?delay, "sleeping on {} before retrying", error_info);
                            sleep(delay).await;
                            fail_count = fail_count.saturating_add(1);
                            slept_so_far += delay;
                            continue;
                        }
                        ControlFlow::Break(final_error) => break Err(final_error),
                    }
                }
            }
        }
    }

    /// Communicate with the running [`SenderPoolRunner`] instance
    /// to check whether the request needs to retry.
    async fn check_retry(
        &self,
        error: InvocationError,
        fail_count: NonZeroU32,
        slept_so_far: Duration,
    ) -> ControlFlow<InvocationError, Duration> {
        let (tx, rx) = oneshot::channel();
        if self
            .0
            .send(Request::CheckRetry {
                error,
                fail_count,
                slept_so_far,
                tx,
            })
            .is_err()
        {
            return ControlFlow::Break(InvocationError::Dropped(
                "SenderPoolRunner was dropped during retry at send",
            ));
        }

        match rx.await {
            Ok(flow) => flow,
            Err(_) => ControlFlow::Break(InvocationError::Dropped(
                "SenderPooLRunner was dropped during retry during receive",
            )),
        }
    }
}

impl SenderPool {
    /// Creates a new sender pool instance with default configuration,
    /// attached to the given session and using the provided
    /// [Application Identifier](https://core.telegram.org/myapp)
    /// belonging to the developer.
    ///
    /// Session instance **should not** be reused by multiple pools at the same time.
    /// The session instance will only be used to query datacenter options and persist
    /// any permanent Authorization Keys generated for previously-unconncected datacenters.
    pub fn new<S>(session: Arc<S>, api_id: i32) -> Self
    where
        S: Session + Sized,
        S::Error: std::error::Error + Send + Sync + 'static,
    {
        Self::with_configuration(session, api_id, Default::default())
    }

    /// Creates a new sender pool with non-[`ConnectionParams::default`] configuration.
    pub fn with_configuration<S>(
        session: Arc<S>,
        api_id: i32,
        connection_params: ConnectionParams,
    ) -> Self
    where
        S: Session + Sized,
        S::Error: std::error::Error + Send + Sync + 'static,
    {
        let session = erase(session);
        let (request_tx, request_rx) = mpsc::unbounded_channel();
        let (updates_tx, updates_rx) =
            mpsc::channel(connection_params.updates_channel_capacity.get());

        Self {
            runner: SenderPoolRunner {
                session: Arc::clone(&session),
                api_id,
                connection_params,
                request_rx,
                updates_tx,
                home_options_tx: None,
                first_setup: None,
                request_gate: None,
                salt_store: None,
                connections: Vec::new(),
                connection_pool: JoinSet::new(),
            },
            handle: SenderPoolFatHandle {
                thin: SenderPoolHandle(request_tx),
                session: Arc::clone(&session),
                api_id,
            },
            updates: updates_rx,
        }
    }
}

impl SenderPoolRunner {
    /// Observe only the first transport setup. Values are fixed labels and
    /// never contain an endpoint, error string or request body. There is no
    /// new request, retry policy or dependency on the observer being alive.
    pub fn watch_first_setup(&mut self) -> watch::Receiver<&'static str> {
        let (tx, rx) = watch::channel("pending");
        self.first_setup = Some(tx);
        rx
    }

    /// Optional per-login cache, indexed by the verified authorization key.
    pub fn set_salt_store(&mut self, store: Arc<dyn mtp::SaltStore>) {
        self.salt_store = Some(store);
    }

    /// Register before starting the runner, for control and newly opened DCs.
    pub fn set_request_gate(&mut self, gate: Arc<dyn crate::RequestGate>) {
        self.request_gate = Some(gate);
    }

    /// Receive the first successful home DC handshake's options, including
    /// media-only routes that must stay out of the persistent session.
    /// Register before running the pool. A second call replaces the receiver.
    pub fn initial_home_dc_options(&mut self) -> oneshot::Receiver<Vec<tl::enums::DcOption>> {
        let (tx, rx) = oneshot::channel();
        self.home_options_tx = Some(tx);
        rx
    }

    /// Run the sender pool until [`SenderPoolHandle::quit`] is called or the returned future is dropped.
    ///
    /// Connections will be initiated on-demand whenever the first request to a datacenter is made.
    pub async fn run(mut self) {
        loop {
            tokio::select! {
                biased;
                completion = self.connection_pool.join_next(), if !self.connection_pool.is_empty() => {
                    if let Err(err) = completion.unwrap()
                        && let Ok(reason) = err.try_into_panic()
                    {
                        panic::resume_unwind(reason);
                    }
                    self.connections
                        .retain(|connection| !connection.abort_handle.is_finished());
                }
                request = self.request_rx.recv() => {
                    let flow = if let Some(request) = request {
                        self.process_request(request).await
                    } else {
                        ControlFlow::Break(())
                    };
                    match flow {
                        ControlFlow::Continue(_) => continue,
                        ControlFlow::Break(_) => break,
                    }
                }
            }
        }

        self.connections.clear(); // drop all channels to cause the `run_sender` loops to stop
        self.connection_pool.join_all().await;
    }

    async fn process_request(&mut self, request: Request) -> ControlFlow<()> {
        match request {
            Request::Invoke {
                dc_id,
                body,
                mut tx,
            } => {
                // Calls can expire in this queue behind another DC's setup.
                if tx.is_closed() {
                    return ControlFlow::Continue(());
                }
                let connection =
                    match self.connections.iter().find(|connection| {
                        connection.dc_id == dc_id && !connection.rpc_tx.is_closed()
                    }) {
                        Some(connection) => connection,
                        None => match self.create_connection(dc_id, &mut tx).await {
                            Ok(x) => x,
                            Err(e) => {
                                let _ = tx.send(Err(e));
                                return ControlFlow::Continue(());
                            }
                        },
                    };
                dispatch_rpc(&connection.rpc_tx, body, tx);
                ControlFlow::Continue(())
            }
            Request::CheckRetry {
                error,
                fail_count,
                slept_so_far,
                tx,
            } => {
                let retry_context = RetryContext {
                    fail_count,
                    slept_so_far,
                    error,
                };
                let flow = match self
                    .connection_params
                    .retry_policy
                    .should_retry(&retry_context)
                {
                    ControlFlow::Continue(delay) => ControlFlow::Continue(delay),
                    ControlFlow::Break(()) => ControlFlow::Break(retry_context.error),
                };
                let _ = tx.send(flow);
                ControlFlow::Continue(())
            }
            Request::Disconnect { dc_id } => {
                self.connections.retain(|connection| {
                    if connection.dc_id == dc_id {
                        connection.abort_handle.abort();
                        false
                    } else {
                        true
                    }
                });
                ControlFlow::Continue(())
            }
            Request::Quit => ControlFlow::Break(()),
        }
    }

    async fn create_connection(
        &mut self,
        dc_id: i32,
        tx: &mut Reply,
    ) -> Result<&ConnectionInfo, InvocationError> {
        let mut dc_option = match self.session.dc_option(dc_id)? {
            Some(x) => x,
            None => return Err(InvocationError::InvalidDc),
        };

        let observer = self.first_setup.take();
        let stage = |name: &'static str| {
            if let Some(tx) = &observer {
                tx.send_replace(name);
            }
        };

        // The pool dispatches serially. A silent proxy or GetConfig must
        // not hold all future requests after the caller's deadline. Poll a
        // ready setup first so an available server error reaches the gate.
        // No user RPC has been issued on this socket yet.
        let (sender, options) = tokio::select! {
            biased;
            setup = self.connect_sender(&dc_option, &stage) => setup?,
            _ = tx.closed() => return Err(InvocationError::Dropped("connection setup cancelled")),
            _ = sleep(SETUP_LIMIT) => return Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into()),
        };

        // Never cancel a session write halfway through a configuration.
        stage("save_config");
        self.update_config(&options).await?;
        if self.home_options_tx.is_some()
            && self.session.home_dc_id().ok() == Some(dc_option.id)
            && let Some(tx) = self.home_options_tx.take()
        {
            let _ = tx.send(options);
        }

        dc_option.auth_key = Some(sender.auth_key());
        self.session.set_dc_option(&dc_option).await?;
        stage("connected");

        let (rpc_tx, rpc_rx) = mpsc::unbounded_channel();
        let abort_handle = self.connection_pool.spawn(run_sender(
            sender,
            rpc_rx,
            self.updates_tx.clone(),
            dc_option.id == self.session.home_dc_id()?,
        ));
        self.connections.push(ConnectionInfo {
            dc_id,
            rpc_tx,
            abort_handle,
        });
        Ok(self.connections.last().unwrap())
    }

    async fn connect_sender(
        &mut self,
        dc_option: &DcOption,
        stage: impl Fn(&'static str),
    ) -> Result<(DcSender, Vec<tl::enums::DcOption>), InvocationError> {
        let transport = &self.connection_params.transport;
        let admit = || {
            if self
                .request_gate
                .as_ref()
                .and_then(|g| g.blocked_until())
                .is_some_and(|until| until > tokio::time::Instant::now())
            {
                Err(InvocationError::Dropped("connection paused"))
            } else {
                Ok(())
            }
        };
        admit()?;

        let address = if self.connection_params.use_ipv6 {
            dc_option.ipv6.into()
        } else {
            dc_option.ipv4.into()
        };

        #[cfg(feature = "proxy")]
        let addr = || {
            if let Some(proxy) = self.connection_params.proxy_url.clone() {
                ServerAddr::Proxied { address, proxy }
            } else {
                ServerAddr::Tcp { address }
            }
        };
        #[cfg(not(feature = "proxy"))]
        let addr = || ServerAddr::Tcp { address };

        let init_connection = tl::functions::InvokeWithLayer {
            layer: tl::LAYER,
            query: tl::functions::InitConnection {
                api_id: self.api_id,
                device_model: self.connection_params.device_model.clone(),
                system_version: self.connection_params.system_version.clone(),
                app_version: self.connection_params.app_version.clone(),
                system_lang_code: self.connection_params.system_lang_code.clone(),
                lang_pack: "".into(),
                lang_code: self.connection_params.lang_code.clone(),
                proxy: None,
                params: None,
                query: tl::functions::help::GetConfig {},
            },
        };

        let fresh = || {
            connect_fresh(
                transport(),
                addr(),
                self.request_gate.clone(),
                self.salt_store.clone(),
                &stage,
            )
        };
        let mut sender = if let Some(auth_key) = dc_option.auth_key {
            let mut mtp = mtp::Encrypted::build().finish(auth_key);
            if let Some(store) = &self.salt_store {
                mtp = mtp.with_salt_store(store.clone());
            }
            Sender::connect_observed(transport(), mtp, addr(), &stage).await?
        } else {
            fresh().await?
        };

        if let Some(gate) = &self.request_gate {
            sender.set_request_gate(gate.clone());
        }
        stage("get_config");
        let config = sender.invoke(&init_connection);
        let config = if dc_option.auth_key.is_some() {
            config.await
        } else {
            answered(config).await
        };
        let enums::Config::Config(remote_config) = match config {
            Ok(config) => config,
            // A status read from the socket arrives wrapped by the decoder.
            // Only a previously saved key can be replaced here, and only
            // during setup, before dispatching the caller's RPC.
            Err(
                InvocationError::Transport(transport::Error::BadStatus { status: 404 })
                | InvocationError::Deserialize(mtp::DeserializeError::Transport(
                    transport::Error::BadStatus { status: 404 },
                )),
            ) if dc_option.auth_key.is_some() => {
                admit()?;
                sender = fresh().await?;
                stage("get_config");
                answered(sender.invoke(&init_connection)).await?
            }
            Err(e) => return Err(e),
        };

        Ok((sender, remote_config.dc_options))
    }

    async fn update_config(
        &self,
        options: &[tl::enums::DcOption],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        for option in options
            .iter()
            .map(|tl::enums::DcOption::Option(option)| option)
            .filter(|option| !option.media_only && !option.tcpo_only && option.r#static)
        {
            let mut dc_option = self
                .session
                .dc_option(option.id)?
                .unwrap_or_else(|| DcOption {
                    id: option.id,
                    ipv4: SocketAddrV4::new(Ipv4Addr::from_bits(0), 0),
                    ipv6: SocketAddrV6::new(Ipv6Addr::from_bits(0), 0, 0, 0),
                    auth_key: None,
                });
            if option.ipv6 {
                dc_option.ipv6 = SocketAddrV6::new(
                    option
                        .ip_address
                        .parse()
                        .expect("Telegram to return a valid IPv6 address"),
                    option.port as _,
                    0,
                    0,
                );
            } else {
                dc_option.ipv4 = SocketAddrV4::new(
                    option
                        .ip_address
                        .parse()
                        .expect("Telegram to return a valid IPv4 address"),
                    option.port as _,
                );
                if dc_option.ipv6.ip().to_bits() == 0 {
                    dc_option.ipv6 = SocketAddrV6::new(
                        dc_option.ipv4.ip().to_ipv6_mapped(),
                        dc_option.ipv4.port(),
                        0,
                        0,
                    )
                }
            }
            self.session.set_dc_option(&dc_option).await?;
        }
        Ok(())
    }
}

fn dispatch_rpc(rpc_tx: &mpsc::UnboundedSender<Rpc>, body: Vec<u8>, tx: Reply) {
    if tx.is_closed() {
        return;
    }
    // The sender may retire between selection and enqueue. Let the caller's
    // retry policy decide whether to retry. The RPC never reached the wire.
    if let Err(mpsc::error::SendError(rpc)) = rpc_tx.send(Rpc { body, tx }) {
        let _ = rpc.tx.send(Err(InvocationError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "connection closed before RPC dispatch",
        ))));
    }
}

async fn run_sender(
    mut sender: DcSender,
    mut rpc_rx: mpsc::UnboundedReceiver<Rpc>,
    updates: mpsc::Sender<UpdatesLike>,
    home_sender: bool,
) -> Result<(), ReadError> {
    let mut dropped: usize = 0;
    let mut last_update_limit_warn = Instant::now();
    let mut updates_closed = false;
    let mut deadline = None;

    loop {
        tokio::select! {
            step = sender.pool_step(&mut deadline) => match step {
                Ok(all_new_updates) => {
                    if updates_closed {
                        continue;
                    }
                    for new_updates in all_new_updates {
                        if let Err(e) = updates.try_send(new_updates) {
                            match e {
                                mpsc::error::TrySendError::Full(_) => {
                                    dropped += 1;
                                    if last_update_limit_warn.elapsed() >= UPDATES_DROPPED_LOG_COOLDOWN {
                                        warn!(
                                            capacity = updates.max_capacity(),
                                            dropped_count = dropped,
                                            last_time = ?last_update_limit_warn.elapsed(),
                                            "updates channel full",
                                        );
                                        dropped = 0;
                                        last_update_limit_warn = Instant::now();
                                    }
                                }
                                mpsc::error::TrySendError::Closed(_) => {
                                    debug!("updates channel closed, stopping update forwarding");
                                    updates_closed = true;
                                    break;
                                }
                            }
                        }
                    }
                },
                Err(err) => {
                    // A caller can race retirement after its RPC has left
                    // the pool but before it reaches this sender. Propagate
                    // the observed I/O error rather than dropping its reply.
                    rpc_rx.close();
                    while let Ok(rpc) = rpc_rx.try_recv() {
                        let _ = rpc.tx.send(Err(InvocationError::from(err.clone())));
                    }
                    if home_sender {
                        let _ = updates.try_send(UpdatesLike::ConnectionClosed);
                    }
                    break Err(err)
                },
            },
            rpc = rpc_rx.recv() => match rpc {
                Some(rpc) => sender.enqueue_from_pool(rpc.body, rpc.tx),
                None => break Ok(()),
            },
        }
    }
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invoke { dc_id, body, tx } => f
                .debug_struct("Invoke")
                .field("dc_id", dc_id)
                .field(
                    "request",
                    &body[..4]
                        .try_into()
                        .map(|constructor_id| tl::name_for_id(u32::from_le_bytes(constructor_id)))
                        .unwrap_or("?"),
                )
                .field("tx", tx)
                .finish(),
            Self::CheckRetry {
                error,
                fail_count,
                slept_so_far,
                tx,
            } => f
                .debug_struct("CheckRetry")
                .field("error", error)
                .field("fail_count", fail_count)
                .field("slept_so_far", slept_so_far)
                .field("tx", tx)
                .finish(),
            Self::Disconnect { dc_id } => {
                f.debug_struct("Disconnect").field("dc_id", dc_id).finish()
            }
            Self::Quit => write!(f, "Quit"),
        }
    }
}

#[cfg(test)]
mod cancellation_tests {
    use super::*;
    use crate::sender::ANSWER_LIMIT;
    use grammers_session::{SessionData, storages::MemorySession};
    use tokio::{io::AsyncReadExt, net::TcpListener, time::timeout};

    const LIMIT: Duration = Duration::from_secs(3);

    async fn local_pool() -> (SenderPool, i32, TcpListener) {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut session = SessionData::default();
        let dc = session.home_dc;
        let option = session.dc_options.get_mut(&dc).unwrap();
        option.ipv4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, server.local_addr().unwrap().port());
        option.auth_key = Some([7; 256]);
        let pool = SenderPool::new(Arc::new(MemorySession::from(session)), 1);
        (pool, dc, server)
    }

    fn submit(
        handle: &SenderPoolHandle,
        dc_id: i32,
    ) -> oneshot::Receiver<Result<InvokeResponse, InvocationError>> {
        let (tx, rx) = oneshot::channel();
        handle
            .0
            .send(Request::Invoke {
                dc_id,
                body: vec![0; 4],
                tx,
            })
            .unwrap();
        rx
    }

    async fn accept_setup(server: &TcpListener) -> tokio::net::TcpStream {
        let (mut peer, _) = server.accept().await.unwrap();
        let n = peer.read_u32_le().await.unwrap() as usize;
        assert!((64..4096).contains(&n));
        peer.read_exact(&mut vec![0; n - 4]).await.unwrap();
        peer
    }

    #[tokio::test]
    async fn a_media_route_cannot_replace_the_home_dcs_saved_address_or_key() {
        let (pool, dc, _server) = local_pool().await;
        let original = pool.runner.session.dc_option(dc).unwrap().unwrap();
        let media = tl::types::DcOption {
            ipv6: false,
            media_only: true,
            tcpo_only: false,
            cdn: false,
            r#static: true,
            this_port_only: false,
            id: dc,
            ip_address: "127.0.0.2".into(),
            port: 443,
            secret: None,
        };
        pool.runner.update_config(&[media.into()]).await.unwrap();
        let saved = pool.runner.session.dc_option(dc).unwrap().unwrap();
        assert_eq!(original.ipv4, saved.ipv4);
        assert_eq!(original.auth_key, saved.auth_key);
    }

    #[tokio::test]
    async fn expired_gate_deadline_allows_a_fresh_setup() {
        struct Expired(tokio::time::Instant);
        impl crate::RequestGate for Expired {
            fn blocked_until(&self) -> Option<tokio::time::Instant> {
                Some(self.0)
            }
            fn observe(&self, _: &InvocationError) {}
        }
        let (mut pool, dc, server) = local_pool().await;
        let setup = pool.runner.watch_first_setup();
        pool.runner
            .set_request_gate(Arc::new(Expired(tokio::time::Instant::now())));
        let reply = submit(&pool.handle, dc);
        pool.handle.quit();
        let disconnect = async {
            let _socket = accept_setup(&server).await;
        };
        timeout(LIMIT, async { tokio::join!(pool.runner.run(), disconnect) })
            .await
            .unwrap();
        assert!(matches!(reply.await.unwrap(), Err(InvocationError::Io(_))));
        assert_eq!(*setup.borrow(), "get_config");
    }

    #[tokio::test]
    async fn setup_respects_a_closed_gate_before_dial_and_after_a_saved_key_fails() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::AsyncWriteExt;

        struct Stop(AtomicBool);
        impl crate::RequestGate for Stop {
            fn blocked_until(&self) -> Option<tokio::time::Instant> {
                self.0
                    .load(Ordering::Relaxed)
                    .then(|| tokio::time::Instant::now() + LIMIT)
            }
            fn observe(&self, _: &InvocationError) {
                self.0.store(true, Ordering::Relaxed);
            }
        }

        for already_blocked in [true, false] {
            let (mut pool, dc, server) = local_pool().await;
            pool.runner
                .set_request_gate(Arc::new(Stop(AtomicBool::new(already_blocked))));
            let session = pool.runner.session.clone();
            let setup = pool.runner.watch_first_setup();
            let reply = submit(&pool.handle, dc);
            pool.handle.quit();
            let respond = async {
                if !already_blocked {
                    let mut peer = accept_setup(&server).await;
                    peer.write_all(&(-404_i32).to_le_bytes()).await.unwrap();
                }
            };
            timeout(LIMIT, async { tokio::join!(pool.runner.run(), respond) })
                .await
                .unwrap();
            assert!(matches!(
                reply.await.unwrap(),
                Err(InvocationError::Dropped("connection paused"))
            ));
            assert_eq!(
                *setup.borrow(),
                if already_blocked {
                    "pending"
                } else {
                    "get_config"
                }
            );
            assert_eq!(
                session.dc_option(dc).unwrap().unwrap().auth_key,
                Some([7; 256])
            );
        }
    }

    #[tokio::test]
    async fn dispatch_rpc_reports_connection_loss_but_skips_cancelled_calls() {
        let (rpc_tx, rpc_rx) = mpsc::unbounded_channel();
        drop(rpc_rx);
        let (tx, rx) = oneshot::channel();
        dispatch_rpc(&rpc_tx, vec![0; 4], tx);
        let result = rx
            .await
            .expect("connection retirement must not drop the reply");
        assert!(matches!(
            result, Err(InvocationError::Io(err)) if err.kind() == std::io::ErrorKind::ConnectionReset
        ));

        let (rpc_tx, mut rpc_rx) = mpsc::unbounded_channel();
        let (tx, rx) = oneshot::channel();
        drop(rx);
        dispatch_rpc(&rpc_tx, vec![0; 4], tx);
        assert!(matches!(
            rpc_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn expired_request_in_backlog_never_starts_a_connection() {
        let (mut pool, dc, _server) = local_pool().await;
        let setup = pool.runner.watch_first_setup();
        drop(submit(&pool.handle, dc));
        pool.handle.quit();
        timeout(LIMIT, pool.runner.run())
            .await
            .expect("discard the abandoned request before dialing");
        assert_eq!(*setup.borrow(), "pending");
    }

    #[cfg(feature = "proxy")]
    #[tokio::test]
    async fn first_setup_classifies_invalid_proxy_with_or_without_a_key() {
        for key in [None, Some([7; 256])] {
            let (mut pool, dc, _server) = local_pool().await;
            let mut option = pool.runner.session.dc_option(dc).unwrap().unwrap();
            option.auth_key = key;
            pool.runner.session.set_dc_option(&option).await.unwrap();
            pool.runner.connection_params.proxy_url = Some("socks5://user:secret@127.0.0.1".into());
            let setup = pool.runner.watch_first_setup();
            let reply = submit(&pool.handle, dc);
            pool.handle.quit();
            timeout(LIMIT, pool.runner.run()).await.unwrap();
            assert!(matches!(reply.await.unwrap(), Err(InvocationError::Io(_))));
            assert_eq!(*setup.borrow(), "proxy_setup");
        }
    }

    #[cfg(feature = "proxy")]
    #[tokio::test]
    async fn proxy_auth_denial_during_404_reconnect_is_not_a_key_exchange_error() {
        use tokio::io::AsyncWriteExt;

        let (mut pool, dc, server) = local_pool().await;
        let addr = server.local_addr().unwrap();
        pool.runner.connection_params.proxy_url = Some(format!("socks5://{addr}"));
        let setup = pool.runner.watch_first_setup();
        let reply = submit(&pool.handle, dc);
        pool.handle.quit();
        let proxy = async {
            let (mut first, _) = server.accept().await.unwrap();
            let mut greeting = [0; 3];
            first.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            first.write_all(&[5, 0]).await.unwrap();
            let mut connect = [0; 10];
            first.read_exact(&mut connect).await.unwrap();
            assert_eq!(&connect[..4], &[5, 1, 0, 1]);
            first
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
                .await
                .unwrap();
            let len = first.read_u32_le().await.unwrap() as usize;
            assert!((64..4096).contains(&len));
            first.read_exact(&mut vec![0; len - 4]).await.unwrap();
            first.write_all(&(-404_i32).to_le_bytes()).await.unwrap();

            let (mut retry, _) = server.accept().await.unwrap();
            retry.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            assert_eq!(*setup.borrow(), "proxy_connect");
            retry.write_all(&[5, 255]).await.unwrap();
        };
        timeout(LIMIT, async { tokio::join!(pool.runner.run(), proxy) })
            .await
            .unwrap();
        assert!(matches!(reply.await.unwrap(), Err(InvocationError::Io(_))));
        assert_eq!(*setup.borrow(), "proxy_auth");
    }

    #[cfg(feature = "proxy")]
    #[tokio::test]
    async fn stalled_proxy_releases_the_pool_and_keeps_the_config_observer() {
        let (mut pool, dc, listener) = local_pool().await;
        let addr = listener.local_addr().unwrap();
        pool.runner.connection_params.proxy_url = Some(format!("socks5://{addr}"));
        let mut options = pool.runner.initial_home_dc_options();
        let running = tokio::spawn(pool.runner.run());
        let first = submit(&pool.handle, dc);
        let (mut silent, _) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
        let mut greeting = [0; 3];
        timeout(LIMIT, silent.read_exact(&mut greeting))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(greeting, [5, 1, 0]);

        // Do not answer the SOCKS handshake. Let other calls pile up,
        // including one with a live receiver for a different DC.
        for _ in 0..256 {
            drop(submit(&pool.handle, dc));
        }
        let other = if dc == 2 { 3 } else { 2 };
        let next = submit(&pool.handle, other);
        drop(first);
        let (mut new, _) = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
        timeout(LIMIT, new.read_exact(&mut greeting))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        assert_eq!(
            timeout(LIMIT, silent.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(matches!(
            options.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        drop(new);
        assert!(matches!(
            timeout(LIMIT, next).await.unwrap().unwrap(),
            Err(InvocationError::Io(_))
        ));
        pool.handle.quit();
        timeout(LIMIT, running).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_silent_socket_fails_a_waiting_caller_and_is_replaced() {
        check_silent_socket(Duration::from_millis(64), true).await;
    }

    #[tokio::test]
    #[ignore = "real-time loopback, waits for a keepalive and 15 seconds of silence"]
    async fn silent_socket_real_time() {
        let start = Instant::now();
        check_silent_socket(Duration::from_secs(15), false).await;
        println!("idle primary replaced after {:?}", start.elapsed());
    }

    async fn check_silent_socket(silence: Duration, caller: bool) {
        struct Check(Duration);
        impl crate::RequestGate for Check {
            fn observe(&self, _: &InvocationError) {}
            fn blocked_until(&self) -> Option<tokio::time::Instant> {
                None
            }
            fn pool_watch(&self) -> crate::PoolWatch {
                crate::PoolWatch::Running {
                    silence: self.0,
                    total_pause: Duration::ZERO,
                    paused_until: None,
                }
            }
        }
        let (mut pool, dc, server) = local_pool().await;
        let addr = ServerAddr::Tcp {
            address: server.local_addr().unwrap(),
        };
        let mut sender: DcSender = Sender::connect(
            Box::new(transport::Full::new()) as Box<dyn transport::Transport + Send>,
            mtp::Encrypted::build().finish([7; 256]),
            addr,
        )
        .await
        .unwrap();
        sender.set_request_gate(Arc::new(Check(silence)));
        let (rpc_tx, rpc_rx) = mpsc::unbounded_channel();
        let updates = pool.runner.updates_tx.clone();
        let abort_handle = pool
            .runner
            .connection_pool
            .spawn(run_sender(sender, rpc_rx, updates, true));
        pool.runner.connections.push(ConnectionInfo {
            dc_id: dc,
            rpc_tx: rpc_tx.clone(),
            abort_handle,
        });
        let running = tokio::spawn(pool.runner.run());
        let waiting = caller.then(|| submit(&pool.handle, dc));
        let _silent = timeout(LIMIT, server.accept()).await.unwrap().unwrap();
        // Without a caller only the keepalive can reveal the loss.
        assert!(matches!(
            timeout(silence + Duration::from_secs(12), pool.updates.recv())
                .await
                .expect("a silent connection stayed open"),
            Some(UpdatesLike::ConnectionClosed)
        ));
        assert!(rpc_tx.is_closed());
        if let Some(waiting) = waiting {
            assert!(matches!(
                waiting.await.unwrap(),
                Err(InvocationError::Io(_))
            ));
        }
        // The pool must send the next invocation to a fresh socket.
        let next = submit(&pool.handle, dc);
        drop(timeout(LIMIT, accept_setup(&server)).await.unwrap());
        assert!(matches!(
            timeout(LIMIT, next).await.unwrap().unwrap(),
            Err(InvocationError::Io(_))
        ));
        pool.handle.quit();
        timeout(LIMIT, running).await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_setup_that_is_never_answered_ends_while_its_caller_still_waits() {
        // Making a new key gives up sooner than waiting on a saved one.
        for (saved, limit) in [(true, SETUP_LIMIT), (false, ANSWER_LIMIT)] {
            let (pool, dc, _silent) = local_pool().await;
            if !saved {
                let session = &pool.runner.session;
                let mut option = session.dc_option(dc).unwrap().unwrap();
                option.auth_key = None;
                session.set_dc_option(&option).await.unwrap();
            }
            let running = tokio::spawn(pool.runner.run());
            let started = tokio::time::Instant::now();
            let reply = timeout(SETUP_LIMIT * 2, submit(&pool.handle, dc)).await;
            assert!(
                matches!(reply.unwrap().unwrap(), Err(InvocationError::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut)
            );
            let waited = started.elapsed();
            assert!(waited >= limit && waited < limit + LIMIT, "{waited:?}");
            pool.handle.quit();
            running.await.unwrap();
        }
    }

    #[tokio::test]
    async fn cancelled_caller_releases_silent_initial_setup_for_next_live_request() {
        let (pool, dc, server) = local_pool().await;
        let running = tokio::spawn(pool.runner.run());
        let first = submit(&pool.handle, dc);
        let mut silent = timeout(LIMIT, accept_setup(&server)).await.unwrap();
        // Leave the initial GetConfig unanswered. A caller-side deadline drops
        // the first reply receiver while other requests are waiting on the pool.
        drop(submit(&pool.handle, dc));
        let next = submit(&pool.handle, dc);
        drop(first);
        let second = timeout(LIMIT, accept_setup(&server))
            .await
            .expect("a cancelled setup must not block the next live request");
        assert_eq!(
            timeout(LIMIT, silent.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        drop(second);
        assert!(matches!(
            timeout(LIMIT, next).await.unwrap().unwrap(),
            Err(InvocationError::Io(_))
        ));
        pool.handle.quit();
        timeout(LIMIT, running).await.unwrap().unwrap();
    }
}
