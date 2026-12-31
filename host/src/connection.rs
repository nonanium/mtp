use mtp_codec::{CommunicationValue, Version, registry::VersionedCodec};
use mtp_common::CommunicationError;
use std::net::SocketAddr;
#[cfg(feature = "pipes")]
use std::sync::Arc;
#[cfg(feature = "pipes")]
use tokio::sync::{Mutex, mpsc};

#[cfg(feature = "crypto")]
use crate::error::random_client_id;
#[cfg(feature = "pipes")]
use mtp_core::Policy;
#[cfg(feature = "pipes")]
use mtp_pipes::{PipeDispatcher, PipeReceiver, PipeRequest, PipeSender, run_dispatcher};

mod connection_capability {
    pub trait Sealed {}
}

pub trait MtpSenderLike: connection_capability::Sealed + Clone + Send + Sync {
    fn send_message(
        &self,
        message: &CommunicationValue,
    ) -> impl std::future::Future<Output = Result<(), CommunicationError>> + Send;
}
pub trait MtpReceiverLike: connection_capability::Sealed + Clone + Send + Sync {
    fn receive_message(
        &self,
    ) -> impl std::future::Future<Output = Result<CommunicationValue, CommunicationError>> + Send;
}

impl connection_capability::Sealed for mtp_native::Sender {}
impl MtpSenderLike for mtp_native::Sender {
    async fn send_message(&self, message: &CommunicationValue) -> Result<(), CommunicationError> {
        self.send(message).await
    }
}
impl connection_capability::Sealed for mtp_native::Receiver {}
impl MtpReceiverLike for mtp_native::Receiver {
    async fn receive_message(&self) -> Result<CommunicationValue, CommunicationError> {
        self.receive().await
    }
}
impl<C: mtp_core::TransportConnection> connection_capability::Sealed
    for mtp_core::GenericSender<C>
{
}
impl<C: mtp_core::TransportConnection> MtpSenderLike for mtp_core::GenericSender<C> {
    async fn send_message(&self, message: &CommunicationValue) -> Result<(), CommunicationError> {
        self.send(message).await
    }
}
impl<C: mtp_core::TransportConnection> connection_capability::Sealed
    for mtp_core::GenericReceiver<C>
{
}
impl<C: mtp_core::TransportConnection> MtpReceiverLike for mtp_core::GenericReceiver<C> {
    async fn receive_message(&self) -> Result<CommunicationValue, CommunicationError> {
        self.receive().await
    }
}

pub struct MTPConnection<
    S = mtp_native::Sender,
    R = mtp_native::Receiver,
    P = mtp_native::NativeRecvStream,
> {
    pub version: Version,
    pub codec: VersionedCodec,
    pub sender: S,
    pub receiver: R,
    /// The HTTP request path used to establish this connection.
    ///
    /// Standalone `MTPHost` connections use the root path. Hosts that route
    /// HTTP requests can retain the configured MTP path.
    pub path: String,
    /// The address of the peer that established this connection, when exposed
    /// by the underlying transport.
    pub remote_addr: Option<SocketAddr>,
    #[cfg(feature = "pipes")]
    pub(crate) app_rx: Mutex<mpsc::Receiver<Result<CommunicationValue, CommunicationError>>>,
    #[cfg(feature = "pipes")]
    pub(crate) pipe_req_rx: Mutex<mpsc::Receiver<PipeRequest<S, R, P>>>,
    #[cfg(feature = "pipes")]
    pub(crate) pipe_dispatcher: Arc<PipeDispatcher<P>>,
    #[cfg(not(feature = "pipes"))]
    pub(crate) _pipe_stream: std::marker::PhantomData<P>,
    pub description: Option<String>,
    pub(crate) _dispatcher_task: tokio::task::JoinHandle<()>,
    /// Keeps an outer server admission permit alive for this MTP session.
    /// Native hosts leave it empty; WebTransport hosts use it to make the
    /// configured connection limit cover the session lifetime.
    pub(crate) _connection_guard: Option<tokio::sync::OwnedSemaphorePermit>,
    /// Cancels host-owned transport work when the application drops this connection.
    pub(crate) _session_task: Option<tokio::task::JoinHandle<()>>,
    #[cfg(feature = "sync")]
    pub(crate) sync_session: Option<mtp_sync::SyncSession>,
    #[cfg(feature = "crypto")]
    pub auth_state: crate::error::AuthState,
    #[cfg(feature = "crypto")]
    pub client_id: u64,
    #[cfg(feature = "crypto")]
    pub client_public_key: Option<mtp_crypto::PublicKeyBundle>,
    #[cfg(feature = "crypto")]
    pub(crate) guest_id_lease: Option<crate::engine::GuestIdLease>,
}

impl<S, R, P> MTPConnection<S, R, P> {
    /// Keep an outer server admission permit until this connection is dropped.
    pub fn set_connection_guard(&mut self, guard: tokio::sync::OwnedSemaphorePermit) {
        self._connection_guard = Some(guard);
    }

    /// Attach transport work whose lifetime must end with this connection.
    pub fn set_session_task(&mut self, task: tokio::task::JoinHandle<()>) {
        self._session_task = Some(task);
    }

    /// Hand a frame to the sync session, or give it back to the application.
    fn route(&self, message: CommunicationValue) -> Option<CommunicationValue> {
        #[cfg(feature = "sync")]
        if message.is_type(mtp_codec::CommunicationType::StorageSync) {
            if let Some(session) = &self.sync_session {
                session.accept(message);
            }
            return None;
        }
        Some(message)
    }

    #[cfg(feature = "crypto")]
    pub fn set_guest_id_lease(&mut self, lease: Option<crate::engine::GuestIdLease>) {
        self.guest_id_lease = lease;
    }
}

#[cfg(feature = "sync")]
impl<S: MtpSenderLike + 'static, R, P> MTPConnection<S, R, P> {
    /// Start serving sync if the host is configured for it and the peer
    /// supports it. Call this once the peer's identity is set.
    pub fn start_sync(&mut self, config: &crate::HostConfig) {
        let Some(service) = config
            .sync
            .as_ref()
            .filter(|_| self.codec.supports(mtp_codec::capabilities::SYNC))
        else {
            return;
        };
        #[cfg(feature = "crypto")]
        let (client_id, authenticated) = (
            self.client_id,
            self.auth_state == crate::error::AuthState::Authenticated,
        );
        #[cfg(not(feature = "crypto"))]
        let (client_id, authenticated) = (0, false);
        let sender = self.sender.clone();

        self.sync_session = Some(
            service
                .open(
                    mtp_sync::Peer {
                        client_id,
                        authenticated,
                        description: self.description.clone(),
                        remote_addr: self.remote_addr,
                    },
                    self.codec.type_map().clone(),
                    config.policy.max_message_size,
                    Box::new(move |message| {
                        let sender = sender.clone();
                        Box::pin(async move { sender.send_message(&message).await })
                    }),
                )
                .with_writes(self.codec.supports(mtp_codec::capabilities::SYNC_WRITE)),
        );
    }
}

impl<S, R, P> Drop for MTPConnection<S, R, P> {
    fn drop(&mut self) {
        if let Some(task) = self._session_task.take() {
            task.abort();
        }
    }
}

#[cfg(feature = "pipes")]
impl<S, R, P> MTPConnection<S, R, P>
where
    S: PipeSender,
    R: PipeReceiver<P>,
    P: mtp_core::TransportRecvStream + 'static,
{
    /// Construct an MTP connection from an alternative transport backend.
    ///
    /// Native `MTPHost` users continue to receive the default
    /// `MTPConnection<Sender, Receiver>` type.  HTTP/3 WebTransport hosts use
    /// this constructor with their stream adapters while retaining the shared
    /// version, codec, path, and metadata representation.
    pub fn from_transport_parts(
        version: Version,
        codec: VersionedCodec,
        sender: S,
        receiver: R,
        path: String,
        description: Option<String>,
    ) -> Self {
        Self::from_transport_parts_with_remote_addr(
            version,
            codec,
            sender,
            receiver,
            path,
            description,
            None,
        )
    }

    pub fn from_transport_parts_with_remote_addr(
        version: Version,
        codec: VersionedCodec,
        sender: S,
        receiver: R,
        path: String,
        description: Option<String>,
        remote_addr: Option<SocketAddr>,
    ) -> Self {
        let policy = Arc::new(Policy::default());
        let receiver_queue_capacity = policy.receiver_queue_capacity.max(1);
        let (app_tx, app_rx) = mpsc::channel(receiver_queue_capacity);
        let (pipe_req_tx, pipe_req_rx) = mpsc::channel(receiver_queue_capacity);
        let dispatcher = Arc::new(PipeDispatcher {
            pending_creations: std::sync::Mutex::new(std::collections::HashMap::new()),
            expired_creations: std::sync::Mutex::new(mtp_common::ExpiringSet::new(
                policy.pipe_tombstone_ttl.as_secs_f64() * 1000.0,
                policy.pipe_tombstone_capacity,
            )),
            pending_pipes: Mutex::new(std::collections::HashMap::new()),
            policy,
            type_map: codec.type_map().clone(),
        });
        let task = tokio::spawn(run_dispatcher(
            receiver.clone(),
            sender.clone(),
            app_tx,
            pipe_req_tx,
            dispatcher.clone(),
        ));
        Self {
            version,
            codec,
            sender,
            receiver,
            path,
            remote_addr,
            app_rx: Mutex::new(app_rx),
            pipe_req_rx: Mutex::new(pipe_req_rx),
            pipe_dispatcher: dispatcher,
            description,
            _dispatcher_task: task,
            _connection_guard: None,
            _session_task: None,
            #[cfg(feature = "sync")]
            sync_session: None,
            #[cfg(feature = "crypto")]
            auth_state: crate::error::AuthState::Unauthenticated,
            #[cfg(feature = "crypto")]
            client_id: random_client_id(),
            #[cfg(feature = "crypto")]
            client_public_key: None,
            #[cfg(feature = "crypto")]
            guest_id_lease: None,
        }
    }

    /// Construct an MTP connection with an explicit policy for pipe dispatch.
    // The shared transport constructor keeps its argument order aligned with
    // `from_transport_parts_with_remote_addr`; policy is required only here.
    #[allow(clippy::too_many_arguments)]
    pub fn from_transport_parts_with_policy(
        version: Version,
        codec: VersionedCodec,
        sender: S,
        receiver: R,
        path: String,
        description: Option<String>,
        remote_addr: Option<SocketAddr>,
        policy: Arc<Policy>,
    ) -> Self {
        let receiver_queue_capacity = policy.receiver_queue_capacity.max(1);
        let (app_tx, app_rx) = mpsc::channel(receiver_queue_capacity);
        let (pipe_req_tx, pipe_req_rx) = mpsc::channel(receiver_queue_capacity);
        let dispatcher = Arc::new(PipeDispatcher {
            pending_creations: std::sync::Mutex::new(std::collections::HashMap::new()),
            expired_creations: std::sync::Mutex::new(mtp_common::ExpiringSet::new(
                policy.pipe_tombstone_ttl.as_secs_f64() * 1000.0,
                policy.pipe_tombstone_capacity,
            )),
            pending_pipes: Mutex::new(std::collections::HashMap::new()),
            policy,
            type_map: codec.type_map().clone(),
        });
        let task = tokio::spawn(run_dispatcher(
            receiver.clone(),
            sender.clone(),
            app_tx,
            pipe_req_tx,
            dispatcher.clone(),
        ));
        Self {
            version,
            codec,
            sender,
            receiver,
            path,
            remote_addr,
            app_rx: Mutex::new(app_rx),
            pipe_req_rx: Mutex::new(pipe_req_rx),
            pipe_dispatcher: dispatcher,
            description,
            _dispatcher_task: task,
            _connection_guard: None,
            _session_task: None,
            #[cfg(feature = "sync")]
            sync_session: None,
            #[cfg(feature = "crypto")]
            auth_state: crate::error::AuthState::Unauthenticated,
            #[cfg(feature = "crypto")]
            client_id: random_client_id(),
            #[cfg(feature = "crypto")]
            client_public_key: None,
            #[cfg(feature = "crypto")]
            guest_id_lease: None,
        }
    }
}

#[cfg(not(feature = "pipes"))]
impl<S, R, P> MTPConnection<S, R, P> {
    pub fn from_transport_parts(
        version: Version,
        codec: VersionedCodec,
        sender: S,
        receiver: R,
        path: String,
        description: Option<String>,
    ) -> Self {
        Self::from_transport_parts_with_remote_addr(
            version,
            codec,
            sender,
            receiver,
            path,
            description,
            None,
        )
    }

    pub fn from_transport_parts_with_remote_addr(
        version: Version,
        codec: VersionedCodec,
        sender: S,
        receiver: R,
        path: String,
        description: Option<String>,
        remote_addr: Option<SocketAddr>,
    ) -> Self {
        Self {
            version,
            codec,
            sender,
            receiver,
            path,
            remote_addr,
            description,
            _pipe_stream: std::marker::PhantomData,
            _dispatcher_task: tokio::spawn(async {}),
            _connection_guard: None,
            _session_task: None,
            #[cfg(feature = "sync")]
            sync_session: None,
            #[cfg(feature = "crypto")]
            auth_state: crate::error::AuthState::Unauthenticated,
            #[cfg(feature = "crypto")]
            client_id: random_client_id(),
            #[cfg(feature = "crypto")]
            client_public_key: None,
            #[cfg(feature = "crypto")]
            guest_id_lease: None,
        }
    }
}

#[cfg(not(feature = "pipes"))]
impl<S: MtpSenderLike, R: MtpReceiverLike, P> MTPConnection<S, R, P> {
    pub async fn receive(&self) -> Result<CommunicationValue, CommunicationError> {
        loop {
            let mut message = self.receiver.receive_message().await?;
            message.set_type_map(self.codec.type_map());
            if let Some(message) = self.route(message) {
                return Ok(message);
            }
        }
    }
}

#[cfg(feature = "pipes")]
impl<S, R, P> MTPConnection<S, R, P>
where
    S: PipeSender,
    P: tokio::io::AsyncRead + Send + Unpin + 'static,
{
    pub async fn receive(&self) -> Result<CommunicationValue, CommunicationError> {
        let mut rx = self.app_rx.lock().await;
        loop {
            match rx.recv().await {
                Some(Ok(mut message)) => {
                    message.set_type_map(self.codec.type_map());
                    if let Some(message) = self.route(message) {
                        return Ok(message);
                    }
                }
                Some(Err(error)) => return Err(error),
                None => return Err(CommunicationError::ConnectionLost),
            }
        }
    }

    pub async fn create_pipe(
        &self,
        description: &str,
    ) -> Result<mtp_pipes::PipeHandle<S, P>, mtp_common::PipeError> {
        self.pipe_dispatcher
            .create(self.sender.clone(), description)
            .await
    }

    /// Open a writer immediately; the peer must enable `Policy::accept_eager_pipes`.
    pub async fn open_eager_pipe(
        &self,
        description: &str,
    ) -> Result<mtp_core::PipeWriter<S::Writer>, mtp_common::PipeError> {
        self.pipe_dispatcher
            .open_eager(&self.sender, description)
            .await
    }

    pub async fn receive_pipe(&self) -> Result<PipeRequest<S, R, P>, CommunicationError> {
        self.pipe_req_rx
            .lock()
            .await
            .recv()
            .await
            .ok_or(CommunicationError::ConnectionLost)
    }
}
