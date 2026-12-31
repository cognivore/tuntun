//! TLS + yamux tunnel client.
//!
//! Connects to the configured server, completes ed25519 challenge-response
//! authentication, and multiplexes per-service streams over yamux.

use std::collections::BTreeMap;
use std::future::poll_fn;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use ed25519_dalek::pkcs8::DecodePrivateKey;
use ed25519_dalek::SigningKey;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};
use tokio::sync::{Mutex, Notify};
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use tokio_util::task::AbortOnDropHandle;
use tuntun_config::ProjectSpec;
use tuntun_proto::heartbeat::Heartbeat;
use yamux::{Config as YamuxConfig, Connection as YamuxConnection, Mode};

use tuntun_core::{
    Fingerprint, LocalPort, MoshPort, ProjectId, SecretKey, SecretPort, ServiceName, TenantId,
    TunnelClientId,
};
use tuntun_proto::{
    encode_datagram, encode_frame, BuiltinService, ControlFrame, DatagramBuffer, FrameBuffer,
    HelloFrame, ProjectRegistration, RegisterFrame, ServiceRegistration, MAX_DATAGRAM_LEN,
    PROTOCOL_VERSION,
};

use crate::adapters::secret::RageveilSecrets;
use crate::config::DaemonConfig;
use crate::node::Identity;
use crate::tls::build_pinned_client_config;
use crate::tunnel::reconnect::BackoffState;

const SOFTWARE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Stream-routing state shared between the control loop (writer) and the
/// yamux acceptor (reader). The `Notify` lets the acceptor block until a
/// matching `StreamOpen` arrives, instead of busy-polling. It's wrapped
/// in an `Arc` so the acceptor can clone it out from under the lock and
/// await on it without holding the routing mutex.
#[derive(Debug, Default)]
struct StreamRouting {
    map: BTreeMap<u32, LocalRoute>,
    notify: Arc<Notify>,
}

/// Where an inbound tunnel stream is delivered on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocalRoute {
    /// Byte stream to `127.0.0.1:<port>` over TCP.
    Tcp(LocalPort),
    /// Framed datagrams to `mosh-server` on `127.0.0.1:<port>` over UDP.
    Mosh(MoshPort),
}

impl LocalRoute {
    /// Record `route` for `stream_id` and wake the acceptor waiting on it.
    async fn publish(routing: &Mutex<StreamRouting>, stream_id: u32, route: Self) -> Result<()> {
        let mut r = routing.lock().await;
        anyhow::ensure!(r.map.len() < 256, "too many pending stream routes");
        anyhow::ensure!(
            r.map.insert(stream_id, route).is_none(),
            "duplicate stream route {stream_id}"
        );
        r.notify.notify_waiters();
        Ok(())
    }
}

/// Snapshot of the projects the daemon should advertise to the server.
#[derive(Debug, Clone, Default)]
pub struct ProjectsSnapshot {
    pub projects: Vec<ProjectSpec>,
}

#[derive(Debug)]
pub struct TunnelClient {
    config: Arc<DaemonConfig>,
    state_dir: PathBuf,
    projects: Arc<tokio::sync::RwLock<ProjectsSnapshot>>,
    /// Fires whenever `projects` is replaced. The active `run_session`
    /// selects on this and returns when it changes, so the next iteration
    /// of `run_forever` re-registers with the new spec — without needing
    /// to wait for the old session to die naturally.
    projects_changed: Arc<Notify>,
}

impl TunnelClient {
    pub fn new(config: Arc<DaemonConfig>) -> Self {
        let state_dir = config.state_dir.clone();
        Self {
            config,
            state_dir,
            projects: Arc::new(tokio::sync::RwLock::new(ProjectsSnapshot::default())),
            projects_changed: Arc::new(Notify::new()),
        }
    }

    pub fn projects_handle(&self) -> Arc<tokio::sync::RwLock<ProjectsSnapshot>> {
        self.projects.clone()
    }

    /// Replace the daemon's project list. The active session is woken so
    /// it tears down and re-registers with the new spec on next iteration.
    pub async fn update_projects(&self, snapshot: ProjectsSnapshot) {
        let mut guard = self.projects.write().await;
        *guard = snapshot;
        drop(guard);
        // notify_waiters wakes every current await on .notified(); future
        // calls are not pre-armed (which is fine — we just need to wake the
        // single live session).
        self.projects_changed.notify_one();
    }

    /// Run the long-lived client loop. Returns only on fatal error
    /// (configuration parse failure, signing-key load failure).
    pub async fn run_forever(self: Arc<Self>) -> Result<()> {
        ensure_state_dir(&self.state_dir).await?;

        let signing_key = self.load_signing_key().await?;
        self.serve(Identity::Desktop(signing_key)).await
    }

    pub async fn serve(&self, identity: Identity) -> Result<()> {
        if let crate::config::Peer::Rack(gateway) = &self.config.peer {
            let tenant = TenantId::new(self.config.default_tenant.clone())?;
            let mut ssh = gateway.connect(&identity, &tenant, &self.config.state_dir)?;
            let transport = ssh.transport()?;
            // Let systemd start the current generation at the next natural
            // disconnect. Never restart a healthy SSH stream for an upgrade.
            return self
                .connected(&identity, transport, &tenant, &mut BackoffState::new())
                .await;
        }
        let fingerprint = Fingerprint::from_hex(self.config.peer.tls_pin()?)
            .map_err(|e| anyhow!("parse server fingerprint: {e}"))?;
        let tls_config = Arc::new(build_pinned_client_config(fingerprint));
        let connector = TlsConnector::from(tls_config);

        let tenant = TenantId::new(self.config.default_tenant.clone())
            .map_err(|e| anyhow!("invalid default_tenant: {e}"))?;

        let mut backoff = BackoffState::new();
        if identity.enrollment() {
            // systemd owns retry and deletion of the on-disk ticket. A lost
            // reply leaves it in place for the same permanent key to retry.
            return self
                .run_session(&identity, &connector, &tenant, &mut backoff)
                .await;
        }
        loop {
            match self
                .run_session(&identity, &connector, &tenant, &mut backoff)
                .await
            {
                Ok(()) => {
                    tracing::info!("session ended cleanly; reconnecting");
                    backoff.reset();
                }
                Err(e) => {
                    let delay = backoff.next_delay(rand::random::<f64>);
                    tracing::warn!(
                        "session error: {e:#}; reconnecting in {}ms",
                        delay.as_millis()
                    );
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }

    async fn load_signing_key(&self) -> Result<SigningKey> {
        let secrets = RageveilSecrets::new();
        let key_name = SecretKey::new(self.config.private_key_secret_name.clone())
            .map_err(|e| anyhow!("invalid private_key_secret_name: {e}"))?;
        let value = secrets
            .load(&key_name)
            .await
            .context("load tunnel private key from rageveil")?;
        let pem = std::str::from_utf8(value.expose_bytes()).context("private key is not utf-8")?;
        SigningKey::from_pkcs8_pem(pem)
            .map_err(|e| anyhow!("parse PEM (regenerate with scripts/regen-client-keys.rs?): {e}"))
    }

    async fn run_session(
        &self,
        identity: &Identity,
        connector: &TlsConnector,
        tenant: &TenantId,
        backoff: &mut BackoffState,
    ) -> Result<()> {
        // 1. TCP connect.
        let tcp = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::net::TcpStream::connect(&self.config.server_host),
        )
        .await
        .context("TCP connect timed out")?
        .with_context(|| format!("connect to {}", self.config.server_host))?;
        // Nagle's algorithm holds a small segment until every earlier one is
        // acknowledged, which charged each yamux frame a full round trip.
        // `tunnel_transport` hands TCP whole frames, so nothing is gained by
        // waiting.
        tcp.set_nodelay(true)
            .context("set TCP_NODELAY on tunnel socket")?;

        // 2. TLS handshake. Server name doesn't matter for our pinned
        // verifier; pass a placeholder so rustls is happy.
        let server_name =
            ServerName::try_from("tuntun.invalid").map_err(|e| anyhow!("server name: {e}"))?;
        let tls_stream =
            tokio::time::timeout(Duration::from_secs(10), connector.connect(server_name, tcp))
                .await
                .context("TLS handshake timed out")?
                .context("TLS handshake")?;
        self.connected(identity, tls_stream, tenant, backoff).await
    }

    async fn connected<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>(
        &self,
        identity: &Identity,
        transport: T,
        tenant: &TenantId,
        backoff: &mut BackoffState,
    ) -> Result<()> {
        // 3. Yamux client. We open the single outbound (control) stream
        // *before* moving the Connection into the driver task, so the driver
        // can own it exclusively and `poll_next_inbound` it forever. The
        // resulting Stream has its own buffer and does not require the
        // Connection to read/write — but the Connection must keep being
        // polled, otherwise nothing flows.
        let mut yamux_conn = YamuxConnection::new(
            tunnel_transport(transport),
            YamuxConfig::default(),
            Mode::Client,
        );

        // 4. Open the control stream (first outbound stream).
        let control_stream =
            poll_fn(|cx| std::pin::Pin::new(&mut yamux_conn).poll_new_outbound(cx))
                .await
                .map_err(|e| anyhow!("yamux open control stream: {e}"))?;
        let mut control = control_stream.compat();
        // Persistent decode buffer threaded through every read on `control`.
        // A single TLS read can carry more than one frame (the server pipes
        // Welcome + AuthChallenge back-to-back, etc.); keeping leftover
        // bytes between reads is the difference between progress and a hang.
        let mut control_inbox = FrameBuffer::new();

        // Spawn the driver — it owns yamux_conn outright and pumps inbound
        // streams. From here on the handshake task uses only `control`,
        // which is independent of `yamux_conn`'s ownership.
        let routing: Arc<Mutex<StreamRouting>> = Arc::new(Mutex::new(StreamRouting::default()));
        let ssh_local_port = LocalPort::new(self.config.ssh_local_port)
            .map_err(|e| anyhow!("ssh_local_port {}: {e}", self.config.ssh_local_port))?;
        let routing_for_acceptor = routing.clone();
        let mut acceptor = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut conn = yamux_conn;
            let mut streams = JoinSet::new();
            loop {
                tokio::select! {
                    completed = streams.join_next(), if !streams.is_empty() => {
                        completed.context("stream task set unexpectedly empty")?
                            .context("stream task panicked")?;
                    }
                    res = poll_fn(|cx| conn.poll_next_inbound(cx)) => match res {
                        Some(Ok(stream)) => {
                            anyhow::ensure!(streams.len() < 256, "too many inbound tunnel streams");
                            let routing = routing_for_acceptor.clone();
                            streams.spawn(async move {
                                let id = stream.id().val();
                                if let Some(route) = wait_for_routing(&routing, id).await {
                                    let pumped = match route {
                                        LocalRoute::Tcp(port) => pump_stream_to_local(stream, port).await,
                                        LocalRoute::Mosh(port) => {
                                            pump_datagrams_to_local(stream.compat(), port).await
                                        }
                                    };
                                    if let Err(e) = pumped {
                                        tracing::debug!(stream_id = id, error = ?e, "local stream ended");
                                    }
                                } else {
                                    tracing::warn!(stream_id = id, "stream routing timed out");
                                }
                            });
                        }
                        Some(Err(e)) => return Err(anyhow::Error::new(e).context("yamux driver")),
                        None => return Err(anyhow!("yamux connection closed")),
                    }
                }
            }
        }));

        // 5. Send Hello.
        let client_id_str = if self.config.client_id.is_empty() {
            format!("laptop-{}", self.config.default_tenant)
        } else {
            self.config.client_id.clone()
        };
        let client_id = TunnelClientId::new(client_id_str.clone())
            .map_err(|e| anyhow!("derive client id: {e}"))?;
        let hello = ControlFrame::Hello(HelloFrame {
            protocol_version: PROTOCOL_VERSION,
            client_id: client_id.clone(),
            tenant: tenant.clone(),
            software_version: SOFTWARE_VERSION.to_string(),
        });
        write_frame(&mut control, &hello).await?;

        // 6. Receive Welcome.
        let welcome = read_one_frame(&mut control, &mut control_inbox).await?;
        let ControlFrame::Welcome(welcome) = welcome else {
            return Err(anyhow!("expected Welcome, got {welcome:?}"));
        };
        if welcome.protocol_version != PROTOCOL_VERSION {
            return Err(anyhow!(
                "server protocol version {} != ours {}",
                welcome.protocol_version,
                PROTOCOL_VERSION
            ));
        }

        // 7. Receive AuthChallenge. (Some server flows expect the client to
        // first send AuthRequest; we send one defensively, then read the
        // challenge — the server may also push the challenge unsolicited.)
        // For the simple flow specified in CLAUDE.md the server sends the
        // challenge directly after Welcome.
        let challenge_or_req = read_one_frame(&mut control, &mut control_inbox).await?;
        let challenge = match challenge_or_req {
            ControlFrame::AuthChallenge(c) => c,
            other => return Err(anyhow!("expected AuthChallenge, got {other:?}")),
        };

        let response = identity.response(&challenge.nonce, tenant);
        write_frame(&mut control, &response).await?;

        // 9. Receive AuthResult.
        let auth_result = read_one_frame(&mut control, &mut control_inbox).await?;
        let ControlFrame::AuthResult(auth_result) = auth_result else {
            return Err(anyhow!("expected AuthResult, got {auth_result:?}"));
        };
        if !auth_result.ok {
            if identity.enrollment() {
                return Err(anyhow!(
                    "enrollment for {tenant} was refused. The invitation was retained. Check its seven-day expiry, the declared slot and the current binding on the gateway"
                ));
            }
            if identity.ssh_only() {
                return Err(anyhow!(
                    "the gateway declined the permanent key for {tenant}. No tunnel opened. Check the enrollment record before changing the device"
                ));
            }
            return Err(anyhow!(
                "auth denied: {}",
                auth_result.message.unwrap_or_default()
            ));
        }
        tracing::info!("tunnel authenticated as {tenant}");
        if identity.enrollment() {
            write_frame(&mut control, &ControlFrame::ControlOnly).await?;
            tracing::info!(%tenant, "gateway confirmed enrollment");
            return Ok(());
        }

        // 10. Build and send Register.
        // Consume any pending notification BEFORE reading the snapshot. A later
        // change retains a permit and forces another registration.
        let _ = tokio::time::timeout(Duration::ZERO, self.projects_changed.notified()).await;
        let snapshot = self.projects.read().await.clone();
        anyhow::ensure!(
            !identity.ssh_only() || snapshot.projects.is_empty(),
            "node cannot publish projects"
        );
        let (register_frame, routing_seed) = build_register_frame(&snapshot)?;
        let register = ControlFrame::Register(register_frame);
        write_frame(&mut control, &register).await?;

        // 11. Receive Registered.
        let registered = read_one_frame(&mut control, &mut control_inbox).await?;
        let ControlFrame::Registered(registered) = registered else {
            return Err(anyhow!("expected Registered, got {registered:?}"));
        };
        backoff.reset();
        tracing::info!(
            "registered {} services with server",
            registered.allocations.len()
        );

        // 12. Run the control loop. The yamux acceptor was already spawned
        // before the handshake; once Register completes the server is free
        // to open new inbound streams and the acceptor will pick them up
        // and pair each with a routing entry.
        //
        // We race the loop against `projects_changed` so a `tuntun register
        // <new>` triggers a clean reconnect that picks up the fresh spec —
        // without it the daemon only re-registers on its own boot.
        let projects_changed = self.projects_changed.clone();
        let control_loop_result = tokio::select! {
            r = run_control_loop(
                &mut control,
                &mut control_inbox,
                routing_seed,
                ssh_local_port,
                identity.ssh_only(),
                routing.clone(),
            ) => r,
            result = &mut acceptor => {
                result.context("tunnel driver task panicked")?
            }
            () = projects_changed.notified() => {
                tracing::info!("projects snapshot changed; tearing down session to re-register");
                Ok(())
            }
        };

        // Make sure the acceptor doesn't hold onto yamux past disconnect.
        acceptor.abort();

        control_loop_result
    }
}

/// yamux writes every frame as two calls, its 12-byte header and then its
/// body, and flushes once the frame is complete. Each call on a TLS stream
/// becomes its own record and TCP segment; buffering until yamux's flush
/// sends the frame as one.
fn tunnel_transport<T>(tls: T) -> Compat<BufWriter<T>>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    BufWriter::new(tls).compat()
}

async fn ensure_state_dir(path: &std::path::Path) -> Result<()> {
    tokio::fs::create_dir_all(path)
        .await
        .with_context(|| format!("mkdir {}", path.display()))?;
    Ok(())
}

fn build_register_frame(
    snapshot: &ProjectsSnapshot,
) -> Result<(RegisterFrame, BTreeMap<(ProjectId, ServiceName), LocalPort>)> {
    let mut projects: Vec<ProjectRegistration> = Vec::new();
    let mut local_routing: BTreeMap<(ProjectId, ServiceName), LocalPort> = BTreeMap::new();

    for spec in &snapshot.projects {
        let project_id: ProjectId = match spec.project.clone() {
            Some(p) => p,
            None => ProjectId::new(spec.tenant.as_str().to_string())
                .map_err(|e| anyhow!("derive project id: {e}"))?,
        };

        let mut svcs: Vec<ServiceRegistration> = Vec::with_capacity(spec.services.len());
        for (svc_name, svc_spec) in &spec.services {
            let auth_policy = match svc_spec.auth {
                tuntun_config::AuthPolicy::Tenant => tuntun_proto::AuthPolicy::Tenant,
                tuntun_config::AuthPolicy::Public => tuntun_proto::AuthPolicy::Public,
            };
            let health = svc_spec
                .health_check
                .as_ref()
                .map(|h| tuntun_proto::HealthCheckSpec {
                    path: h.path.clone(),
                    expected_status: h.expected_status,
                    timeout_seconds: h.timeout_seconds,
                });
            svcs.push(ServiceRegistration {
                service: svc_name.clone(),
                subdomain: svc_spec.subdomain.clone(),
                auth_policy,
                health_check: health,
            });
            local_routing.insert((project_id.clone(), svc_name.clone()), svc_spec.local_port);
        }
        projects.push(ProjectRegistration {
            project: project_id,
            services: svcs,
        });
    }

    Ok((RegisterFrame { projects }, local_routing))
}

async fn run_control_loop<S>(
    control: &mut S,
    inbox: &mut FrameBuffer,
    local_routing: BTreeMap<(ProjectId, ServiceName), LocalPort>,
    ssh_local_port: LocalPort,
    ssh_only: bool,
    routing: Arc<Mutex<StreamRouting>>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let started = tokio::time::Instant::now();
    let mut heartbeat = Heartbeat::new(rand::random());
    loop {
        let received = tokio::select! {
            () = tokio::time::sleep_until(started + heartbeat.deadline()) => {
                if let Some(ping) = heartbeat.poll(started.elapsed())? {
                    write_frame(control, &ControlFrame::Ping(ping)).await?;
                }
                continue;
            }
            frame = read_one_frame_opt(control, inbox) => frame?,
        };
        let frame = match received {
            Some(f) => f,
            None => return Err(anyhow!("server closed control stream")),
        };
        match frame {
            ControlFrame::StreamOpen(open) => {
                anyhow::ensure!(!ssh_only, "node declined a project stream");
                let key = (open.project.clone(), open.service.clone());
                if let Some(port) = local_routing.get(&key) {
                    LocalRoute::publish(&routing, open.stream_id, LocalRoute::Tcp(*port)).await?;
                } else {
                    tracing::warn!(
                        "StreamOpen for unknown service {}/{}",
                        open.project,
                        open.service
                    );
                }
            }
            ControlFrame::StreamOpenBuiltin(open) => {
                let route = match open.kind {
                    BuiltinService::Ssh => LocalRoute::Tcp(ssh_local_port),
                    BuiltinService::Mosh { port } => {
                        anyhow::ensure!(!ssh_only, "node declined a UDP stream");
                        LocalRoute::Mosh(port)
                    }
                };
                LocalRoute::publish(&routing, open.stream_id, route).await?;
                tracing::debug!(
                    "builtin {:?} stream {} -> {route:?}",
                    open.kind,
                    open.stream_id
                );
            }
            ControlFrame::Ping(p) => {
                let pong = ControlFrame::Pong(tuntun_proto::PongFrame { nonce: p.nonce });
                write_frame(control, &pong).await?;
            }
            ControlFrame::Pong(pong) => heartbeat.on_pong(pong.nonce),
            ControlFrame::StreamData(_) | ControlFrame::StreamClose(_) => {
                // Stream data is carried in-band on yamux streams; these
                // out-of-band frames are not expected in the current flow.
                tracing::debug!("ignoring StreamData/Close on control channel");
            }
            ControlFrame::Error(e) => {
                tracing::warn!("server error: {} ({:?})", e.message, e.code);
            }
            other => {
                tracing::debug!("ignoring inbound control frame: {other:?}");
            }
        }
    }
}

async fn wait_for_routing(
    routing: &Arc<Mutex<StreamRouting>>,
    stream_id: u32,
) -> Option<LocalRoute> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let notify = routing.lock().await.notify.clone();
    loop {
        // Register before checking the map, so an insertion cannot be lost
        // between the check and awaiting notification.
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if let Some(route) = routing.lock().await.map.remove(&stream_id) {
            return Some(route);
        }
        tokio::time::timeout_at(deadline, notified).await.ok()?;
    }
}

async fn pump_stream_to_local(yamux_stream: yamux::Stream, port: LocalPort) -> Result<()> {
    let addr = format!("127.0.0.1:{}", port.value());
    let tcp = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(&addr),
    )
    .await
    .context("local connection timed out")?
    .with_context(|| format!("connect local {addr}"))?;
    let mut yamux = yamux_stream.compat();
    let mut tcp = tcp;
    let _ = tokio::io::copy_bidirectional(&mut yamux, &mut tcp)
        .await
        .map_err(|e| anyhow!("pump: {e}"))?;
    Ok(())
}

/// Relay framed datagrams between a tunnel stream and `mosh-server` on
/// `127.0.0.1:<port>`, until the server closes the stream. Each relay uses a
/// fresh local socket, so after a tunnel reconnect `mosh-server` sees a new
/// peer address and roams to it, as it would for a client changing networks.
async fn pump_datagrams_to_local<S>(stream: S, port: MoshPort) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let socket = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .context("bind local mosh relay socket")?;
    socket
        .connect((std::net::Ipv4Addr::LOCALHOST, port.value()))
        .await
        .with_context(|| format!("connect local mosh-server port {port}"))?;
    let (mut reader, mut writer) = tokio::io::split(stream);
    // ICMP port-unreachable (no mosh-server on that port yet, or it exited)
    // surfaces as ECONNREFUSED on a connected socket. It concerns one
    // datagram, not the relay, so both directions carry on past it.
    let refused = |e: &std::io::Error| e.kind() == std::io::ErrorKind::ConnectionRefused;
    let to_local = async {
        let mut inbox = DatagramBuffer::new();
        let mut chunk = vec![0u8; 16 * 1024];
        loop {
            let n = reader
                .read(&mut chunk)
                .await
                .context("read tunnel stream")?;
            if n == 0 {
                return Ok(());
            }
            inbox.push(&chunk[..n]);
            while let Some(datagram) = inbox.try_pop() {
                match socket.send(&datagram).await {
                    Ok(_) => {}
                    Err(e) if refused(&e) => {}
                    Err(e) => return Err(anyhow::Error::new(e).context("send to mosh-server")),
                }
            }
        }
    };
    let from_local = async {
        let mut buf = vec![0u8; MAX_DATAGRAM_LEN];
        loop {
            let n = match socket.recv(&mut buf).await {
                Ok(n) => n,
                Err(e) if refused(&e) => continue,
                Err(e) => return Err(anyhow::Error::new(e).context("receive from mosh-server")),
            };
            let framed = encode_datagram(&buf[..n]).context("frame datagram")?;
            writer
                .write_all(&framed)
                .await
                .context("write tunnel stream")?;
            writer.flush().await.context("flush tunnel stream")?;
        }
    };
    tokio::select! {
        r = to_local => r,
        r = from_local => r,
    }
}

async fn read_one_frame<S>(s: &mut S, inbox: &mut FrameBuffer) -> Result<ControlFrame>
where
    S: tokio::io::AsyncRead + Unpin,
{
    match tokio::time::timeout(Duration::from_secs(10), read_one_frame_opt(s, inbox))
        .await
        .context("control handshake timed out")??
    {
        Some(f) => Ok(f),
        None => Err(anyhow!("unexpected EOF on control stream")),
    }
}

/// Read one frame, sharing a persistent `inbox` across calls. A single TLS
/// read can return more than one frame's bytes when the server coalesces
/// writes (Welcome + AuthChallenge are sent back-to-back, for instance), so
/// the inbox preserves leftover bytes after a frame is popped — otherwise
/// the next read silently waits forever for bytes that already arrived.
async fn read_one_frame_opt<S>(s: &mut S, inbox: &mut FrameBuffer) -> Result<Option<ControlFrame>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    match inbox.try_pop_frame() {
        Ok(Some(frame)) => return Ok(Some(frame)),
        Ok(None) => {}
        Err(e) => return Err(anyhow::Error::new(e).context("frame decode")),
    }
    let mut chunk = [0u8; 4096];
    loop {
        match s.read(&mut chunk).await {
            Ok(0) => {
                if inbox.is_empty() {
                    return Ok(None);
                }
                return Err(anyhow!("EOF mid-frame"));
            }
            Ok(n) => {
                inbox.push(&chunk[..n]);
                match inbox.try_pop_frame() {
                    Ok(Some(frame)) => return Ok(Some(frame)),
                    Ok(None) => continue,
                    Err(e) => return Err(anyhow::Error::new(e).context("frame decode")),
                }
            }
            Err(e) => return Err(anyhow::Error::new(e).context("control read")),
        }
    }
}

async fn write_frame<S>(s: &mut S, frame: &ControlFrame) -> Result<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    let bytes = encode_frame(frame).context("encode frame")?;
    tokio::time::timeout(Duration::from_secs(5), async {
        s.write_all(&bytes).await.context("control write")?;
        s.flush().await.context("control flush")
    })
    .await
    .context("control write timed out")?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn node_accepts_only_local_ssh_even_from_a_pinned_server() -> Result<()> {
        let (mut control, mut peer) = tokio::io::duplex(4096);
        let routing = Arc::new(Mutex::new(StreamRouting::default()));
        let ssh = LocalPort::new(22)?;
        let udp = BuiltinService::Mosh {
            port: MoshPort::new(60000)?,
        };
        for (stream_id, kind) in [(2, BuiltinService::Ssh), (4, udp)] {
            let open = tuntun_proto::StreamOpenBuiltinFrame { stream_id, kind };
            write_frame(&mut peer, &ControlFrame::StreamOpenBuiltin(open)).await?;
        }
        let error = run_control_loop(
            &mut control,
            &mut FrameBuffer::new(),
            BTreeMap::new(),
            ssh,
            true,
            routing.clone(),
        )
        .await
        .expect_err("node must reject UDP");
        assert!(error.to_string().contains("declined a UDP stream"));
        assert_eq!(
            routing.lock().await.map,
            BTreeMap::from([(2, LocalRoute::Tcp(ssh))])
        );
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_peer_is_abandoned_with_heartbeat_evidence() {
        let (mut control, _silent_peer) = tokio::io::duplex(4096);
        let result = tokio::time::timeout(
            Duration::from_secs(51),
            run_control_loop(
                &mut control,
                &mut FrameBuffer::new(),
                BTreeMap::new(),
                LocalPort::new(22).expect("SSH port"),
                false,
                Arc::new(Mutex::new(StreamRouting::default())),
            ),
        )
        .await
        .expect("client detects loss within 50 seconds")
        .expect_err("silent peer is dead");
        assert_eq!(
            result
                .downcast_ref::<tuntun_proto::heartbeat::HeartbeatTimeout>()
                .expect("original heartbeat evidence retained")
                .missed,
            3
        );
    }

    #[tokio::test]
    async fn a_route_is_consumed_once_even_when_it_arrives_after_the_stream() {
        let routing = Arc::new(Mutex::new(StreamRouting::default()));
        let waiter_routing = routing.clone();
        let waiter = tokio::spawn(async move { wait_for_routing(&waiter_routing, 2).await });
        tokio::task::yield_now().await;
        let route = LocalRoute::Tcp(LocalPort::new(22).expect("SSH port"));
        LocalRoute::publish(&routing, 2, route)
            .await
            .expect("route published");
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), waiter)
                .await
                .expect("no missed wakeup")
                .expect("waiter"),
            Some(route)
        );
        assert!(routing.lock().await.map.is_empty());
    }

    /// Records the length of every write that reaches the wrapped stream.
    struct WriteLog<T> {
        inner: T,
        writes: Arc<std::sync::Mutex<Vec<usize>>>,
    }

    impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for WriteLog<T> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for WriteLog<T> {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let polled = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
            if let std::task::Poll::Ready(Ok(n)) = polled {
                self.writes.lock().expect("write log").push(n);
            }
            polled
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// A one-byte write on a tunnel stream is a 13-byte yamux frame: a
    /// 12-byte header and the byte. Written as two pieces, TLS would send two
    /// records, and TCP two segments.
    #[tokio::test]
    async fn a_small_yamux_frame_reaches_the_tunnel_in_one_write() {
        let (laptop_io, server_io) = tokio::io::duplex(64 * 1024);
        let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut laptop = YamuxConnection::new(
            tunnel_transport(WriteLog {
                inner: laptop_io,
                writes: writes.clone(),
            }),
            YamuxConfig::default(),
            Mode::Client,
        );
        let mut server =
            YamuxConnection::new(server_io.compat(), YamuxConfig::default(), Mode::Server);

        let outbound = poll_fn(|cx| laptop.poll_new_outbound(cx))
            .await
            .expect("open stream");
        let _laptop_driver = AbortOnDropHandle::new(tokio::spawn(async move {
            while let Some(Ok(_)) = poll_fn(|cx| laptop.poll_next_inbound(cx)).await {}
        }));
        let mut outbound = outbound.compat();
        outbound.write_all(b"k").await.expect("write");
        outbound.flush().await.expect("flush");

        let inbound = tokio::time::timeout(
            Duration::from_secs(2),
            poll_fn(|cx| server.poll_next_inbound(cx)),
        )
        .await
        .expect("stream arrives in time")
        .expect("connection open")
        .expect("inbound stream");
        let _server_driver = AbortOnDropHandle::new(tokio::spawn(async move {
            while let Some(Ok(_)) = poll_fn(|cx| server.poll_next_inbound(cx)).await {}
        }));
        let mut inbound = inbound.compat();
        let mut byte = [0u8; 1];
        inbound.read_exact(&mut byte).await.expect("read");
        assert_eq!(&byte, b"k");

        let writes = writes.lock().expect("write log").clone();
        assert!(writes.contains(&13), "frame written whole: {writes:?}");
        assert!(!writes.contains(&1), "no bare frame body: {writes:?}");
    }

    async fn read_datagram<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> Vec<u8> {
        let mut len = [0u8; 2];
        r.read_exact(&mut len).await.expect("length");
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
        r.read_exact(&mut body).await.expect("body");
        body
    }

    /// Datagrams reach the local mosh-server and its replies return framed,
    /// even across a datagram refused while mosh-server was not yet up.
    #[tokio::test]
    async fn datagrams_reach_local_mosh_server_and_replies_come_back() {
        // mosh-server binds in the mosh range; find a free port there.
        let (mosh_server, port) = 'bind: {
            for p in 60_000..=61_000 {
                if let Ok(s) = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, p)).await
                {
                    break 'bind (s, MoshPort::new(p).expect("mosh port"));
                }
            }
            panic!("no free UDP port in the mosh range");
        };
        let (mut tunnel, relay_end) = tokio::io::duplex(4096);
        let relay = tokio::spawn(pump_datagrams_to_local(relay_end, port));

        tunnel
            .write_all(&encode_datagram(b"ping").expect("frame"))
            .await
            .expect("write");
        let mut buf = [0u8; 64];
        let (n, relay_addr) =
            tokio::time::timeout(Duration::from_secs(2), mosh_server.recv_from(&mut buf))
                .await
                .expect("datagram in time")
                .expect("recv");
        assert_eq!(&buf[..n], b"ping");

        mosh_server
            .send_to(b"pong", relay_addr)
            .await
            .expect("reply");
        let reply = tokio::time::timeout(Duration::from_secs(2), read_datagram(&mut tunnel))
            .await
            .expect("reply in time");
        assert_eq!(reply, b"pong");

        drop(tunnel);
        tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("relay ends with the stream")
            .expect("relay task")
            .expect("clean end");
    }
}
