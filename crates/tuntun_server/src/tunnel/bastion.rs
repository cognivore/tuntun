//! SSH bastion side-car: a Unix-domain socket listener that accepts
//! connections from the OpenSSH `ForceCommand` helper (the
//! `tuntun-server tcp-forward <tenant>` subcommand) and dispatches them as
//! [`OpenStreamRequest`]s on the right tenant's tunnel session.
//!
//! The wire protocol on the unix socket is intentionally trivial: the helper
//! sends a single line `tenant=<id>\n` followed by raw bytes. Once the header
//! is parsed, the listener:
//!
//! 1. Looks up the connected client for `<id>` in the [`Registry`].
//! 2. Forwards an [`OpenStreamRequest`] with [`OpenStreamSubject::Builtin`]
//!    `(BuiltinService::Ssh)` and the unix-socket as the inbound transport.
//! 3. The session's stream-opener allocates a yamux outbound stream, sends a
//!    [`StreamOpenBuiltinFrame`] over the control channel, and pumps bytes
//!    between the unix socket and the new yamux stream — which the laptop's
//!    daemon, on receipt, pumps to its local `127.0.0.1:22`.
//!
//! End-to-end SSH crypto is preserved because the bastion `sshd` only
//! authenticates the *jump* (the `ForceCommand` is bound to a key in
//! `authorized_keys` whose only allowed action is to invoke the helper).
//! The bastion never sees the inner SSH session keystrokes.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;

use tuntun_core::TenantId;
use tuntun_proto::BuiltinService;

use crate::registry::Registry;
use crate::tunnel::per_service_listener::{OpenStreamRequest, OpenStreamSubject};

/// Length cap on the header line. Tenant ids are <= 64 chars; we leave
/// generous slack for `tenant=` and the trailing newline.
const HEADER_MAX_BYTES: usize = 256;

// This prelude is private to the co-deployed rack SSH helper. The original
// tenant= protocol is byte-transparent and never receives these bytes.
pub const RACK_HEADER: &str = "rack-v1=";
pub const NO_ROUTE: u8 = 0;
pub const READY: u8 = 1;
pub const BUSY: u8 = 2;

/// Run the bastion unix-socket listener forever.
///
/// Removes any stale socket file at `path` first, then binds and accepts
/// connections in a loop. Each accepted connection is handled in its own task.
pub async fn run_listener(path: PathBuf, registry: Arc<Registry>) -> Result<()> {
    if path.exists() {
        // Stale socket from a previous run. Best-effort remove.
        if let Err(e) = tokio::fs::remove_file(&path).await {
            tracing::warn!("remove stale bastion socket {}: {e}", path.display());
        }
    }
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("mkdir {}", parent.display()))?;
    }

    let listener = UnixListener::bind(&path)
        .with_context(|| format!("bind bastion socket {}", path.display()))?;
    set_socket_perms(&path).await?;
    tracing::info!("ssh bastion listener on {}", path.display());
    accept(listener, registry).await
}

/// One active worker per authenticated rack account. The lock outlives
/// this listener and all of its streams. A second process cannot unlink
/// a live route, even while it prepares a different software generation.
pub struct Route {
    pub listener: UnixListener,
    pub owner: std::fs::File,
}

pub async fn bind_rack(path: &Path) -> Result<Route> {
    let lock = path.with_extension("lock");
    let owner = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock)
        .context("open rack route lock")?;
    owner
        .try_lock()
        .context("an existing worker owns this rack route; retry after disconnect")?;
    match tokio::fs::remove_file(path).await {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e).context("remove stale rack socket"),
    }
    let listener = UnixListener::bind(path).context("bind private rack SSH socket")?;
    set_socket_perms(path).await?;
    Ok(Route { listener, owner })
}

pub async fn accept(listener: UnixListener, registry: Arc<Registry>) -> Result<()> {
    let slots = Arc::new(tokio::sync::Semaphore::new(128));

    loop {
        match listener.accept().await {
            Ok((sock, _addr)) => {
                let Ok(slot) = slots.clone().try_acquire_owned() else {
                    continue;
                };
                let registry = registry.clone();
                tokio::spawn(async move {
                    let _slot = slot;
                    if let Err(e) = handle_connection(sock, registry).await {
                        tracing::info!("bastion connection ended: {e:#}");
                    }
                });
            }
            Err(e) => {
                return Err(e).context("bastion accept failed");
            }
        }
    }
}

/// On unix, ensure the socket is mode 0660 so only the owner group (the
/// `tuntun` system user, which the bastion sshd's
/// `AuthorizedKeysCommandUser` runs as) can read/write it. We already own
/// the socket since we just created it.
async fn set_socket_perms(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let perms = std::fs::Permissions::from_mode(0o660);
    tokio::fs::set_permissions(path, perms)
        .await
        .with_context(|| format!("chmod 0660 {}", path.display()))
}

async fn handle_connection(mut sock: UnixStream, registry: Arc<Registry>) -> Result<()> {
    // 1. Read the header line one byte at a time so the underlying socket has
    // no buffered prefix once the header is consumed — the next reader (the
    // session's `pump_stream`) sees only payload bytes.
    let header = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        read_header_line(&mut sock),
    )
    .await
    .context("bastion header timed out")?
    .context("read header")?;
    let (tenant_str, rack) = if let Some(name) = header.strip_prefix(RACK_HEADER) {
        (name, true)
    } else {
        (
            header
                .strip_prefix("tenant=")
                .context("unknown bastion header")?,
            false,
        )
    };
    let tenant = TenantId::new(tenant_str.to_string())
        .map_err(|e| anyhow!("bastion header tenant id invalid: {e}"))?;

    // 2. Look up the connected client for that tenant.
    let Some(client) = registry.lookup_by_tenant(&tenant).await else {
        if rack {
            sock.write_u8(NO_ROUTE)
                .await
                .context("report offline node")?;
            return Ok(());
        }
        // Politely tell the helper we have nothing to forward to. The
        // helper's stdin is the bastion's ssh client, which will see EOF.
        let _ = sock
            .write_all(b"no tunnel connected for this tenant\n")
            .await;
        let _ = sock.shutdown().await;
        return Err(anyhow!("no tunnel connected for tenant {tenant}"));
    };

    // 3. Forward as a builtin SSH stream.
    let Ok(permit) = client.stream_tx.try_reserve() else {
        if rack {
            sock.write_u8(BUSY)
                .await
                .context("report unavailable tunnel")?;
        }
        return Err(anyhow!(
            "tenant {tenant} tunnel unavailable while dispatching bastion stream"
        ));
    };
    if rack {
        sock.write_u8(READY)
            .await
            .context("confirm available tunnel")?;
    }
    let (ack_tx, ack_rx) = oneshot::channel();
    let request = OpenStreamRequest {
        subject: OpenStreamSubject::Builtin(BuiltinService::Ssh),
        inbound: Box::new(sock),
        ack: ack_tx,
    };
    permit.send(request);

    match ack_rx.await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(anyhow!("bastion ack dropped")),
    }
}

async fn read_header_line(sock: &mut UnixStream) -> Result<String> {
    let mut buf = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        if buf.len() >= HEADER_MAX_BYTES {
            return Err(anyhow!("bastion header exceeds {HEADER_MAX_BYTES} bytes"));
        }
        let n = sock.read(&mut byte).await?;
        if n == 0 {
            return Err(anyhow!("bastion peer closed before newline"));
        }
        if byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
    }
    let s = String::from_utf8(buf).map_err(|e| anyhow!("bastion header is not utf-8: {e}"))?;
    Ok(s.trim_end_matches('\r').to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::ClientRecord;
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;
    use tuntun_core::TunnelClientId;

    #[tokio::test]
    async fn later_workers_cannot_remove_a_live_transport() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("route-{}", rand::random::<u64>()));
        std::fs::create_dir(&dir)?;
        let socket = dir.join("route");
        let old = bind_rack(&socket).await?;
        let mut client = UnixStream::connect(&socket).await?;
        let (mut peer, _) = old.listener.accept().await?;
        let error = bind_rack(&socket)
            .await
            .err()
            .context("duplicate worker unexpectedly won")?;
        assert!(error.to_string().contains("existing worker"));
        client.write_all(b"x").await?;
        assert_eq!(peer.read_u8().await?, b'x');
        let _another = UnixStream::connect(&socket).await?;
        drop(old);
        let _new = bind_rack(&socket).await?;
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn only_the_new_protocol_gets_a_route_status_before_ssh() -> Result<()> {
        let registry = Arc::new(Registry::new());
        let (mut peer, sock) = UnixStream::pair()?;
        peer.write_all(b"rack-v1=mew\n").await?;
        handle_connection(sock, registry.clone()).await?;
        assert_eq!(peer.read_u8().await?, NO_ROUTE);

        let (tx, mut rx) = mpsc::channel(1);
        registry
            .upsert_client(ClientRecord {
                client_id: TunnelClientId::new("laptop-mew")?,
                tenant: TenantId::new("mew")?,
                stream_tx: tx.clone(),
                cancelled: CancellationToken::new(),
                projects: std::collections::BTreeMap::new(),
            })
            .await;
        let hold = tx.try_reserve().expect("available dispatch slot");
        let (mut peer, sock) = UnixStream::pair()?;
        peer.write_all(b"rack-v1=mew\n").await?;
        assert!(handle_connection(sock, registry.clone()).await.is_err());
        assert_eq!(peer.read_u8().await?, BUSY);
        drop(hold);

        for (header, expect_status) in [("tenant=mew\n", false), ("rack-v1=mew\n", true)] {
            let (mut peer, sock) = UnixStream::pair()?;
            peer.write_all(format!("{header}client").as_bytes()).await?;
            let task = tokio::spawn(handle_connection(sock, registry.clone()));
            let mut stream = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
                .await?
                .context("missing SSH dispatch")?;
            let mut request = [0; 6];
            stream.inbound.read_exact(&mut request).await?;
            assert_eq!(&request, b"client");
            stream.inbound.write_all(b"SSH").await?;
            if expect_status {
                assert_eq!(peer.read_u8().await?, READY);
            }
            let mut response = [0; 3];
            peer.read_exact(&mut response).await?;
            assert_eq!(&response, b"SSH");
            stream.ack.send(Ok(())).expect("bastion still waiting");
            task.await??;
        }
        Ok(())
    }
}
