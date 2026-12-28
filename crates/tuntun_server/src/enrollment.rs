//! Only declared SSH-only slots accept invitations. Store public records in
//! the daemon's private state directory. The directory lock also covers the
//! admin process that reissues a pending invitation after a failed flash.
use std::fs::{self, File, OpenOptions};
use std::io::{IsTerminal, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use tuntun_auth::enrollment::verify;
use tuntun_core::enrollment::{Enrollment, Node, Slot};
use tuntun_core::{ClockPort, Domain, Duration, Ed25519PublicKey, Nonce, TenantId, Timestamp};
use zeroize::Zeroizing;

use crate::adapters::clock::SystemClock;
use crate::config::ServerConfig;

#[cfg(test)]
mod tests;

const LIFE: Duration = Duration::from_hours(7 * 24);
const MAX_RECORD: u64 = 8192;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Binding {
    Pending { issued: Timestamp },
    Active { enrolled: Timestamp, node: Node },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordV1 {
    tenant: TenantId,
    slot: Slot,
    invitation: Ed25519PublicKey,
    binding: Binding,
}

#[derive(Debug, Serialize, Deserialize)]
enum Record {
    V1(RecordV1),
}

#[derive(Debug, Clone, Copy)]
struct Target<'a> {
    tenant: &'a TenantId,
    slot: &'a Slot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Enrolled,
    Confirmed,
    Denied,
}

// Load and decide under the same advisory lock as the durable replacement.
// Clients never supply a path. All writers use this operation.
enum Change {
    NoWrite,
    Confirm,
    Publish(RecordV1),
}

trait Storage {
    fn transaction<T>(
        &self,
        target: Target<'_>,
        decide: impl FnOnce(Option<RecordV1>) -> Result<(T, Change)>,
    ) -> Result<T>;
}

#[derive(Debug)]
struct Files<'a>(&'a Path);

impl Storage for Files<'_> {
    fn transaction<T>(
        &self,
        target: Target<'_>,
        decide: impl FnOnce(Option<RecordV1>) -> Result<(T, Change)>,
    ) -> Result<T> {
        let dir = File::open(self.0).context("open Tuntun state directory")?;
        dir.try_lock()
            .context("enrollment is busy, retry the same operation")?;
        let path = self.0.join(format!("enrollment-{}.json", target.tenant));
        let current = load(&path, target)?;
        let (out, next) = decide(current)?;
        if matches!(next, Change::NoWrite) {
            return Ok(out);
        }
        if let Change::Publish(next) = next {
            let bytes = serde_json::to_vec(&Record::V1(next)).context("encode enrollment")?;
            ensure!(
                bytes.len() as u64 <= MAX_RECORD,
                "enrollment exceeds the storage limit"
            );
            let pending = path.with_extension("staging");
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&pending)
                .context("stage enrollment")?;
            f.write_all(&bytes).context("write enrollment")?;
            f.sync_all()
                .context("flush enrollment before publication")?;
            fs::rename(pending, path).context("publish enrollment")?;
        }
        // A retry after an unknown commit must also finish the directory sync.
        dir.sync_all()
            .context("enrollment durability uncertain, retry with the same identity")?;
        Ok(out)
    }
}

fn load(path: &Path, target: Target<'_>) -> Result<Option<RecordV1>> {
    let mut bytes = Vec::new();
    match File::open(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).context("open enrollment record"),
        Ok(file) => file
            .take(MAX_RECORD + 1)
            .read_to_end(&mut bytes)
            .context("read enrollment record")?,
    };
    ensure!(
        bytes.len() as u64 <= MAX_RECORD,
        "oversized enrollment record"
    );
    let Record::V1(record) = serde_json::from_slice(&bytes).context("invalid enrollment record")?;
    ensure!(
        &record.tenant == target.tenant && &record.slot == target.slot,
        "stored enrollment belongs to another tenant or slot"
    );
    match &record.binding {
        Binding::Active { node, enrolled } => {
            ensure!(
                enrolled.seconds > 0
                    && &node.slot == target.slot
                    && node.tunnel_key != record.invitation,
                "stored node does not match its enrollment"
            );
        }
        Binding::Pending { issued } => {
            ensure!(
                issued.seconds > 0 && issued.seconds.checked_add(LIFE.seconds).is_some(),
                "invalid enrollment clock in stored invitation"
            );
        }
    }
    Ok(Some(record))
}

fn provision(
    storage: &impl Storage,
    clock: &impl ClockPort,
    target: Target<'_>,
    invitation: Ed25519PublicKey,
) -> Result<()> {
    storage.transaction(target, |old| {
        ensure!(
            !matches!(old.map(|r| r.binding), Some(Binding::Active { .. })),
            "already enrolled. Refusing to replace the current machine"
        );
        let now = clock.now();
        ensure!(
            now.seconds > 0 && now.seconds.checked_add(LIFE.seconds).is_some(),
            "gateway time is unavailable, no invitation issued"
        );
        Ok((
            (),
            Change::Publish(RecordV1 {
                tenant: target.tenant.clone(),
                slot: target.slot.clone(),
                invitation,
                binding: Binding::Pending { issued: now },
            }),
        ))
    })
}

fn admit(
    storage: &impl Storage,
    clock: &impl ClockPort,
    target: Target<'_>,
    nonce: &Nonce,
    proof: &Enrollment,
) -> Result<Decision> {
    storage.transaction(target, |record| {
        let Some(record) = record else {
            return Ok((Decision::Denied, Change::NoWrite));
        };
        let Ok(node) = verify(&record.invitation, nonce, target.tenant, target.slot, proof) else {
            return Ok((Decision::Denied, Change::NoWrite));
        };
        match &record.binding {
            Binding::Active { node: original, .. } => {
                if original == &node {
                    Ok((Decision::Confirmed, Change::Confirm))
                } else {
                    Ok((Decision::Denied, Change::NoWrite))
                }
            }
            Binding::Pending { issued } => {
                let now = clock.now();
                if now < *issued || now >= *issued + LIFE {
                    return Ok((Decision::Denied, Change::NoWrite));
                }
                Ok((
                    Decision::Enrolled,
                    Change::Publish(RecordV1 {
                        binding: Binding::Active {
                            enrolled: now,
                            node,
                        },
                        ..record
                    }),
                ))
            }
        }
    })
}

// Only emit the ephemeral, 32-byte grant on an admin pipe. No copy is kept
// on the gateway. The SSH transport and USB writer own its custody.
pub async fn invite(config: Option<&Path>, tenant: &TenantId, slot: &Slot) -> Result<()> {
    ensure!(
        !std::io::stdout().is_terminal(),
        "invitations require a private USB writer pipe"
    );
    let cfg = ServerConfig::load(config).await?;
    let tenants = cfg.load_tenants().await?;
    ensure!(
        tenants.tenant(tenant)?.enrollment_slot.as_ref() == Some(slot),
        "tenant and slot must match the configured rack"
    );
    let key = SigningKey::generate(&mut OsRng);
    let public = Ed25519PublicKey(key.verifying_key().to_bytes());
    provision(
        &Files(&cfg.state_dir),
        &SystemClock,
        Target { tenant, slot },
        public,
    )?;
    let mut out = std::io::stdout().lock();
    let bytes = Zeroizing::new(key.to_bytes());
    writeln!(out, "OCTOFLEET-V1 {tenant} {slot}")
        .and_then(|()| out.write_all(bytes.as_ref()))
        .and_then(|()| out.flush())
        .context("delivery incomplete. Reissue the pending invitation and rewrite the USB")?;
    tracing::info!(%tenant, %slot, "issued a seven-day enrollment invitation");
    Ok(())
}

pub async fn claim(
    dir: PathBuf,
    tenant: TenantId,
    slot: Slot,
    nonce: Nonce,
    proof: Box<Enrollment>,
) -> Result<Decision> {
    tokio::task::spawn_blocking(move || {
        let target = Target {
            tenant: &tenant,
            slot: &slot,
        };
        admit(&Files(&dir), &SystemClock, target, &nonce, &proof)
    })
    .await
    .context("enrollment worker stopped")?
}

pub async fn active(dir: PathBuf, tenant: TenantId, slot: Slot) -> Result<Option<Node>> {
    tokio::task::spawn_blocking(move || {
        let path = dir.join(format!("enrollment-{tenant}.json"));
        let target = Target {
            tenant: &tenant,
            slot: &slot,
        };
        match load(&path, target)?.map(|r| r.binding) {
            Some(Binding::Active { node, .. }) => Ok(Some(node)),
            None | Some(Binding::Pending { .. }) => Ok(None),
        }
    })
    .await
    .context("enrollment reader stopped")?
}

#[derive(Debug, PartialEq, Eq)]
enum Access {
    Pin(TenantId),
    Connect(TenantId),
}

impl Access {
    fn parse(text: &str) -> Result<Self> {
        ensure!(text.len() <= 72, "expected a short rack SSH operation");
        let Some((verb, name)) = text.split_once(' ') else {
            bail!("expected a rack SSH operation and tenant");
        };
        let tenant = TenantId::new(name).map_err(|_| anyhow::anyhow!("invalid rack tenant"))?;
        match verb {
            "pin" => Ok(Self::Pin(tenant)),
            "connect" => Ok(Self::Connect(tenant)),
            _ => bail!("only pin and connect are permitted"),
        }
    }
}

/// Called only by sshd's forced command for the configured rack operator.
/// Never interpret SSH_ORIGINAL_COMMAND as a shell program.
pub async fn access(config: Option<&Path>) -> Result<()> {
    let request =
        Access::parse(&std::env::var("SSH_ORIGINAL_COMMAND").context("missing rack operation")?)?;
    let cfg = ServerConfig::load(config).await?;
    let domain = Domain::new(cfg.domain.clone()).context("invalid configured domain")?;
    let tenant = match &request {
        Access::Pin(t) | Access::Connect(t) => t,
    };
    let tenants = cfg.load_tenants().await?;
    let slot = tenants
        .tenant(tenant)?
        .enrollment_slot
        .clone()
        .context("outside the rack")?;
    let node = active(cfg.state_dir, tenant.clone(), slot)
        .await?
        .context("machine has not enrolled")?;
    match request {
        Access::Pin(t) => {
            println!("ssh.{t}.{domain} {}", node.host_key);
            Ok(())
        }
        Access::Connect(t) => crate::commands::tcp_forward::rack(&cfg.bastion_socket, &t).await,
    }
}
