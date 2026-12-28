//! SSH-only server mode. No project directory, watcher, or desktop vault.
use anyhow::{ensure, Context, Result};
use ed25519_dalek::{Signer, SigningKey};
use std::path::Path;
use std::sync::Arc;
use tuntun_core::enrollment::{HostKey, Slot};
use tuntun_core::{Ed25519PublicKey, Ed25519Signature, Nonce, SecretKey, SecretPort, TenantId};
use tuntun_proto::{AuthResponseFrame, ControlFrame};

use crate::config::DaemonConfig;
use crate::tunnel::client::TunnelClient;

pub enum Identity {
    Desktop(SigningKey),
    Node(SigningKey),
    Enroll {
        device: SigningKey,
        invitation: Box<SigningKey>,
        slot: Slot,
        host: HostKey,
    },
}

impl Identity {
    pub fn enrollment(&self) -> bool {
        matches!(self, Self::Enroll { .. })
    }

    pub fn ssh_only(&self) -> bool {
        !matches!(self, Self::Desktop(_))
    }

    pub fn response(&self, nonce: &Nonce, tenant: &TenantId) -> ControlFrame {
        match self {
            Self::Desktop(key) | Self::Node(key) => {
                let signature = key.sign(&tuntun_auth::build_challenge_message(nonce, tenant));
                ControlFrame::AuthResponse(AuthResponseFrame {
                    signature: Ed25519Signature(signature.to_bytes()),
                    public_key: Ed25519PublicKey::from_bytes(key.verifying_key().to_bytes()),
                })
            }
            Self::Enroll {
                device,
                invitation,
                slot,
                host,
            } => ControlFrame::EnrollV1(Box::new(tuntun_auth::enrollment::request(
                invitation,
                device,
                nonce,
                tenant,
                slot.clone(),
                host.clone(),
            ))),
        }
    }
}

async fn signing_key(secrets: &impl SecretPort, key: &SecretKey) -> Result<SigningKey> {
    let value = secrets
        .load(key)
        .await
        .with_context(|| format!("load {key} from systemd"))?;
    let bytes: &[u8; 32] = value
        .expose_bytes()
        .try_into()
        .with_context(|| format!("{key} needs exactly 32 bytes, received {}", value.len()))?;
    Ok(SigningKey::from_bytes(bytes))
}

async fn identity(secrets: &impl SecretPort, enroll: Option<Slot>) -> Result<Option<Identity>> {
    let device = signing_key(secrets, &SecretKey::new("node_device")?).await?;
    let Some(slot) = enroll else {
        return Ok(Some(Identity::Node(device)));
    };
    let ticket = SecretKey::new("node_ticket")?;
    if !secrets
        .exists(&ticket)
        .await
        .context("check for a pending invitation")?
    {
        return Ok(None);
    }
    let invitation = Box::new(signing_key(secrets, &ticket).await?);
    ensure!(
        invitation.verifying_key() != device.verifying_key(),
        "device and invitation must be distinct"
    );
    let public = secrets
        .load(&SecretKey::new("host")?)
        .await
        .context("load the SSH public host key")?;
    let line = public
        .expose_str()
        .context("invalid SSH public host key encoding")?;
    ensure!(
        line.lines().count() == 1,
        "one SSH public host key is required"
    );
    let mut fields = line.split_ascii_whitespace();
    let algorithm = fields.next().context("missing SSH host key type")?;
    let data = fields.next().context("missing SSH host key data")?;
    let host = HostKey::new(format!("{algorithm} {data}"))
        .map_err(|_| anyhow::anyhow!("expected one hybrid OpenSSH public host key"))?;
    Ok(Some(Identity::Enroll {
        device,
        invitation,
        slot,
        host,
    }))
}

pub async fn run(
    config: Option<&Path>,
    enroll: Option<Slot>,
    secrets: &impl SecretPort,
) -> Result<()> {
    let cfg = DaemonConfig::load(Some(config.context("node requires --config")?)).await?;
    ensure!(
        cfg.client_id.is_empty() && cfg.ssh_local_port == 22,
        "node needs the default client id and local SSH on port 22"
    );
    let Some(identity) = identity(secrets, enroll).await? else {
        return Ok(());
    };
    TunnelClient::new(Arc::new(cfg)).serve(identity).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tuntun_core::testing::MockSecrets;

    #[tokio::test]
    async fn binary_credentials_keep_trailing_newlines_and_disconnect_from_the_invitation(
    ) -> Result<()> {
        let secrets = MockSecrets::new();
        let slot = Slot::new("m15")?;
        let tenant = TenantId::new("mew")?;
        let nonce = Nonce([5; 32]);
        assert!(identity(&secrets, Some(slot.clone())).await.is_err());
        secrets.preload("node_device", &[b'\n'; 32]);
        assert!(identity(&secrets, Some(slot.clone())).await?.is_none());
        secrets.preload("node_ticket", &[8; 31]);
        assert!(identity(&secrets, Some(slot.clone())).await.is_err());
        secrets.preload("node_ticket", &[8; 32]);
        secrets.preload("host", b"ssh-ed25519 missing\n");
        assert!(identity(&secrets, Some(slot.clone())).await.is_err());
        let line = format!(
            "ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVA{} root@fixture\n",
            "A".repeat(1792)
        );
        secrets.preload("host", line.as_bytes());
        let enrollment = identity(&secrets, Some(slot.clone()))
            .await?
            .context("enrollment missing")?;
        let ControlFrame::EnrollV1(proof) = enrollment.response(&nonce, &tenant) else {
            anyhow::bail!("expected enrollment request");
        };
        let public = Ed25519PublicKey(SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes());
        let node = tuntun_auth::enrollment::verify(&public, &nonce, &tenant, &slot, &proof)?;
        assert!(!node.host_key.as_str().contains("fixture"));
        secrets.preload("node_ticket", b"irrelevant");
        let permanent = identity(&secrets, None).await?.context("device missing")?;
        let ControlFrame::AuthResponse(response) = permanent.response(&nonce, &tenant) else {
            anyhow::bail!("expected device login");
        };
        assert_eq!(response.public_key, node.tunnel_key);
        tuntun_auth::verify_tunnel_signature(
            &[node.tunnel_key],
            &nonce,
            &tenant,
            &response.signature,
        )?;
        assert!(permanent.ssh_only());
        Ok(())
    }
}
