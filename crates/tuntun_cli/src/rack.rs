//! SSH is the authenticated transport for one Tuntun connection. The
//! device still answers the server's signed challenge inside that transport.
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddrV4;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{anyhow, bail, ensure, Context, Result};
use ed25519_dalek::SigningKey;
use ssh_key::private::{Ed25519Keypair, KeypairData};
use ssh_key::{LineEnding, PrivateKey, PublicKey};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tuntun_core::TenantId;
use zeroize::Zeroizing;

use crate::node::Identity;

#[derive(Debug, Clone)]
pub struct Gateway {
    address: SocketAddrV4,
    host_key: String,
}

impl Gateway {
    pub fn parse(address: &str, public: &str) -> Result<Self> {
        let address: SocketAddrV4 = address
            .parse()
            .context("expected rack IPv4 address and port")?;
        ensure!(address.port() > 0, "the rack needs a nonzero SSH port");
        let parsed =
            PublicKey::from_openssh(public).map_err(|e| anyhow!("invalid rack host key ({e})"))?;
        ensure!(
            parsed.key_data().ed25519().is_some()
                && parsed.to_openssh().is_ok_and(|key| key == public)
                && public.split(' ').count() == 2,
            "expected one bare Ed25519 gateway key"
        );
        Ok(Self {
            address,
            host_key: public.to_owned(),
        })
    }

    pub fn connect(&self, identity: &Identity, tenant: &TenantId, dir: &Path) -> Result<Transport> {
        let (device, pending) = match identity {
            Identity::Desktop(_) => bail!("the rack transport requires a node identity"),
            Identity::Node(key) => (key, None),
            Identity::Enroll {
                device, invitation, ..
            } => (device, Some(invitation.as_ref())),
        };
        // The service supplies a private tmpfs directory, removed by systemd
        // even after an unclean exit. Never consult an agent or the home dir.
        let meta = dir
            .symlink_metadata()
            .context("check the rack runtime directory")?;
        ensure!(
            dir.is_absolute() && meta.is_dir() && meta.mode() & 0o777 == 0o700,
            "use an absolute private runtime directory with mode 0700"
        );
        let mut files = Ephemeral::default();
        let hosts = files.write(
            dir,
            "hosts",
            format!("octofleet-gateway {}\n", self.host_key).as_bytes(),
        )?;
        let mut cmd = Command::new("/run/current-system/sw/bin/ssh");
        cmd.env_clear()
            .args([
                "-F",
                "/dev/null",
                "-T",
                "-oBatchMode=yes",
                "-oIdentitiesOnly=yes",
                "-oIdentityAgent=none",
                "-oForwardAgent=no",
                "-oClearAllForwardings=yes",
                "-oStrictHostKeyChecking=yes",
                "-oHostKeyAlias=octofleet-gateway",
                "-oHostKeyAlgorithms=ssh-ed25519",
                "-oGlobalKnownHostsFile=/dev/null",
                "-oCheckHostIP=no",
                "-oUpdateHostKeys=no",
                "-oConnectTimeout=10",
                "-oServerAliveInterval=15",
                "-oServerAliveCountMax=3",
            ])
            .arg(format!("-oUserKnownHostsFile={}", hosts.display()));
        // After a lost confirmation the gateway has already retired the
        // invitation. Offer the permanent key first in both cases.
        for (label, key) in
            std::iter::once(("device", device)).chain(pending.map(|key| ("ticket", key)))
        {
            cmd.arg("-i")
                .arg(files.write(dir, label, encode(key)?.as_bytes())?);
        }
        let child = cmd
            .arg("-p")
            .arg(self.address.port().to_string())
            .arg(format!("octo-{tenant}@{}", self.address.ip()))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .context("start the pinned OpenSSH rack transport")?;
        Ok(Transport {
            child,
            _files: files,
        })
    }
}

fn encode(key: &SigningKey) -> Result<Zeroizing<String>> {
    let pair = Ed25519Keypair::from(key);
    PrivateKey::new(KeypairData::Ed25519(pair), "")
        .and_then(|key| key.to_openssh(LineEnding::LF))
        .map_err(|e| anyhow!("encode a temporary OpenSSH identity ({e})"))
}

#[derive(Default)]
struct Ephemeral(Vec<PathBuf>);

impl Ephemeral {
    fn write(&mut self, dir: &Path, label: &str, data: &[u8]) -> Result<PathBuf> {
        let path = dir.join(format!("{label}-{}", std::process::id()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("create private temporary {label} file"))?;
        self.0.push(path.clone());
        file.write_all(data)
            .with_context(|| format!("write temporary {label} file"))?;
        Ok(path)
    }
}

impl Drop for Ephemeral {
    fn drop(&mut self) {
        for path in &self.0 {
            if let Err(e) = fs::remove_file(path) {
                tracing::warn!(
                    "temporary SSH file cleanup incomplete ({e}); systemd owns final removal"
                );
            }
        }
    }
}

pub struct Transport {
    child: Child,
    _files: Ephemeral,
}

impl Transport {
    pub fn transport(&mut self) -> Result<tokio::io::Join<ChildStdout, ChildStdin>> {
        Ok(tokio::io::join(
            self.child.stdout.take().context("missing rack read pipe")?,
            self.child.stdin.take().context("missing rack write pipe")?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_match_openssh_and_only_the_runtime_copy_is_removed() -> Result<()> {
        let device = SigningKey::from_bytes(&[4; 32]);
        let public = PublicKey::from(ssh_key::public::Ed25519PublicKey(
            device.verifying_key().to_bytes(),
        ));
        let pin = public.to_openssh().unwrap();
        let key = encode(&device)?;
        let key = PrivateKey::from_openssh(key.as_bytes())
            .map_err(|_| anyhow!("invalid serialized private key"))?;
        assert_eq!(key.public_key(), &public);
        Gateway::parse("192.0.2.35:22", &pin)?;
        for (addr, invalid) in [
            ("invalid", pin.as_str()),
            ("192.0.2.35:0", pin.as_str()),
            ("192.0.2.35:22", "invalid"),
        ] {
            assert!(Gateway::parse(addr, invalid).is_err());
        }
        assert!(Gateway::parse("192.0.2.35:22", &format!("{pin}\n{pin}")).is_err());
        let dir = std::env::temp_dir().join(format!("rack-keys-{}", rand::random::<u64>()));
        fs::create_dir(&dir)?;
        let mut owner = Ephemeral::default();
        let path = owner.write(&dir, "test", b"fixture")?;
        assert_eq!(path.metadata()?.mode() & 0o777, 0o600);
        assert!(Ephemeral::default()
            .write(&dir, "test", b"changed")
            .is_err());
        assert_eq!(fs::read(&path)?, b"fixture");
        drop(owner);
        assert!(!path.exists());
        fs::remove_dir(dir)?;
        Ok(())
    }
}
