//! A fixed, read-only systemd credential set for an unattended NixOS server.
//! Never trim binary key material or fall back to a user credential manager.
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use tokio::io::AsyncReadExt;
use tuntun_core::{Error, Result, SecretKey, SecretPort, SecretValue};
use zeroize::Zeroizing;

const LIMIT: u64 = 4096;

pub struct NodeCredentials(PathBuf);

impl NodeCredentials {
    pub fn systemd() -> Result<Self> {
        std::env::var_os("CREDENTIALS_DIRECTORY")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .map(Self)
            .ok_or_else(|| Error::port("node", "systemd credential directory unavailable"))
    }

    fn path(&self, key: &SecretKey) -> Result<PathBuf> {
        match key.as_str() {
            "node_device" | "node_ticket" | "host" => Ok(self.0.join(Path::new(key.as_str()))),
            _ => Err(Error::port("node", "outside node credential scope")),
        }
    }
}

#[async_trait]
impl SecretPort for NodeCredentials {
    async fn load(&self, key: &SecretKey) -> Result<SecretValue> {
        let file = tokio::fs::File::open(self.path(key)?)
            .await
            .map_err(|e| Error::port("node", format!("open {key}: {e}")))?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(4097));
        file.take(LIMIT + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(|e| Error::port("node", format!("read {key}: {e}")))?;
        if bytes.len() as u64 > LIMIT {
            return Err(Error::port("node", format!("{key} exceeds 4096 bytes")));
        }
        Ok(SecretValue::from_bytes(std::mem::take(&mut *bytes)))
    }

    async fn store(&self, _: &SecretKey, _: &SecretValue) -> Result<()> {
        Err(Error::port("node", "node credentials are read-only"))
    }

    async fn exists(&self, key: &SecretKey) -> Result<bool> {
        tokio::fs::try_exists(self.path(key)?)
            .await
            .map_err(|e| Error::port("node", format!("check {key}: {e}")))
    }
}
