//! Daemon-config (`cli.toml`) loader.
//!
//! Format (small TOML, written by the home-manager module):
//!
//! ```toml
//! server_host = "edge.memorici.de:7000"
//! server_pubkey_fingerprint = "sha256:abc123..."
//! default_tenant = "jm"
//! state_dir = "/Users/jm/.local/share/tuntun"
//! private_key_secret_name = "tuntun/tunnel-private-key"
//! ```

use std::path::{Path, PathBuf};

use crate::rack::Gateway;
use anyhow::{anyhow, Context, Result};

#[derive(Debug, Clone)]
pub enum Peer {
    Tls(String),
    Rack(Gateway),
}

impl Peer {
    pub fn tls_pin(&self) -> Result<&str> {
        match self {
            Self::Tls(pin) => Ok(pin),
            Self::Rack(_) => Err(anyhow!("this rack endpoint supports only tuntun node")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub server_host: String,
    pub peer: Peer,
    pub default_tenant: String,
    /// Stable device identity. Empty means the primary `laptop-<tenant>`.
    pub client_id: String,
    pub state_dir: PathBuf,
    pub private_key_secret_name: String,
    /// Override the tuntun flake reference passed to `nix eval`. Defaults to
    /// the GitHub repo URL.
    pub tuntun_flake_ref: String,
    /// Local TCP port the laptop's `sshd` listens on. The reverse-SSH bastion
    /// pipes inbound bastion connections here. Default 22.
    pub ssh_local_port: u16,
    /// Apex domain published by `tuntun-server` (e.g. `fere.me`). Required
    /// when `server_host` is an IP — otherwise we can't derive the
    /// per-tenant FQDN (`ssh.<tenant>.<server_domain>`) that `tuntun bless`
    /// writes into the remote's `~/.ssh/tuntun.config`. The home-manager
    /// module sets it from `services.tuntun-cli.bastion.serverDomain`.
    /// Empty string means "infer from server_host" (best-effort).
    pub server_domain: String,
}

fn default_private_key_secret_name() -> String {
    "tuntun/tunnel-private-key".to_string()
}

fn default_tuntun_flake_ref() -> String {
    "github:cognivore/tuntun".to_string()
}

fn default_ssh_local_port() -> u16 {
    22
}

impl DaemonConfig {
    pub async fn load(explicit: Option<&Path>) -> Result<Self> {
        let path = if let Some(p) = explicit {
            p.to_path_buf()
        } else {
            default_config_path()
                .ok_or_else(|| anyhow!("could not determine default config path"))?
        };

        let bytes = tokio::fs::read(&path)
            .await
            .with_context(|| format!("read config at {}", path.display()))?;
        // Naive TOML parser via the toml crate would normally go here, but
        // we want to avoid pulling another dep. Use a minimal hand parser
        // sufficient for the small flat schema. For richer needs, switch to
        // the `toml` crate later.
        parse_minimal_toml(&bytes).with_context(|| format!("parse config at {}", path.display()))
    }
}

fn default_config_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("TUNTUN_CONFIG") {
        return Some(PathBuf::from(p));
    }
    let base = dirs::config_dir()?;
    Some(base.join("tuntun").join("cli.toml"))
}

fn parse_minimal_toml(bytes: &[u8]) -> Result<DaemonConfig> {
    let s = std::str::from_utf8(bytes).context("config is not utf-8")?;
    let mut map = std::collections::BTreeMap::new();
    for (lineno, raw) in s.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| anyhow!("line {}: expected `key = \"value\"`", lineno + 1))?;
        let key = k.trim();
        anyhow::ensure!(
            [
                "server_host",
                "server_pubkey_fingerprint",
                "server_ssh_host_key",
                "default_tenant",
                "client_id",
                "state_dir",
                "private_key_secret_name",
                "tuntun_flake_ref",
                "ssh_local_port",
                "server_domain",
            ]
            .contains(&key),
            "line {}: unknown configuration field {key}",
            lineno + 1
        );
        let v = v.trim().trim_matches('"').to_string();
        anyhow::ensure!(
            map.insert(key.to_string(), v).is_none(),
            "line {}: duplicate field {key}",
            lineno + 1
        );
    }

    let take = |k: &str| -> Result<String> {
        map.get(k)
            .cloned()
            .ok_or_else(|| anyhow!("missing required field `{k}`"))
    };

    let server_host = take("server_host")?;
    let peer = match (
        map.get("server_pubkey_fingerprint"),
        map.get("server_ssh_host_key"),
    ) {
        (Some(pin), None) => Peer::Tls(pin.clone()),
        (None, Some(key)) => Peer::Rack(Gateway::parse(&server_host, key)?),
        _ => {
            return Err(anyhow!(
                "provide exactly one TLS fingerprint or rack SSH host key"
            ))
        }
    };
    Ok(DaemonConfig {
        server_host,
        peer,
        default_tenant: take("default_tenant")?,
        client_id: map.get("client_id").cloned().unwrap_or_default(),
        state_dir: PathBuf::from(take("state_dir")?),
        private_key_secret_name: map
            .get("private_key_secret_name")
            .cloned()
            .unwrap_or_else(default_private_key_secret_name),
        tuntun_flake_ref: map
            .get("tuntun_flake_ref")
            .cloned()
            .unwrap_or_else(default_tuntun_flake_ref),
        ssh_local_port: map
            .get("ssh_local_port")
            .map(|s| s.parse::<u16>())
            .transpose()
            .map_err(|e| anyhow!("ssh_local_port: {e}"))?
            .unwrap_or_else(default_ssh_local_port),
        server_domain: map.get("server_domain").cloned().unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transport_choice_is_explicit() -> Result<()> {
        let parse = |s: &str| {
            parse_minimal_toml(format!(
            "server_host = \"192.0.2.35:22\"\nstate_dir = \"/run/node\"\ndefault_tenant = \"togepi\"\n{s}"
        ).as_bytes())
        };
        let key = ssh_key::PublicKey::from(ssh_key::public::Ed25519PublicKey([4; 32]))
            .to_openssh()
            .unwrap();
        let rack = format!("server_ssh_host_key = \"{key}\"");
        let desktop = "server_pubkey_fingerprint = \"sha256:fixture\"";
        assert!(parse("").is_err());
        assert!(parse(&format!("{rack}\n{desktop}")).is_err());
        assert!(parse(&format!("{rack}\n{rack}")).is_err());
        assert!(parse(&rack)?.peer.tls_pin().is_err());
        assert_eq!(parse(desktop)?.peer.tls_pin()?, "sha256:fixture");
        Ok(())
    }
}
