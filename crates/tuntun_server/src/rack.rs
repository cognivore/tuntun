//! Each rack login owns one transport until disconnect. There is no
//! shared listener to stop during a rack deployment.
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use clap::Subcommand;
use serde::Deserialize;
use tokio::io::AsyncReadExt;
use tuntun_core::enrollment::Slot;
use tuntun_core::{Domain, Subdomain, TenantId};

use crate::enrollment::{self, Files};

const POLICY: &str = "/etc/tuntun-rack/policy.json";
const MAX_POLICY: u64 = 16384;

#[derive(Debug, Subcommand)]
pub enum Action {
    /// Forced command for the device public key, never for an operator.
    Worker { tenant: TenantId },
    /// Forced command for one slot's authorized operator.
    Operator { tenant: TenantId },
    /// Restricted key for a person who prepares media for this slot.
    Issuer { tenant: TenantId },
    /// Validate the policy without contacting a provider.
    Check,
    /// Publish only the declared SSH A records.
    Dns,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Declaration {
    version: u32,
    domain: Domain,
    address: Ipv4Addr,
    hosts: Vec<Assignment>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Assignment {
    name: Subdomain,
    slot: Slot,
}

#[derive(Debug)]
pub struct Policy {
    pub domain: Domain,
    pub address: Ipv4Addr,
    hosts: Vec<(TenantId, Slot)>,
}

impl Policy {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_POLICY as usize,
            "rack policy exceeds 16 KiB"
        );
        let spec: Declaration =
            serde_json::from_slice(bytes).context("expected the rack policy JSON schema")?;
        ensure!(
            spec.version == 1,
            "rack policy v1 required, found v{}",
            spec.version
        );
        ensure!(
            (1..=64).contains(&spec.hosts.len()),
            "a rack needs between one and 64 slots"
        );
        let mut names = BTreeSet::new();
        let mut slots = BTreeSet::new();
        let mut hosts = Vec::new();
        for Assignment { name, slot } in spec.hosts {
            ensure!(
                name.as_str().len() <= 24
                    && name
                        .as_str()
                        .bytes()
                        .next()
                        .is_some_and(|b| b.is_ascii_lowercase()),
                "a rack hostname must start with a letter and fit in 24 bytes"
            );
            ensure!(
                names.insert(name.clone()) && slots.insert(slot.clone()),
                "the rack policy repeats a hostname or slot"
            );
            ensure!(
                format!("ssh.{name}.{}", spec.domain).len() <= 253,
                "rack SSH address exceeds 253 bytes"
            );
            hosts.push((TenantId::new(name.as_str().to_owned())?, slot));
        }
        Ok(Self {
            domain: spec.domain,
            address: spec.address,
            hosts,
        })
    }

    pub fn tenants(&self) -> impl Iterator<Item = &TenantId> {
        self.hosts.iter().map(|(name, _)| name)
    }

    fn select(self, name: TenantId) -> Result<Account> {
        let (_, slot) = self
            .hosts
            .into_iter()
            .find(|(tenant, _)| *tenant == name)
            .context("this rack account is absent from the current policy")?;
        Ok(Account {
            tenant: name,
            slot,
            domain: self.domain,
        })
    }
}

#[derive(Debug)]
pub struct Account {
    pub tenant: TenantId,
    pub slot: Slot,
    pub domain: Domain,
}

impl Account {
    pub fn home(&self) -> PathBuf {
        Path::new("/var/lib/tuntun-rack").join(self.tenant.as_str())
    }

    pub fn files(&self) -> Files {
        Files::Account(self.home().join(".ssh"))
    }

    pub fn socket(&self) -> PathBuf {
        self.home().join("route.sock")
    }

    fn requested(&self, line: &str, issuer: bool) -> Result<Request> {
        ensure!(line.len() <= 64, "rack SSH request exceeds 64 bytes");
        let (op, arg) = line
            .split_once(' ')
            .context("select one rack operation and target")?;
        match (op, arg) {
            ("check", id) if id == self.slot.as_str() => Ok(Request::Check),
            ("invite", id) if id == self.slot.as_str() => Ok(Request::Invite),
            ("pin", id) if !issuer && id == self.tenant.as_str() => Ok(Request::Pin),
            ("connect", id) if !issuer && id == self.tenant.as_str() => Ok(Request::Connect),
            _ => bail!("operation outside the authorized rack account or slot"),
        }
    }

    async fn operator(&self, issuer: bool) -> Result<()> {
        let line = std::env::var("SSH_ORIGINAL_COMMAND").context("a rack operation is required")?;
        let request = self.requested(&line, issuer)?;
        let active =
            enrollment::active(self.files(), self.tenant.clone(), self.slot.clone()).await?;
        match request {
            Request::Check => {
                ensure!(
                    active.is_none(),
                    "{} is already enrolled; select a pending slot",
                    self.tenant
                );
                println!("OCTOFLEET-READY {} {}", self.tenant, self.slot);
                Ok(())
            }
            Request::Invite => enrollment::issue(&self.files(), &self.tenant, &self.slot),
            Request::Pin => {
                let node = active.context("machine has not enrolled")?;
                println!("ssh.{}.{} {}", self.tenant, self.domain, node.host_key);
                Ok(())
            }
            Request::Connect => {
                active.context("machine has not enrolled")?;
                crate::commands::tcp_forward::rack(&self.socket(), &self.tenant).await
            }
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Request {
    Check,
    Invite,
    Pin,
    Connect,
}

pub async fn run(config: Option<&Path>, action: Action) -> Result<()> {
    let file = tokio::fs::File::open(config.unwrap_or(Path::new(POLICY)))
        .await
        .context("open the deployed rack policy")?;
    let mut bytes = Vec::new();
    file.take(MAX_POLICY + 1)
        .read_to_end(&mut bytes)
        .await
        .context("read the deployed rack policy")?;
    let policy = Policy::parse(&bytes)?;
    match action {
        Action::Check => Ok(()),
        Action::Dns => crate::commands::reconcile_dns::rack(&policy).await,
        Action::Operator { tenant } => policy.select(tenant)?.operator(false).await,
        Action::Issuer { tenant } => policy.select(tenant)?.operator(true).await,
        Action::Worker { tenant } => {
            ensure!(
                std::env::var_os("SSH_ORIGINAL_COMMAND").is_none_or(|cmd| cmd.is_empty()),
                "the laptop transport accepts no remote commands"
            );
            crate::tunnel::session::rack(policy.select(tenant)?).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: &str = r#"{"version":1,"address":"192.0.2.35","domain":"lab.invalid","hosts":[{"name":"togepi","slot":"m15"},{"name":"electabuzz","slot":"m17"}]}"#;

    #[test]
    fn policy_has_one_authority_per_host_and_slot() -> Result<()> {
        let spec = Policy::parse(POLICY.as_bytes())?;
        assert_eq!(spec.tenants().count(), 2);
        assert!(spec.select(TenantId::new("sweater")?).is_err());
        for invalid in [
            POLICY.replace("m15", "m17"),
            POLICY.replace("togepi", "electabuzz"),
            POLICY.replace("togepi", "../demo"),
            POLICY.replace("version\":1", "version\":2"),
            POLICY.replace("version\":1", "version\":1,\"allowShell\":true"),
            POLICY.replace("lab.invalid", "lab.invalid\n"),
            POLICY.replace("togepi", "1start"),
        ] {
            assert!(Policy::parse(invalid.as_bytes()).is_err());
        }
        assert!(Policy::parse(&vec![b' '; MAX_POLICY as usize + 1]).is_err());
        Ok(())
    }

    #[test]
    fn flash_only_keys_cannot_fetch_pins_or_forward_ssh() -> Result<()> {
        let account = Policy::parse(POLICY.as_bytes())?.select(TenantId::new("togepi")?)?;
        assert_eq!(account.requested("check m15", true)?, Request::Check);
        assert_eq!(account.requested("invite m15", true)?, Request::Invite);
        for query in ["pin togepi", "connect togepi"] {
            assert!(account.requested(query, false).is_ok());
            assert!(account.requested(query, true).is_err());
        }
        for invalid in [
            "check m17",
            "invite m17",
            "connect electabuzz",
            "pin sweater",
            "connect togepi x",
            "invite m15\n",
            "sh",
            "",
        ] {
            assert!(account.requested(invalid, false).is_err());
        }
        Ok(())
    }
}
