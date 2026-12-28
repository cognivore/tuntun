//! Periodic DNS reconciler.
//!
//! Computes the desired DNS state from the active service registry plus the
//! configured apex domain and `publicIp`, then drives the `PorkbunDns`
//! adapter to converge.
//!
//! Porkbun has no domain-wide listing endpoint, so this reconciler queries
//! per `(name, kind)` via [`PorkbunDns::list_records_for`], then runs the
//! pure planner [`tuntun_dns::plan_dns_reconciliation`] over each confirmed
//! observation. Deletes are not emitted: we don't track which records are
//! tuntun-owned vs user-managed, so removing them is unsafe.

use std::net::Ipv4Addr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};

use tuntun_core::{DnsName, DnsPort, DnsRecordContent, DnsRecordSpec, Domain, HttpPort, Ttl};
use tuntun_dns::PorkbunDns;

use crate::config::ServerConfig;
use crate::registry::Registry;

#[cfg(test)]
mod tests;

const DEFAULT_TTL: u32 = 300;
const DEFAULT_PERIOD: Duration = Duration::from_secs(5 * 60);

/// The rack owns only exact SSH names. Never publish a wildcard or
/// replace an existing mapping on a shared domain.
pub async fn rack<H: HttpPort>(dns: &PorkbunDns<H>, policy: &crate::rack::Policy) -> Result<()> {
    let mut faults = Vec::new();
    for tenant in policy.tenants() {
        let spec = DnsRecordSpec {
            apex: policy.domain.clone(),
            name: DnsName::new(format!("ssh.{tenant}"))?,
            ttl: Ttl::new(DEFAULT_TTL)?,
            content: DnsRecordContent::A { ip: policy.address },
        };
        let result: Result<()> = async {
            let records = dns
                .list_records_for(&spec.apex, &spec.name, spec.content.kind())
                .await
                .context("lookup failed, no change attempted")?;
            match records.as_slice() {
                [] => {
                    dns.create_record(&spec)
                        .await
                        .context("creation unconfirmed, check the DNS provider before retrying")?;
                    Ok(())
                }
                [r] if r.name == spec.name && r.apex == spec.apex && r.content == spec.content => {
                    Ok(())
                }
                _ => Err(anyhow!(
                    "conflicting DNS records left unchanged, review ownership"
                )),
            }
        }
        .await;
        if let Err(e) = result {
            faults.push(e.context(format!("DNS for {}.{}", spec.name, spec.apex)));
        }
    }
    if !faults.is_empty() {
        return Err(anyhow::Error::new(Incomplete(faults)));
    }
    Ok(())
}

#[derive(Debug)]
pub struct Reconciler<H: HttpPort + 'static> {
    config: Arc<ServerConfig>,
    registry: Arc<Registry>,
    dns: Arc<PorkbunDns<H>>,
}

impl<H: HttpPort + 'static> Reconciler<H> {
    pub fn new(
        config: Arc<ServerConfig>,
        registry: Arc<Registry>,
        dns: Arc<PorkbunDns<H>>,
    ) -> Self {
        Self {
            config,
            registry,
            dns,
        }
    }

    pub async fn desired(&self) -> Result<Vec<DnsRecordSpec>> {
        let domain = Domain::new(self.config.domain.clone())
            .map_err(|e| anyhow!("invalid domain {}: {e}", self.config.domain))?;
        let ttl = Ttl::new(DEFAULT_TTL).map_err(|e| anyhow!("ttl: {e}"))?;
        let ip = Ipv4Addr::from_str(&self.config.public_ip)
            .map_err(|e| anyhow!("public_ip {}: {e}", self.config.public_ip))?;

        // Per-tenant wildcard: every tenant configured on this server gets a
        // `*.<tenant>.<domain>` A record. This covers all current and future
        // services they declare (Caddy resolves each specific hostname via
        // HTTP-01 against the wildcard) plus the bastion `ssh.<tenant>` entry.
        // We read tenants from the configured tenants_file rather than from
        // the live registry so DNS reconciles even when no client is currently
        // connected — that's important for ACME and for first connections.
        let tenants = self
            .config
            .load_tenants()
            .await
            .map_err(|e| anyhow!("load tenants for dns reconcile: {e:#}"))?;

        let mut out = Vec::with_capacity(tenants.0.len() + 1);

        // Apex login site — keeps `auth.<domain>` reachable for the shared
        // login flow.
        if let Ok(name) = DnsName::new("auth") {
            out.push(DnsRecordSpec {
                apex: domain.clone(),
                name,
                ttl,
                content: DnsRecordContent::A { ip },
            });
        }

        for tenant in tenants.0.keys() {
            let wildcard = format!("*.{tenant}");
            if let Ok(name) = DnsName::new(wildcard) {
                out.push(DnsRecordSpec {
                    apex: domain.clone(),
                    name,
                    ttl,
                    content: DnsRecordContent::A { ip },
                });
            }
        }

        Ok(out)
    }

    async fn reconcile_record(&self, spec: &DnsRecordSpec) -> Result<()> {
        let kind = spec.content.kind();
        let observed = self
            .dns
            .list_records_for(&spec.apex, &spec.name, kind)
            .await
            .context("lookup failed, no DNS write attempted for this name")?;
        anyhow::ensure!(
            observed.len() <= 1
                && observed.iter().all(|record| {
                    record.apex == spec.apex
                        && record.name == spec.name
                        && record.content.kind() == kind
                }),
            "ambiguous DNS lookup ({} records), refusing to replace or duplicate a mapping",
            observed.len()
        );
        let actions = tuntun_dns::plan_dns_reconciliation(std::slice::from_ref(spec), &observed);
        for action in actions {
            match action {
                tuntun_dns::DnsAction::Create(spec) => {
                    self.dns
                        .create_record(&spec)
                        .await
                        .context("creation unconfirmed, recheck the provider before retrying")?;
                }
                tuntun_dns::DnsAction::Update(spec) => {
                    self.dns
                        .update_record(&spec)
                        .await
                        .context("update unconfirmed, recheck the provider before retrying")?;
                }
                // Skip Delete: see module docstring.
                tuntun_dns::DnsAction::Delete { .. } | tuntun_dns::DnsAction::NoOp(_) => {}
            }
        }

        Ok(())
    }

    pub async fn reconcile_once(&self) -> Result<()> {
        let mut faults = Vec::new();
        for spec in self.desired().await? {
            if let Err(error) = self.reconcile_record(&spec).await {
                faults.push(error.context(format!("DNS for {}.{}", spec.name, spec.apex)));
            }
        }
        if !faults.is_empty() {
            return Err(anyhow::Error::new(Incomplete(faults)));
        }
        Ok(())
    }

    pub async fn run_forever(self: Arc<Self>) -> Result<()> {
        let mut ticker = tokio::time::interval(DEFAULT_PERIOD);
        loop {
            ticker.tick().await;
            if let Err(e) = self.reconcile_once().await {
                tracing::error!("dns reconcile error: {e:#}");
            }
        }
    }
}

#[derive(Debug)]
struct Incomplete(Vec<anyhow::Error>);

impl std::fmt::Display for Incomplete {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DNS incomplete for {} name(s)", self.0.len())?;
        for issue in &self.0 {
            write!(f, ". {issue:#}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Incomplete {}
