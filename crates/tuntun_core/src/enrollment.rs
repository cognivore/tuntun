//! Public enrollment records only. An invitation's private half never crosses
//! the tunnel, nor does the private key that stays on the installed node.
use serde::{Deserialize, Serialize};

use crate::{define_id, Ed25519PublicKey, Ed25519Signature};

define_id!(
    /// Fleet slot, independent of the tenant's DNS label.
    pub Slot,
    validate = validate_slot,
);

fn validate_slot(value: &str) -> Result<(), &'static str> {
    if value.len() > 32 {
        return Err("hardware slot exceeds 32 bytes");
    }
    crate::id::validate_dns_label(value)
}

define_id!(
    /// Canonical bare public host key in the Octofleet v1 host key profile.
    /// This validates the wire envelope. OpenSSH verifies the host at use.
    pub HostKey,
    validate = validate_host_key,
);

fn validate_host_key(value: &str) -> Result<(), &'static str> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let Some(body) = value.strip_prefix("ssh-mldsa44-ed25519 ") else {
        return Err("expected a bare hybrid SSH host key");
    };
    if body.len() != 1828
        || !STANDARD.decode(body).is_ok_and(|bytes| {
            bytes.len() == 1371 && bytes.starts_with(b"\0\0\0\x13ssh-mldsa44-ed25519\0\0\x05\x40")
        })
    {
        return Err("the hybrid SSH host key has an invalid wire header or size");
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    pub slot: Slot,
    pub tunnel_key: Ed25519PublicKey,
    pub host_key: HostKey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enrollment {
    pub node: Node,
    pub invitation_proof: Ed25519Signature,
    pub device_proof: Ed25519Signature,
}
