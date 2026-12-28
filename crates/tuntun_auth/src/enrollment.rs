//! A one-use invitation authorizes one permanent tunnel key and SSH host pin.
//! The permanent key must also answer the ordinary fresh Tuntun challenge.
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use tuntun_core::enrollment::{Enrollment, HostKey, Node, Slot};
use tuntun_core::{Ed25519PublicKey, Ed25519Signature, Nonce, TenantId};

use crate::{build_challenge_message, verify_tunnel_signature, TunnelAuthError};

fn statement(nonce: &Nonce, tenant: &TenantId, node: &Node) -> Vec<u8> {
    // Binary nonce and device key have fixed sizes. The validated text
    // fields cannot contain NUL. The prefix is distinct from tunnel login.
    let mut message = b"tuntun-enroll-v1\0".to_vec();
    message.extend_from_slice(&nonce.0);
    message.extend_from_slice(&node.tunnel_key.0);
    for field in [tenant.as_str(), node.slot.as_str(), node.host_key.as_str()] {
        message.extend_from_slice(field.as_bytes());
        message.push(0);
    }
    message
}

pub fn request(
    invitation: &SigningKey,
    device: &SigningKey,
    nonce: &Nonce,
    tenant: &TenantId,
    slot: Slot,
    host_key: HostKey,
) -> Enrollment {
    let node = Node {
        slot,
        tunnel_key: Ed25519PublicKey(device.verifying_key().to_bytes()),
        host_key,
    };
    let grant = invitation.sign(&statement(nonce, tenant, &node));
    let possession = device.sign(&build_challenge_message(nonce, tenant));
    Enrollment {
        node,
        invitation_proof: Ed25519Signature(grant.to_bytes()),
        device_proof: Ed25519Signature(possession.to_bytes()),
    }
}

/// Caller holds the authoritative slot lock and enforces expiration and
/// non-replacement while durably committing this candidate.
pub fn verify(
    invitation: &Ed25519PublicKey,
    nonce: &Nonce,
    tenant: &TenantId,
    slot: &Slot,
    proof: &Enrollment,
) -> Result<Node, TunnelAuthError> {
    if &proof.node.slot != slot || &proof.node.tunnel_key == invitation {
        return Err(TunnelAuthError::NoMatchingKey);
    }
    let key = VerifyingKey::from_bytes(&invitation.0)
        .map_err(|_| TunnelAuthError::InvalidAuthorizedKey)?;
    key.verify_strict(
        &statement(nonce, tenant, &proof.node),
        &Signature::from_bytes(&proof.invitation_proof.0),
    )
    .map_err(|_| TunnelAuthError::NoMatchingKey)?;
    verify_tunnel_signature(&[proof.node.tunnel_key], nonce, tenant, &proof.device_proof)?;
    Ok(proof.node.clone())
}
