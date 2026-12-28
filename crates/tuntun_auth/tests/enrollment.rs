#![allow(clippy::expect_used)]
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::SigningKey;
use tuntun_auth::enrollment::{request, verify};
use tuntun_core::enrollment::{HostKey, Slot};
use tuntun_core::{Ed25519PublicKey, Nonce, TenantId};

fn key(tag: u8) -> HostKey {
    let mut raw = b"\0\0\0\x13ssh-mldsa44-ed25519\0\0\x05\x40".to_vec();
    raw.resize(1371, tag);
    HostKey::new(format!("ssh-mldsa44-ed25519 {}", STANDARD.encode(raw))).expect("fixture host")
}

#[test]
fn both_signers_and_the_exact_enrollment_target_are_required() {
    let invite = SigningKey::from_bytes(&[1; 32]);
    let device = SigningKey::from_bytes(&[2; 32]);
    let verifier = Ed25519PublicKey(invite.verifying_key().to_bytes());
    let tenant = TenantId::new("mew").expect("tenant");
    let slot = Slot::new("m15").expect("slot");
    let challenge = Nonce([3; 32]);
    let proof = request(&invite, &device, &challenge, &tenant, slot.clone(), key(1));
    let check = |proof| verify(&verifier, &challenge, &tenant, &slot, proof);
    assert_eq!(check(&proof).expect("authorized"), proof.node);
    let other = TenantId::new("bidoof").expect("other");
    assert!(verify(&verifier, &challenge, &other, &slot, &proof).is_err());
    assert!(verify(&verifier, &Nonce([4; 32]), &tenant, &slot, &proof).is_err());
    assert!(verify(&proof.node.tunnel_key, &challenge, &tenant, &slot, &proof).is_err());
    let mut changed = proof.clone();
    changed.node.host_key = key(2);
    assert!(check(&changed).is_err());
    let mut changed = proof.clone();
    changed.device_proof.0[0] ^= 1;
    assert!(check(&changed).is_err());
    let mut changed = proof.clone();
    changed.node.slot = Slot::new("m17").expect("second slot");
    assert!(check(&changed).is_err());
    assert!(verify(&verifier, &challenge, &tenant, &changed.node.slot, &changed).is_err());
    assert!(check(&request(
        &invite,
        &invite,
        &challenge,
        &tenant,
        slot.clone(),
        key(1)
    ))
    .is_err());
}

#[test]
fn values_cannot_enter_ssh_files_with_options_or_a_second_line() {
    let host = key(1);
    assert!(HostKey::new(format!("{host}\n{host}")).is_err());
    assert!(HostKey::new(host.as_str().replacen("AAAAE", "AAAAA", 1)).is_err());
    assert!(HostKey::new(format!("restrict {host}")).is_err());
    assert!(serde_json::from_str::<HostKey>(r#""ssh-mldsa44-ed25519 truncated""#).is_err());
    assert!(serde_json::from_str::<Slot>(r#""../../mew""#).is_err());
}
