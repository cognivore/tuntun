//! Check the real argument parser, including the guard before systemd access.
use std::process::Command;

#[test]
fn preview_needs_neither_credentials_nor_a_gateway() {
    let preview = Command::new(env!("CARGO_BIN_EXE_tuntun"))
        .env_clear()
        .args(["--dry-run", "node", "--enroll", "m15"])
        .output()
        .expect("launch node preview");
    assert!(preview.status.success());
    let message = String::from_utf8(preview.stdout).expect("readable preview");
    assert!(message.contains("m15") && message.contains("No credentials read"));
    let invalid = Command::new(env!("CARGO_BIN_EXE_tuntun"))
        .env_clear()
        .args(["node", "--enroll", "../m15"])
        .output()
        .expect("launch node parser");
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("invalid value"));
}
