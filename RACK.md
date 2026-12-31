# SSH enrolment for a laptop rack

_AI-generated text by GPT-6. Reasoning effort was unavailable from the harness._

AI-assisted deployment update by GPT-6.3-Astra with persistent reasoning.

Updated in OMFP thread: 01MB4S1MXYZV8Y08K4VTH707JZ

Each laptop has one restricted SSH account on the existing gateway. A connection starts its own Tuntun worker. Publishing a compatible worker, adding a laptop or issuing an invitation leaves existing sessions running. The shared Tuntun service, its TLS endpoint and its desktop bastion have their own configuration and lifetime.

Use the `tuntun-rack` NixOS module with <https://github.com/cognivore/octofleet> and the gateway configuration at <https://github.com/cognivore/permanent-vacation/tree/main/fleet/rack>. The base `tuntun-aws` system alone has no rack accounts. Keep the extended system in service once the rack is enabled.

The rack uses separate revisions for the shared server and the per-session worker. Read the two pins in Permanent Vacation’s `fleet/rack/flake.lock` and compare the running system and boot profile before any change. A Git merge does not change those pins or grant a new device access. An installer can list a machine that the live gateway has yet to admit.

The accounts here are for fleet management. Organic Compute uses a separate login through Dune for each owner. Its program and handoff instructions are at <https://github.com/cognivore/permanent-vacation/tree/main/fleet/rack/organic>.

## Who can do what

Declare `services.tuntun-rack.accounts.HOST.slot` and one bare Ed25519 `operatorKey`. Each host and hardware slot must be unique. Optional `issuerKeys` belong to an individual slot. Owners can let someone prepare a USB without sharing a laptop login key, AWS access or provider credentials.

| Identity on `octo-HOST` | Accepted request | Result |
| --- | --- | --- |
| Issuer or operator | `check SLOT` | Confirms eligibility for a pending invitation. No reservation or change. |
| Issuer or operator | `invite SLOT` | Issues a seven-day invitation or supersedes one that is still pending. Only the USB writer should invoke it. |
| Operator | `pin HOST` | Returns the enrolled laptop’s SSH host key for `ssh.HOST.DOMAIN`. |
| Operator | `connect HOST` | Forwards a stream to the laptop’s SSH server through its live route. |
| Pending invitation or bound device | No remote command | Runs the restricted Tuntun worker for exactly this account. |

OpenSSH enforces `restrict` and the forced command on each key. Use key-only authentication. Both `/etc/ssh/authorized_keys.d/%u` and `%h/.ssh/authorized_keys` must be enabled. Keep the account home private with no extra keys, user scripts or interactive access. The owner’s inner SSH connection still needs the separate private key authorised on the laptop. Confirm the host fingerprint against the physical console at commissioning. The gateway is trusted to report the correct pin.

The host policy comes from `/etc/tuntun-rack/policy.json`. It accepts bounded version 1 records. Run `/etc/tuntun-rack/bin/tuntun-server rack check` to validate it locally. A valid policy alone cannot prove the accounts, keys, network or enrolled routes work. Use the operator’s read-only `octo-flash DIR --check SLOT` before a new installation.

## From blank stick to live route

1. The writer uses pinned OpenSSH on TCP 22. A successful invitation response is `OCTOFLEET-V1 HOST SLOT`, LF and 32 bytes of private signing material. Keep that response in the writer’s pipe. Never send it to a terminal, shell variable or log. Keep the stick private. Its Wi-Fi passphrase protects the Wi-Fi profile only. Possession of an unclaimed invitation can bind the slot.
2. The offline installer copies just the chosen invitation to the encrypted root and generates a separate device key. The laptop generates its own SSH host key. Firmware identification helps the person choosing a slot. It supplies no hardware attestation.
3. On first unlock, systemd provides the device identity, invitation and public host key to an unprivileged client. It uses the pinned Ed25519 gateway host key and a temporary, private SSH identity in its runtime directory. It offers its permanent identity first so it can retry after a lost acknowledgement.
4. Over the SSH stream Tuntun verifies a fresh challenge, the invitation proof covering this slot, tenant, device key and SSH host key, and possession of the device key. Only the declared pairing can be accepted. The original invitation expires seven days after issue on the gateway clock. A retry with fresh proof for the identical accepted binding can still succeed. A different device cannot take over.
5. The gateway serialises claims and issuance under an account directory lock. It stages, flushes and atomically renames `/var/lib/tuntun-rack/HOST/.ssh/authorized_keys` and syncs the directory before acknowledging. The file contains the versioned public record and exactly one matching forced-command key. This changes the accepted SSH key from the invitation to the bound device in one publication. Unknown versions, a different slot or a mismatched key stop the operation.
6. After confirmation the laptop removes its local ticket. A failed claim leaves it for retry. The device opens its long-lived Tuntun session through the same SSH account. A live worker owns the lock for the private `route.sock` and serves multiplexed SSH connections. A second connection cannot displace a healthy owner. The laptop can reconnect without the USB.

## Deployments, DNS and recovery

Preserve the SSH listener, shared server processes, existing account names, homes, host keys, policy version, wire protocol and route socket contract across both sides of a rollout. The `/etc/tuntun-rack` link selects the worker executable for the next login. Running workers continue with the policy they accepted. Do not restart them to add an account. Check established connections and new logins during a test activation. Roll back only to an explicitly verified compatible generation that retains all active accounts. A reboot, revoked access, lost connectivity or loss of the sole gateway can interrupt remote sessions.

The optional `tuntun-rack-dns.service` runs only on explicit request. It asks the provider for each exact `ssh.HOST.DOMAIN` A record, keeps a single matching answer and creates a missing one with TTL 300. Conflicting answers fail for that name. Review other record types, delegations and ownership before publication. A failed batch can have created some records. Check provider state before retrying. Neither deployment nor rollback deletes DNS.

- **Lost or expired media before enrolment.** Use the operator configuration for only the affected unclaimed slot with `--renew`. If a stranger may have claimed the slot, verify its state before proceeding.
- **Failed or uncertain first contact.** Preserve the laptop’s device key and ticket. Retry with that same identity. Check the clock, connectivity, account policy and journal. Do not erase a binding as a troubleshooting shortcut.
- **Reinstallation or retirement.** Verify ownership, retire the old device, disable that slot and confirm no worker or live route remains. Removing a key alone cannot terminate a running worker. Explicitly authorise any required disconnection. Keep the public record as a tombstone until the owner approves reassignment. Archive only the retired account’s record while the account is disabled. Then reintroduce that slot and issue a fresh invitation. Review any obsolete DNS separately.
- **Backup and recovery.** Protect the account state and gateway host keys. A stale backup can revive a pending invitation or lose an active binding. Reconcile all claims with their owners before accepting restored state. Preserve per-account isolation and ownership. The legacy shared server’s JSON files are a different storage format.

## Checks and references

Run `cargo test --locked --workspace` and `cargo clippy --locked --workspace --all-targets -- -D warnings` in the development environment. Repeat the live-session rehearsal at <https://github.com/cognivore/octofleet/blob/main/docs/lab.md>. The forced-command and verification contracts are documented at <https://man.openbsd.org/sshd.8> and <https://man.openbsd.org/ssh_config.5>. Credential loading is covered at <https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html>.
