# SSH enrollment for a laptop rack

_AI-generated text by GPT-6. Reasoning effort was unavailable from the harness._

Use the NixOS module in this branch together with Octofleet and the rack subflake in Permanent Vacation. The base `tuntun-aws` configuration has no rack assignments. Deploying that base alone removes rack access. The operator and hardware slots live in the extended configuration.

- <https://github.com/cognivore/octofleet>
- <https://github.com/cognivore/permanent-vacation/tree/rack/octofleet/fleet/rack>

## What grants access

An administrator declares a tenant with `enrollmentSlot` in `services.tuntun-server.tenants`. The slot is unique across the rack. Leave `passwordHashFile` and `moshPorts` unset and `authorizedKeys` empty on these tenants. Keep existing desktop tenants on their own policy. Set `ssh.rackOperatorKey` to a bare Ed25519 public key distinct from any legacy bastion key.

The gateway reconciles one wildcard A record per declared tenant, even while a laptop is offline. A wildcard resolves many names. A rack tenant publishes only SSH. The gateway checks each provider lookup separately, skips ambiguous or failed observations, reports incomplete writes, and does not delete records. Removing a tenant requires a separate review of its DNS entry.

A trusted operator runs the USB writer after checking the disk. The writer uses pinned admin SSH to run the gateway's `invite` command as the Tuntun service user. The process refuses terminal output. Its stdout is a private binary pipe carrying `OCTOFLEET-V1 HOST SLOT`, LF, and 32 bytes of random signing-key material. Never run it through a terminal, logging wrapper, shell variable or a file in the checkout. Reissuing a pending invitation invalidates the earlier copy immediately. An active enrollment blocks issuance.

Treat a paired USB as a bearer credential until all its grants are spent or expired. The first holder to claim a slot can bind it. The slot name identifies the intended machine by policy, without proving a laptop's physical identity. The seven-day period starts at issuance on the gateway clock. Use single-slot writes to replace just one pending invitation.

## First contact and recovery

1. Octofleet copies one invitation to the encrypted root. It generates a separate random 32-byte device key there. OpenSSH generates the host key on the installed machine.
2. Systemd supplies the root-owned credential directory under the name `node` and the public hybrid host key under `host`. Directory entries arrive as `node_device` and, during enrollment, `node_ticket`. The node has no admin or DNS credential. See <https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html>.
3. An unprivileged `tuntun node --enroll SLOT` connects to the configured certificate-pinned TLS endpoint. A normal Tuntun challenge precedes the opt-in `EnrollV1` frame. The invitation signature covers the fresh nonce, tenant, slot, permanent tunnel key and SSH host key. The gateway also verifies possession of the permanent key. These are standard Ed25519 signatures. The invitation itself stays off the tunnel.
4. The gateway serializes claims and issuance under the same local file lock, flushes the staged public record, renames it and syncs the containing directory before confirming. The state directory must be private, local, persistent and writable by the service user. The server requires Rust 1.89 or newer for `File::try_lock`. See <https://doc.rust-lang.org/std/fs/struct.File.html>.
5. Only a successful pre-start allows the fixed root cleanup command to remove the invitation. The normal `tuntun node` reconnects using its permanent key. If the reply is lost, an identical binding with fresh proof can retry even after expiry. A different device or SSH key cannot replace it. Offline starts retry under systemd. Later disconnects use the normal client backoff.
6. The operator's SSH key on the bastion invokes a forced command. `pin HOST` returns one enrolled public host key. `connect HOST` opens its registered SSH stream. No general shell or arbitrary command is accepted there. The inner OpenSSH connection verifies the pin and still needs the laptop's own authorized login key. The gateway is trusted for the pin. Compare with the console fingerprint when commissioning. See <https://man.openbsd.org/ssh_config.5> and <https://man.openbsd.org/sshd.8>.

## Operating boundaries

The private state files `enrollment-HOST.json` hold public records, including the invitation verification key. Back up this directory with the existing gateway TLS material under restricted access. A stale backup can undo a claim or revive an old invitation. Quarantine questionable state and reconcile owners before restoring service. Missing and unknown record versions never enable login. Do not remove a binding to work around a login problem.

For planned retirement, remove the relevant slot from the active gateway policy, switch through a maintenance window and verify its routes are gone. Keep the public record as a tombstone. For a deliberate reinstall with the same name, verify the old laptop has been retired and its local identity cannot reconnect. Have an administrator archive only that tenant's record outside the state directory while the slot remains disabled. Reintroduce the slot and issue a fresh invitation. Changing a normal workload or rebooting requires none of these steps.

Deploy the gateway first. Legacy authentication and frame ordinals are preserved. An old gateway cannot accept a new claim. Rolling the gateway back disables the new flow and retains enrollment files for reactivation. The old gateway will continue to serve its configured tenants. Wildcard DNS entries may outlive rollback. Use the admin SSH path independently of the laptop tunnels for all gateway changes.

## Checks

Run `cargo test --locked --workspace` and `cargo clippy --locked --workspace --all-targets -- -D warnings` in the flake's development shell. `tuntun --dry-run node --enroll m15` previews the action without credentials or network. The tests cover authorization scope, stale invitations, concurrent claims, errors around publication, offline routes, legacy forwarding and the DNS provider boundary. See the Octofleet validation notes for the two-architecture boot test.
