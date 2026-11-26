# cred-mgr

A self-hosted credential vault for the agents and services on your own machines.

Each agent or service proves who it is and receives only the credentials granted to
it. Every credential has one source of truth, so rotating one is a single action that
reaches every holder and checks they still work.

> **Status: pre-1.0, unaudited.** Stage 1 (vault, CLI, web UI and agent) is built and
> tested, but the code has had no independent security review, and the host hardening
> stage is not built yet. Don't use it to protect anything you can't afford to lose.
> See [SECURITY.md](SECURITY.md).

## What it does

- **One encrypted store.** The vault is the only process that keeps secrets. Values are
  encrypted with XChaCha20-Poly1305 under a data key. That data key is wrapped once
  for each key provider (TPM, a key file, or a passphrase), plus a recovery-passphrase
  slot.
- **Holders with their own identity.** Each consumer (an agent profile, a service) enrolls with
  a one-time code and a key of its own. An admin confirms its fingerprint. After that it
  authenticates with RFC 7523 assertions and receives DPoP-bound access tokens.
- **Grants and delivery modes.** A grant gives one holder one credential, delivered by:
  - `render`: the agent writes the holder's `.env` file (mode 0600) and runs its reload
    command;
  - `exec`: the agent starts a command with the values in its environment and writes
    nothing to disk.
- **Rotation.** A new value goes out to every holder of that credential. Each holder
  acknowledges it, reloads and runs its health check, and the vault shows each holder's
  rotation status.
- **Import and drift.** `import-env` brings existing `.env` files in, classifying each key
  as a secret or a setting and recording where it came from. `drift` finds unmanaged
  copies.
- **Audit.** Every action is in a hash-chained log with signed checkpoints. Each entry
  names the human principal and the calling device or holder.
- **Admin.** The admin CLI signs requests with a YubiKey (PIV) or a key file. The web UI
  uses passkeys (WebAuthn).
- **Operations:**
  - its own name-constrained TLS CA;
  - ntfy or webhook notifications that carry no credential values;
  - scheduled and pre-migration snapshots, restorable with only the recovery passphrase;
  - protocol version negotiation between clients and the vault;
  - `/healthz` and OpenMetrics `/metrics` endpoints on the vault and the agent.

## Components

| Binary | Crate | Role |
|---|---|---|
| `cred-mgr-vault` | `crates/vault` | Store, key providers, principals, grants, audit, rotation, snapshots, agent API, admin API and web UI |
| `cred-mgr` | `crates/cli` | Admin CLI. It talks to the admin API only. |
| `cred-mgr-agent` | `crates/agent` | Runs on each consumer host: enroll, render, exec, import, drift, watch |
| (library) | `crates/protocol` | Wire types, IDs, claims, RFC 7523 and DPoP, version negotiation |
| (library) | `crates/crypto` | Thin wrappers over established RustCrypto crates. It has no primitives of its own. |

```
cli ──admin API──►┐                                  ┌──► ntfy / webhook
web UI ─WebAuthn─►│ vault: store, principals, grants,
                  │        rotation, audit, snapshots, keys, tls
agent ─agent API─►┘                                  └──► snapshot files
```

All traffic between components uses TLS. The admin listener is meant for a private
network: a tailnet, or a LAN reached from outside only over a VPN. Never put it on a
public interface.

## Platforms

Linux with systemd. Agent hosts need systemd 256 or newer, because the agent seals its
keys with `systemd-creds --user`. The vault runs as a systemd service or in Kubernetes
(manifests for k3s are in `deploy/k8s/`). macOS, Windows and non-systemd Linux are not
supported.

## Build

You need a Rust toolchain at the version in `Cargo.toml` (`rust-version`). The CLI
also needs the PC/SC headers for YubiKey support: `libpcsclite-dev` on Debian or
Ubuntu, `pcsc-lite` on Arch or Fedora.

```sh
cargo build --release --locked
cargo test --workspace
```

The binaries end up in `target/release/`. To build the vault's container image:

```sh
podman build -f deploy/Containerfile -t cred-mgr-vault:latest .
```

## Install

[`deploy/INSTALL.md`](deploy/INSTALL.md) covers each role:
- the vault on a systemd host or on k8s/k3s;
- the admin CLI and a YubiKey;
- browser trust for the vault's CA;
- admin access paths;
- agents on consumer hosts.

[`deploy/README.md`](deploy/README.md) summarises the deployment options.

## Roadmap

1. **Stage 1** (built): the vault, CLI, web UI and agent, with render and exec delivery,
   import, inventory, drift, rotation, notifications and snapshots.
2. **Stage 2:** `cred-mgr-proxy`, an egress proxy on each host that adds credentials to
   outbound requests, so agents can use a credential without reading it.
3. **Stage 3:** hardening, including:
   - per-holder Unix users and egress rules;
   - startup checks that refuse to run instead of warning;
   - attack tests and an external review.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately, as described in
[SECURITY.md](SECURITY.md), not in a public issue.

## License

[MIT](LICENSE)
