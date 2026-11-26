# deploy

Files for the three ways to run the cred-mgr vault. Installing any of them is an
ops step; nothing here is installed, built or applied by the repository.

Every listener address, port and SAN is set in the bootstrap file
(`examples/vault.toml`): `admin_listen = "<admin-listen>"`,
`agent_listen = "<agent-listen>"`, `tls_sans = ["<tls-san>"]`. The example values
are placeholders for the operator to replace.

The admin listener is tailnet-only by default: never a public interface, WAN
port forward, public DNS record or TLS-terminating ingress. The one LAN option
is `k8s-expose/admin-lan-loadbalancer.yaml`, reached from outside only over the
VPN.

## Same host

Copy `systemd/cred-mgr-vault.service` to a systemd system or user unit
directory, copy `examples/vault.toml` to `cred-mgr/vault.toml` under `/etc` (system
unit) or `~/.config` (user unit), edit it, then enable the unit. The unit reads
the config from `%E/cred-mgr/vault.toml`. Agents use
`systemd/cred-mgr-agent@.service` with `examples/agent.toml`, one instance per
holder (`cred-mgr-agent@<holder>.service`).

## Another host

Same as above on the other host: the systemd unit plus an edited copy of
`examples/vault.toml`. Set `<admin-listen>`, `<agent-listen>` and `<tls-san>` to
the addresses that host serves, and point each agent's `vault_url` at it.

## k3s

1. Build the image from `Containerfile` (repository root as the build context).
2. Create ConfigMap `cred-mgr-vault-config` from your own `vault.toml`, using
   `kind = "kek-file"` and `kek_path = "/run/secrets/cred-mgr/kek"`.
3. Create Secret `cred-mgr-vault-kek` holding the key-encryption key under `kek`.
4. Apply `k8s/pvc.yaml`, `k8s/deployment.yaml`, `k8s/service-agent.yaml` and
   `k8s/service-admin.yaml`. Both Services are ClusterIP; ingress is ops' choice
   and must be tailnet-only, or LAN-only for the admin Service.

k3s secrets encryption at rest must be turned on for the `kek-file` key
provider on k3s; without it the key-encryption key sits unencrypted in the cluster
datastore.

Step-by-step install instructions for every role are in `INSTALL.md`.
