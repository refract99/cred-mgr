# Install

Nothing here is run by the repository; these are the steps an operator runs.

## Vault on a systemd host

1. Build: `cargo build --release --locked -p cred-mgr-vault`, then copy
   `target/release/cred-mgr-vault` to `~/.local/bin/`.
2. Copy `deploy/systemd/cred-mgr-vault.service` to `~/.config/systemd/user/`
   and an edited `deploy/examples/vault.toml` to `~/.config/cred-mgr/vault.toml`.
3. First start: run `cred-mgr-vault init --config <path>` once. Keep the
   recovery passphrase offline and note the admin enrollment code it prints.
4. `systemctl --user enable --now cred-mgr-vault`, then
   `loginctl enable-linger <user>` so it runs without a login session.

System-unit variant: copy the unit to `/etc/systemd/system/`, change
`ExecStart` to `/usr/local/bin/cred-mgr-vault`, add `User=` and `Group=` for a
dedicated account, set `WantedBy=multi-user.target`, and keep the config in
`/etc/cred-mgr/`.

- TPM provider (`kind = "tpm"`): the service user needs access to
  `/dev/tpmrm0` (the `tss` group).
- Passphrase provider (`kind = "passphrase"`): the vault starts sealed; run
  `cred-mgr-vault unseal --config <path>` after every start.
- Key-file provider (`kind = "kek-file"`, `kek_path = "<path>"`): the file holds
  the key-encryption key as 32 raw bytes or 44 base64 characters. The old name
  `kind = "k8s-secret"` is still accepted and means the same. The vault warns
  at start when the key file is group/other accessible or not on tmpfs/ramfs,
  and still starts.

## Protecting the key-encryption key at rest

Where the key file's source lives decides how it is protected at rest:

- k3s: turn secrets encryption at rest on (`k3s secrets-encrypt status` shows
  Enabled) and mount Secret `cred-mgr-vault-kek` read-only. The pod's `fsGroup`
  makes Secret files group-readable, so `deploy/k8s/deployment.yaml` has an init
  container copy the key to a memory-backed `emptyDir`, owner-only (mode 0400),
  and the vault reads that copy without a warning.
- systemd: a TPM-sealed systemd credential (`systemd-creds encrypt --with-key=tpm2`),
  loaded with `LoadCredentialEncrypted=`, so the key file appears on tmpfs under
  `$CREDENTIALS_DIRECTORY`.
- Other hosts: keep the key file on an encrypted disk, owner-only (mode 0600).

## Vault on k8s/k3s

1. Check secrets encryption first: `k3s secrets-encrypt status` must show
   Enabled (on other clusters, configure an EncryptionConfiguration).
2. Build and import the image:
   `podman build -f deploy/Containerfile -t cred-mgr-vault:latest .`, then
   `podman save` it to a tar and `sudo k3s ctr images import <tar>`.
   Add `--build-arg CRED_MGR_GIT_SHA=$(git rev-parse --short HEAD)` so
   `cred-mgr-vault --version` names the commit; without it the commit is
   `unknown`. The same variable works for a plain `cargo build`.
3. Create the ConfigMap from your own `vault.toml`:
   `kubectl create configmap cred-mgr-vault-config --from-file=vault.toml=<file>`.
   Listeners on all interfaces on 8443 and 9443, `kind = "kek-file"`,
   `kek_path = "/run/secrets/cred-mgr/kek"`, and `tls_sans` with the Service
   name `cred-mgr-vault-agent.<namespace>.svc` and `<tailnet-hostname>`.
4. Create Secret `cred-mgr-vault-kek` with key `kek` from 32 random bytes,
   base64-encoded. Back it up offline.
5. `kubectl apply -f` `deploy/k8s/pvc.yaml`, `deploy/k8s/service-agent.yaml`
   and `deploy/k8s/service-admin.yaml`, by name.
6. Create the passphrase Secret without leaving it in shell history: `read -rs`
   into a variable, then `printf '%s'` it piped to
   `kubectl create secret generic cred-mgr-vault-init-passphrase --from-file=passphrase=/dev/stdin`.
7. The Deployment crash-loops until init has run. If it is already applied,
   run `kubectl scale deployment cred-mgr-vault --replicas=0` first.
8. `kubectl apply -f deploy/k8s/init-job.yaml`, then
   `kubectl wait --for=condition=complete job/cred-mgr-vault-init`, then
   `kubectl logs job/cred-mgr-vault-init` for the admin code.
9. `kubectl delete job cred-mgr-vault-init` (its pod goes with it) and
   `kubectl delete secret cred-mgr-vault-init-passphrase`.
10. Apply `deploy/k8s/deployment.yaml` (or scale back to 1).
11. Expose the agent Service with a tailnet overlay from `deploy/k8s-expose/`.
    For the admin UI see "Admin access paths".
12. Copy the CA out:
    `kubectl cp <namespace>/<pod>:/var/lib/cred-mgr/ca.pem ./vault-ca.pem`.

Never `kubectl apply -f deploy/k8s/` as a directory: it would include the Job.

## Admin CLI on a laptop

1. Build: `cargo build --release --locked -p cred-mgr`. It needs the PC/SC
   headers (`libpcsclite-dev` or `pcsc-lite`). Keep `pcscd` running for the
   YubiKey.
2. Enroll:
   `cred-mgr enroll --url https://<vault-host>:9443 --ca vault-ca.pem --code <admin-code> --piv --host <laptop-name>`.
   It prints `principal <id>` and `fingerprint <fp>`.
3. On the vault host confirm it:
   `cred-mgr-vault confirm --config <path> --id <id> --fingerprint <fp>`.
   On k8s:
   `kubectl exec -it deploy/cred-mgr-vault -- cred-mgr-vault confirm --config /etc/cred-mgr/vault.toml --id <id> --fingerprint <fp>`.
   Both ask for the recovery passphrase.
4. `cred-mgr system passkey` adds a passkey for the web UI. A passkey is bound
   to the host name in `ui_url`, so a new name needs a new passkey.
5. Spare key: `cred-mgr holders enroll-code admin <name>`, enroll the second
   YubiKey with `--piv`, confirm it with
   `cred-mgr holders principals confirm <id> <fp>`, and store it offline.

## YubiKey PIV first-time setup

1. `ykman piv info` shows the PIN, PUK and management key tries left, and which
   slots hold a key.
2. If PIN tries is 0, three wrong PINs have blocked it. Run
   `ykman piv access unblock-pin` and give the PUK. If PUK tries is also 0, the
   only way out is `ykman piv reset`, which erases every PIV key on the device.
3. Change the PIN and PUK from their factory values (listed in Yubico's
   documentation; never print or store them here):
   `ykman piv access change-pin`, then `ykman piv access change-puk`.
4. `ykman piv access change-management-key --generate --protect` stores a new
   management key protected by the PIN. Press Enter at the prompt to use the
   default management key.
5. Generate the key in slot 9a:
   `ykman piv keys generate --algorithm ECCP256 --pin-policy ONCE --touch-policy CACHED 9a pubkey.pem`.
6. Create the certificate the CLI reads from 9a:
   `ykman piv certificates generate --subject "CN=cred-mgr admin" 9a pubkey.pem`.

## Trusting the vault CA in a browser

Import `vault-ca.pem` as a certificate authority. This is safe because the CA is
name-constrained, so it vouches for the vault names only. Import it again after
`cred-mgr-vault reissue-ca`.

- Firefox: Settings, Certificates, Authorities, Import, then tick "Trust this CA
  to identify websites".
- Chromium:
  `certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n cred-mgr-vault -i vault-ca.pem`.
- System store: `sudo trust anchor --store vault-ca.pem`, or copy it to
  `/usr/local/share/ca-certificates/cred-mgr-vault.crt` and run
  `sudo update-ca-certificates`.

## Admin access paths

`ui_url` must be the exact https address the browser uses: a DNS name, ending in
`/ui`.

```toml
ui_url = "https://vault.example.net/ui"
```

The name goes in `tls_sans`. After any change run `cred-mgr-vault reissue-ca`,
re-copy `ca.pem`, and register passkeys again.

1. On the LAN (recommended on k3s): apply
   `deploy/k8s-expose/admin-lan-loadbalancer.yaml` and point an internal-only DNS
   name on the LAN resolver at its address. There is no public DNS record, and
   the address is never forwarded from the WAN.
2. From outside: connect the VPN first, then use the same name.
3. Fallback: `kubectl port-forward svc/cred-mgr-vault-admin 9443:9443`, kept up
   by a user unit `cred-mgr-vault-tunnel.service` managed with
   `systemctl --user`:

   ```ini
   [Unit]
   Description=cred-mgr vault admin tunnel

   [Service]
   ExecStart=/usr/bin/kubectl -n cred-mgr port-forward svc/cred-mgr-vault-admin 9443:9443
   Restart=always

   [Install]
   WantedBy=default.target
   ```

   Its `ui_url` is `https://<loopback-name>:9443/ui`.

## Agent on a consumer host

1. Copy the binary to `~/.local/bin/`, and
   `deploy/examples/agent.toml` to `~/.config/cred-mgr/agent.toml`: `vault_url`
   with https, `ca_pem`, and one `[[holders]]` per holder.
2. This needs `systemd-creds --user` (systemd 256 or newer; check with
   `systemd-creds --version`), which seals each holder key and cache key.
3. Per holder: run `cred-mgr holders enroll-code holder <holder>` on the
   laptop, then `cred-mgr-agent enroll --holder <holder> --code <code> --host <host-name>`
   here, then confirm with `cred-mgr holders principals confirm`.
4. Render mode (`mode = "render"`):
   `systemctl --user enable --now cred-mgr-agent@<holder>`. The agent writes
   `env_path` (0600) and runs `reload_cmd`.
   To monitor a holder, set `health_listen = "<loopback address>:<port>"` in its
   `[[holders]]` entry (one port per holder; unset means no listener). Its
   `cred-mgr-agent watch` then serves `GET /healthz` (JSON with `last_sync`,
   `stale`, `vault_reachable`; 200, or 503 when stale) and `GET /metrics`
   (OpenMetrics: renders, failed syncs, stale runs, rotation cursor).
5. Exec mode (`mode = "exec"`): no file on disk; the command gets the values in
   its environment. For Claude Code, create a wrapper
   `~/.local/bin/claude-cm`:

   ```sh
   #!/bin/sh
   exec cred-mgr-agent exec --holder <holder> -- claude "$@"
   ```

## Platform support

Stage 1 supports only Linux with systemd (256+ on agent hosts). It does not
support macOS, Windows, BSD or non-systemd Linux, because the agent seals its
holder and cache keys with `systemd-creds --user` and the services ship as
systemd units.
