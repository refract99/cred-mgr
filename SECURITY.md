# Security policy

cred-mgr holds credentials, so security reports are welcome and taken seriously.

## Status

cred-mgr is pre-1.0 and has had **no independent security review**. Stage 3, which
adds per-holder Unix users, egress rules, process protections and startup checks
that refuse to run instead of warning, is not built yet. Until it is, a process that
runs as the same Unix user as an agent can use that agent's holder key.

## Supported versions

Only the latest commit on `main` gets fixes.

## Reporting a vulnerability

Report it privately through GitHub's
[private vulnerability reporting](https://github.com/refract99/cred-mgr/security/advisories/new).
Do not open a public issue or pull request for a vulnerability.

Please include:
- the affected component (vault, CLI, agent, protocol or crypto) and the commit;
- steps to reproduce, or a proof of concept;
- what an attacker gains.

Don't include real credentials. Use fixture values.

You should get an acknowledgement within a week. A fix and an advisory follow once the
issue is confirmed, and you are credited unless you ask not to be.

## Scope

In scope:
- the vault's store encryption, key providers and snapshots;
- authentication: enrollment, RFC 7523 assertions, DPoP, access tokens and WebAuthn;
- authorization: grants and the admin API;
- the audit chain;
- the agent's handling of holder keys and delivered values;
- the TLS CA;
- any path by which a credential value reaches a log, an error, a notification or a
  metric.

Out of scope:
- attacks that need root, or the same Unix user as the vault or agent, on the host it
  runs on (that is stage 3);
- denial of service on a listener deliberately exposed beyond a private network;
- findings in dependencies with no path to exploit them in cred-mgr.
