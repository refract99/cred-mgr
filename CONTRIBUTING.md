# Contributing

Issues and pull requests are welcome.

## Before you open a pull request

- Run the same checks CI runs:

  ```sh
  cargo fmt --all --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  ```

- Add a test for the behaviour you change, in the closest existing file under
  `crates/<crate>/tests/`.
- Use fixture values in tests. Never put a real credential in a test, an example, an
  issue or a log.
- Code must not write a credential name or value to logs, errors, notifications or
  metrics.
- Settings and addresses belong in `vault.toml` or `agent.toml`, never hard-coded.
- The wire types reject unknown fields, so a change to them must keep the previous
  client version working. A new response field goes out only when the client asks for
  it.

## How changes land

Development happens in a private repository, and this repository is published from it.
A pull request merged here is applied there and comes back in the next published
commit, so its commit may show up under a different hash.

## Security issues

Don't open a public issue. See [SECURITY.md](SECURITY.md).
