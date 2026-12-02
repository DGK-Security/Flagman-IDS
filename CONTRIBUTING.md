# Contributing to Flagman

Thank you for helping. Bug reports, documentation fixes and code are all
welcome. Everyone taking part follows the
[code of conduct](CODE_OF_CONDUCT.md). Security problems go through
[SECURITY.md](SECURITY.md), not public issues.

## Before you start

- For anything larger than a small fix, open an issue first so the change can
  be discussed before you spend time on it.
- Read [docs/reading-order.md](docs/reading-order.md) for a tour of the code,
  and the [design decisions](docs/adr/README.md) for why things are the way
  they are. A change to one of those decisions needs a new ADR.

## Development setup

You need Rust (the version in `core/Cargo.toml`, `rust-version`), Node.js 20.19
or newer, `libpcap-dev`, and `shellcheck` for the scripts.

```bash
cd core
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

```bash
cd ui
npm ci
npm run check
npm test
npm run build
```

```bash
cd deploy/linux
shellcheck install.sh installer-snapshot.sh build-release.sh test/*.sh
bash test/installer-snapshot.sh
./build-release.sh --check
```

`test/acceptance-auto.sh` changes a real installation (it restarts, edits and
uninstalls the service): run it only on a disposable test machine.

## Pull requests

- Keep a pull request to one change, with tests for new behaviour and for
  every bug fixed.
- All the checks above must pass; CI runs them.
- Update the documentation and `CHANGELOG.md` (under `Unreleased`) when the
  behaviour, a setting or a message changes.
- Write messages for operators in plain language, and say what to do next.

## Licence of contributions

Flagman is licensed under the [Apache License 2.0](LICENSE). Unless you say
otherwise, anything you submit for inclusion is licensed under the same terms,
as section 5 of that licence states. Only submit work you have the right to
license this way. New dependencies must have a licence compatible with
Apache-2.0 and must be added to `THIRD_PARTY_NOTICES.md` (regenerate it with
`python3 deploy/linux/third-party-notices.py > THIRD_PARTY_NOTICES.md`).
