# Contributing

Thanks for taking a look. Bug reports and small focused pull requests are welcome.

## Build and test

```bash
make              # list the targets
make build        # cargo build --release
make check        # fmt-check, clippy and the tests, as CI runs them
make e2e          # scans of local test servers on 127.0.0.1 and ::1
make compare      # side-by-side comparison with the installed sslscan
make cov          # line coverage (needs cargo-llvm-cov)
```

You can also run the tools directly:

```bash
cargo test
cargo run -- --no-colour 127.0.0.1:8443
```

The hello encoding, the parsers, the cipher tables and the output have
unit tests with fixture bytes. The tests in `tests/scan.rs` scan rustls
servers, scripted servers and `openssl s_server` instances that they start
on 127.0.0.1 and ::1 with port 0, and they stop every process they start.
Certificates are made in the test with rcgen or openssl in a temporary
directory. The openssl tests are skipped when `openssl` is not installed.
The comparison needs sslscan, openssl and Python 3; its test is
`#[ignore]`d.

Only scan servers you run or are allowed to test. When you start a test
server by hand, bind it to a loopback address, for example
`openssl s_server -accept 127.0.0.1:8443 ...`.

## Code style

Run these before opening a pull request:

```bash
make fmt
make lint
```

Keep pull requests small and focused on one change. Update CHANGELOG.md when the
change is user-facing.

## Clean-room rule

This is a clean-room reimplementation. Do not copy or translate code from
sslscan. Work from the sslscan man page, the TLS RFCs and black-box
comparison: the comparison script runs both programs against the same
local servers and compares what comes out; it never reads sslscan's source.

## Releases

1. Bump `version` in `Cargo.toml` and add a section to `CHANGELOG.md`.
2. Commit.
3. Tag `vX.Y.Z` (matching the Cargo.toml version) and push the tag.
4. Start the release: `gh workflow run release.yml --ref vX.Y.Z`

The release workflow builds the `.deb`, `.rpm` and a
static tarball and attaches them to a GitHub Release.

## Code of conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
