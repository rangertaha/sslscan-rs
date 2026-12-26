# Changelog

All notable changes to this project are kept here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-15

### Added

- sslscan's command line, `sslscan-rs [options] [host[:port]]...`, with
  `--targets`, `--sni-name`, `--ipv4`, `--ipv6`, the version options
  `--ssl2` to `--tls13` and `--tlsall`, the `--no-*` options that skip a
  check, `--show-certificate(s)`, `--show-cipher-ids`, `--iana-names`,
  `--show-sigs`, `--sleep`, `--timeout`, `--connect-timeout` and
  `--no-colour`.
- Raw ClientHello messages for SSLv2, SSLv3 and TLS 1.0 to 1.3, so weak
  versions and suites are found although rustls refuses them.
- Checks for the protocol versions, every cipher suite per version in the
  server's order (254 suites with OpenSSL and IANA names), the TLS 1.3 and
  TLS 1.2 key exchange groups, signature algorithms, TLS Fallback SCSV,
  secure renegotiation, compression and Heartbleed.
- The certificate summary and `--show-certificate` output, read with
  x509-parser: subject, issuer, alternative names, validity, key type and
  size, signature algorithm, self-signed and expired.
- STARTTLS for SMTP, IMAP, POP3 and FTP.
- sslscan's text output and colours, its XML (`--xml`) and JSON
  (`--json`).
- .deb, .rpm and tarballs for x86_64 and aarch64, all with a static musl
  binary, a man page and bash, zsh and fish completions.
- Unit tests for the hello encoding, the parsers, the cipher tables and the
  output, scans of local openssl s_server and rustls servers, and a
  side-by-side comparison with sslscan.

[Unreleased]: https://github.com/rangertaha/sslscan-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/rangertaha/sslscan-rs/releases/tag/v0.1.0
