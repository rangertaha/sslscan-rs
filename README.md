# sslscan-rs

[![Build](https://github.com/rangertaha/sslscan-rs/actions/workflows/release.yml/badge.svg)](https://github.com/rangertaha/sslscan-rs/actions/workflows/release.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://rangertaha.github.io/sslscan-rs/coverage.json)](https://rangertaha.github.io/sslscan-rs/)
[![Release](https://img.shields.io/github/v/release/rangertaha/sslscan-rs)](https://github.com/rangertaha/sslscan-rs/releases/latest)
[![crates.io](https://img.shields.io/crates/v/sslscan-rs.svg)](https://crates.io/crates/sslscan-rs)
[![Docs](https://img.shields.io/badge/docs-site-blue.svg)](https://rangertaha.github.io/sslscan-rs/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org)
[![Dependencies](https://deps.rs/repo/github/rangertaha/sslscan-rs/status.svg)](https://deps.rs/repo/github/rangertaha/sslscan-rs)
[![Downloads](https://img.shields.io/github/downloads/rangertaha/sslscan-rs/total)](https://github.com/rangertaha/sslscan-rs/releases)
[![Stars](https://img.shields.io/github/stars/rangertaha/sslscan-rs)](https://github.com/rangertaha/sslscan-rs/stargazers)

A Rust rewrite of sslscan. It checks how a TLS server is set up: which SSL
and TLS versions it accepts, every cipher suite for each version in the
order the server picks them, the key exchange groups and signature
algorithms, TLS Fallback SCSV, secure renegotiation, compression and
Heartbleed, and the certificate. It takes sslscan's options and prints
sslscan's output, so `sslscan-rs 127.0.0.1:8443` reads like
`sslscan 127.0.0.1:8443` (see [Compared with sslscan](#compared-with-sslscan)).

TLS libraries, rustls included, refuse SSLv3, TLS 1.0 and weak cipher
suites, so sslscan-rs builds its own ClientHello messages and reads the
server's answer up to ServerHelloDone. It never finishes a handshake and
sends no application data.

* SSLv2, SSLv3, TLS 1.0, 1.1, 1.2 and 1.3
* 254 cipher suites with OpenSSL and IANA names, including export, NULL, anonymous, RC4 and DES suites
* Cipher enumeration like sslscan: the accepted suite is removed and the hello sent again until the server refuses
* TLS 1.3 groups (including X25519MLKEM768 and the ffdhe groups) and TLS 1.2 ECDHE curves, with the DHE and ECDHE key sizes per suite
* Signature algorithms for TLS 1.2 and 1.3 with `--show-sigs`
* Certificate subject, issuer, alternative names, validity, key type and size, signature algorithm, self-signed and expired flags (x509-parser)
* STARTTLS for SMTP, IMAP, POP3 and FTP
* sslscan's colours, its XML (`--xml`) and JSON (`--json`)

![sslscan-rs scanning a local openssl s_server](docs/images/sslscan-rs.png)

It is meant for checking the TLS setup of servers you run or are allowed
to test. A full scan opens several hundred connections to the server; use
`--sleep` to space them out.

## Requirements

* Linux (the release packages hold a static binary); it builds wherever Rust and ring build
* [Rust](https://www.rust-lang.org/tools/install) 1.88 or newer (edition 2024) to build it
* For the tests and the comparison: `openssl`, `sslscan` and Python 3 (optional; the tests that need them are skipped without them)

## Installation

Download the `.deb`, `.rpm` or tarball for x86_64 or aarch64 from the
[Releases](https://github.com/rangertaha/sslscan-rs/releases) page. All of them
hold a static binary, so they install on any distribution release.

```bash
sudo dpkg -i sslscan-rs_0.1.0-1_amd64.deb      # or _arm64.deb
# or
sudo rpm -i sslscan-rs-0.1.0-1.x86_64.rpm      # or .aarch64.rpm
```

From crates.io:

```bash
cargo install sslscan-rs
```

From source:

```bash
git clone https://github.com/rangertaha/sslscan-rs
cd sslscan-rs
cargo build --release
```

## Usage

```
sslscan-rs [OPTIONS] [HOST[:PORT]]...
```

A target is `host`, `host:port`, `[IPv6]` or `[IPv6]:port`. The port is
443, or the protocol's port with a `--starttls-*` option.

The server in the screenshot is `openssl s_server` on 127.0.0.1 with TLS
1.2 and 1.3, four TLS 1.2 suites and three groups:

```
$ openssl s_server -accept 127.0.0.1:8443 -cert cert.pem -key key.pem -www -quiet \
    -no_tls1 -no_tls1_1 -groups X25519:P-256:P-384 \
    -cipher ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA &
```

Only TLS 1.2, with IANA names and the signature algorithms:

```
$ sslscan-rs --no-colour --tls12 --show-sigs --iana-names --no-check-certificate \
    --no-fallback --no-renegotiation --no-compression --no-heartbleed 127.0.0.1:8443
Version: 0.1.0
sslscan-rs: raw handshakes, rustls 0.23

Connected to 127.0.0.1

Testing SSL server 127.0.0.1 on port 8443 using SNI name 127.0.0.1

  SSL/TLS Protocols:
TLSv1.2   enabled

  Supported Server Cipher(s):
Preferred TLSv1.2  256 bits  TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384         Curve 25519 DHE 253
Accepted  TLSv1.2  256 bits  TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256   Curve 25519 DHE 253
Accepted  TLSv1.2  128 bits  TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256         Curve 25519 DHE 253
Accepted  TLSv1.2  256 bits  TLS_RSA_WITH_AES_256_CBC_SHA

  Server Key Exchange Group(s):
TLSv1.2  128 bits  secp256r1 (NIST P-256)
TLSv1.2  192 bits  secp384r1 (NIST P-384)
TLSv1.2  128 bits  x25519

  Server Signature Algorithm(s):
TLSv1.2  rsa_pkcs1_sha1
TLSv1.2  rsa_pkcs1_sha224
TLSv1.2  rsa_pkcs1_sha256
TLSv1.2  rsa_pkcs1_sha384
TLSv1.2  rsa_pkcs1_sha512
TLSv1.2  rsa_pss_rsae_sha256
TLSv1.2  rsa_pss_rsae_sha384
TLSv1.2  rsa_pss_rsae_sha512
```

sslscan's XML, here for TLS 1.3 only (`-` is standard output, which then
gets no text output):

```
$ sslscan-rs --xml=- --tls13 --no-groups --no-heartbleed 127.0.0.1:8443
<?xml version="1.0" encoding="UTF-8"?>
<document title="SSLScan Results" version="0.1.0" web="https://github.com/rangertaha/sslscan-rs">
 <ssltest host="127.0.0.1" sniname="127.0.0.1" port="8443">
  <protocol type="tls" version="1.3" enabled="1" />
  <fallback supported="1" />
  <renegotiation supported="1" secure="1" />
  <compression supported="0" />
  <cipher status="preferred" sslversion="TLSv1.3" bits="128" cipher="TLS_AES_128_GCM_SHA256" id="0x1301" strength="strong" curve="25519" ecdhebits="253" />
  <cipher status="accepted" sslversion="TLSv1.3" bits="256" cipher="TLS_AES_256_GCM_SHA384" id="0x1302" strength="strong" curve="25519" ecdhebits="253" />
  <cipher status="accepted" sslversion="TLSv1.3" bits="256" cipher="TLS_CHACHA20_POLY1305_SHA256" id="0x1303" strength="strong" curve="25519" ecdhebits="253" />
 <certificates>
  <certificate type="short">
   <signature-algorithm>sha256WithRSAEncryption</signature-algorithm>
   <pk error="false" type="RSA" bits="2048" />
   <subject><![CDATA[localhost]]></subject>
   <altnames><![CDATA[DNS:localhost, IP Address:127.0.0.1]]></altnames>
   <issuer><![CDATA[localhost]]></issuer>
   <self-signed>true</self-signed>
   <not-valid-before>Dec 15 15:06:56 2026 GMT</not-valid-before>
   <not-yet-valid>false</not-yet-valid>
   <not-valid-after>Dec 15 15:06:56 2027 GMT</not-valid-after>
   <expired>false</expired>
  </certificate>
 </certificates>
 </ssltest>
</document>
```

`--json=FILE` writes the same results as JSON, one object per target:

```
$ sslscan-rs --json=- --tls13 --no-groups --no-heartbleed --no-check-certificate 127.0.0.1:8443
{
  "version": "0.1.0",
  "targets": [
    {
      "host": "127.0.0.1",
      "port": 8443,
      "sni": "127.0.0.1",
      "ip": "127.0.0.1",
      "protocols": [
        {
          "version": "TLSv1.3",
          "enabled": true
        }
      ],
      "fallback_scsv": true,
      "renegotiation": {
        "supported": true,
        "secure": true
      },
      "compression": false,
      "ciphers": [
        {
          "status": "preferred",
          "version": "TLSv1.3",
          "bits": 128,
          "name": "TLS_AES_128_GCM_SHA256",
          "iana": "TLS_AES_128_GCM_SHA256",
          "id": "0x1301",
          "strength": "strong",
          "curve": "25519",
          "ecdhe_bits": 253
        },
...
```

A mail server with STARTTLS, and a list of targets:

```
$ sslscan-rs --starttls-smtp mail.example.org
$ sslscan-rs --targets=hosts.txt --sleep=100 --xml=scan.xml
```

A target that cannot be reached is reported on standard error, and the
scan goes on with the next one:

```
$ sslscan-rs --no-colour 127.0.0.1:1
Version: 0.1.0
sslscan-rs: raw handshakes, rustls 0.23

ERROR: Could not open a connection to host 127.0.0.1 (127.0.0.1) on port 1 (connect: Connection refused).
```

Options:

| Option | Meaning |
|---|---|
| `--targets=FILE` | Hosts to scan, one `host[:port]` per line (`#` starts a comment) |
| `--sni-name=NAME` | Host name for SNI (default: the host; IP addresses are not sent) |
| `-4`, `--ipv4`, `-6`, `--ipv6` | Only use IPv4 or IPv6 addresses |
| `--show-certificate`, `--show-certificates` | Print the full certificate, or every certificate in the chain |
| `--no-check-certificate` | Skip the certificate |
| `--ssl2`, `--ssl3`, `--tls10`, `--tls11`, `--tls12`, `--tls13`, `--tlsall` | Only test these versions (they can be combined) |
| `--show-cipher-ids`, `--iana-names` | Show cipher suite ids, use IANA names |
| `--no-cipher-details` | Leave out the curve and DHE key size of each suite |
| `--no-ciphersuites`, `--no-compression`, `--no-fallback`, `--no-groups`, `--no-heartbleed`, `--no-renegotiation` | Skip a check |
| `--show-sigs` | List the signature algorithms |
| `--starttls-smtp`, `--starttls-imap`, `--starttls-pop3`, `--starttls-ftp` | Run STARTTLS before each handshake |
| `--no-colour`, `--no-color` | No colours (also when `NO_COLOR` is set) |
| `--sleep=MSEC` | Pause between connections |
| `--timeout=SEC`, `--connect-timeout=SEC` | Read and connect timeouts (default 3 and 75) |
| `--xml=FILE`, `--json=FILE` | Write XML or JSON (`-` for standard output) |
| `--verbose` | Print each check to standard error as it runs |
| `-h`, `--help`, `-V`, `--version` | Help and version |

How the checks work:

* A version is enabled when the server answers a hello for it with a ServerHello for the same version.
* Cipher suites are found as sslscan finds them: the hello offers every suite for the version, the suite the server picks is removed, and the hello is sent again until the server refuses. The first suite is marked Preferred, and the order is the server's own when it enforces one.
* TLS 1.3 groups: one hello per group with no key share; the server names the group in a HelloRetryRequest when it supports it. TLS 1.2 curves: one hello per curve with the ECDHE suites, checked against the curve in the ServerKeyExchange.
* TLS Fallback SCSV: a hello for the version below the highest one the server supports, with TLS_FALLBACK_SCSV. A server that supports it refuses.
* Renegotiation: whether the server answers with the renegotiation_info extension (RFC 5746) in the highest version up to TLS 1.2.
* Compression: whether the server picks DEFLATE when it is offered.
* Heartbleed: after the server's first flight, one heartbeat request that claims 16 bytes of payload and carries none. Only the type of the answer is looked at; a heartbeat response means the server read past the request. The content is dropped unread.

The exit status is 0 when the scans ran, also when a target could not be
reached (as in sslscan), 1 when the targets file or an output file cannot
be opened, and 2 for a bad command line.

## Compared with sslscan

`scripts/compare.sh` starts `openssl s_server` on 127.0.0.1 and ::1 with
different versions, suites, groups and certificates (RSA 1024 to 4096 bit,
ECDSA, SHA-1 signed, expired), runs sslscan 2.1.5 (OpenSSL 3.6.1) and
sslscan-rs with the same options, and compares standard output and
standard error after removing the program banner and the XML `<document>`
line. STARTTLS cases go through a small front end on 127.0.0.1 that speaks
SMTP, IMAP, POP3 or FTP and then relays to an s_server.

On the last run 9 of 25 cases were identical, among them TLS 1.3 only
servers, a TLS 1.0 server with a 1024-bit SHA-1 certificate and DHE 1024,
expired certificates, `--tls12 --no-cipher-details`, XML output and a
closed port. The other 16 differ in these ways only:

| Difference | Cases | Why |
|---|---|---|
| sslscan-rs lists X25519MLKEM768 | 5 | sslscan 2.1.5 does not test the post-quantum groups that OpenSSL 3.5 and newer enable by default |
| Renegotiation on servers without TLS 1.0 | 9 | sslscan runs this check over TLS 1.0 only and reports "not supported" when TLS 1.0 is off; sslscan-rs reads renegotiation_info in the highest version up to TLS 1.2 |
| TLS 1.2 signature algorithms of an ECDSA server | 1 | sslscan lists none; sslscan-rs reads the scheme in the ServerKeyExchange |
| TLS 1.2 curves when the ECDHE suites are CBC only | 1 | sslscan lists none; sslscan-rs offers every ECDHE suite |
| `--show-certificate` | 1 | sslscan prints `Public Key Algorithm: NULL` and `Verify m:` |

`make compare` runs the script and the ignored test `tests/compare.rs`,
which checks six cases against three servers (TLS 1.3 only, TLS 1.0 with a 1024-bit SHA-1 certificate, an expired certificate) where the output is identical.

| sslscan | sslscan-rs |
|---|---|
| Handshakes through OpenSSL, raw hellos for what OpenSSL lacks | Raw hellos for every check; rustls only fetches the certificate chain (raw hellos when rustls cannot connect) |
| Version banner with the OpenSSL version | Version banner without it |
| `--show-certificate` verifies the chain against the system CAs | Prints self-signed, expired or "chain not verified" |
| Exit status 0, also for an XML file it cannot write | 1 for files it cannot open, 2 for a bad command line |
| `--ocsp`, `--pk`, `--certs`, `--show-client-cas`, `--show-ciphers`, `--show-times`, `--bugs`, `--rdp`, STARTTLS for XMPP, LDAP, IRC, MySQL and PostgreSQL | Not supported yet |

Other differences:

* With `--tls10` and the other version options sslscan-rs still finds the server's highest version for the fallback check, so the result does not depend on which versions are listed.
* sslscan-rs answers a TLS 1.3 HelloRetryRequest for x25519, x448, P-256, P-384 and the ffdhe groups. A server that only takes P-521 shows its suites without the curve.
* An IP address given as the target is shown as the SNI name, as sslscan does, but not sent in the SNI extension.

## Documentation

The docs site at https://rangertaha.github.io/sslscan-rs/ is published by the
Pages workflow when a release is tagged. `sslscan-rs -h` and the man page
in the packages list every option. See also
[CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and the
[CHANGELOG](CHANGELOG.md).

## TODO

* STARTTLS for XMPP (and `--xmpp-server`), LDAP, IRC, MySQL and PostgreSQL, and the RDP preamble (`--rdp`)
* OCSP stapling (`--ocsp`) and session ticket checks
* Client certificates (`--pk`, `--pkpass`, `--certs`) and `--show-client-cas`
* Chain verification against the system CAs for `--show-certificate`
* A real client-initiated renegotiation attempt, to tell insecure renegotiation from no renegotiation
* `--show-ciphers`, `--show-times` and `--bugs`
* The rest of the IANA registry: Kerberos, GOST 2012, ARIA CBC and the ECCPWD suites
* TLS 1.3 key shares for P-521 and the brainpool groups
