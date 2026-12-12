# sslscan-rs

A Rust rewrite of sslscan and sslyze. Checks which TLS versions and ciphers a server accepts and reports weak settings.

This is a placeholder. Nothing works yet.

Only use it on networks and systems you own or have permission to test.

## Build

```
cargo build --release
```

## TODO

* Raw ClientHello handshakes for every version and cipher
* Certificate chain checks
* Known weaknesses (renegotiation, compression, heartbleed)
* STARTTLS for SMTP, IMAP, FTP
* JSON output
