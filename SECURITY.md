# Security

## Reporting a vulnerability

Please report security issues privately. Do not open a public issue.

Use GitHub's private vulnerability reporting on this repository: go to the
Security tab and choose "Report a vulnerability". That opens a private advisory
only the maintainer can see.

I will look at the report and reply as soon as I can. Once a fix is out I will
credit you in the advisory if you want.

## What it is for

sslscan-rs is for auditing the TLS setup of servers you run or are allowed
to test. Do not point it at systems you have no permission to test.

A full scan opens several hundred connections, which shows up in the
server's logs and can trip rate limits or intrusion detection. Use
`--sleep` to space the connections out, and the `--no-*` and version
options to run only the checks you need.

The Heartbleed check sends one heartbeat request that claims 16 bytes of
payload and carries none. It only looks at whether a heartbeat response
comes back; the bytes in it are dropped without being read or printed.

The certificate checks report what the server sends. The chain is not
verified against a trust store, so a clean result does not mean a client
would trust the certificate.

## Supported versions

Only the latest release gets fixes.
