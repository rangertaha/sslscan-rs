//! Side by side with the sslscan installed on the system, against
//! `openssl s_server` on 127.0.0.1. Ignored by default, since it needs
//! sslscan and openssl:
//!
//!     cargo test --test compare -- --ignored
//!
//! scripts/compare.sh runs more cases.

mod common;

use std::process::Command;

use common::*;

fn sslscan() -> Option<String> {
    let out = Command::new("sh")
        .args(["-c", "command -v sslscan"])
        .output()
        .ok()?;
    let path = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (!path.is_empty()).then_some(path)
}

/// The output without the program banner and the XML <document> line,
/// which name the program and its version.
fn scan(prog: &str, args: &[&str], target: &str) -> String {
    let out = Command::new(prog).args(args).arg(target).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let text: Vec<&str> = text
        .lines()
        .filter(|l| !l.starts_with("<document "))
        .collect();
    let start = text
        .iter()
        .position(|l| l.contains("Connected to") || l.starts_with("<?xml"))
        .unwrap_or(0);
    text[start..].join("\n")
}

#[test]
#[ignore = "needs sslscan and openssl"]
fn same_output_as_sslscan() {
    let Some(orig) = sslscan() else {
        eprintln!("sslscan not found, skipping");
        return;
    };
    if !have_openssl() {
        eprintln!("openssl not found, skipping");
        return;
    }
    let ours = env!("CARGO_BIN_EXE_sslscan-rs");
    let dir = TempDir::new("compare");
    let (rsa_c, rsa_k) = openssl_rsa_cert(&dir.0, "localhost", 2048, &["-days", "30"]);
    let (weak_c, weak_k) = openssl_rsa_cert(&dir.0, "weak.test", 1024, &["-sha1", "-days", "30"]);
    let old = TestCert::new("expired.test", Some((2020, 2021)));
    let (old_c, old_k) = old.write(&dir.0, "old");
    let servers = [
        OpenSslServer::start(
            "127.0.0.1",
            &rsa_c,
            &rsa_k,
            &[
                "-tls1_3",
                "-ciphersuites",
                "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256",
                "-groups",
                "P-384:X25519",
            ],
        ),
        OpenSslServer::start(
            "127.0.0.1",
            &weak_c,
            &weak_k,
            &["-tls1", "-cipher", "ALL:@SECLEVEL=0"],
        ),
        OpenSslServer::start("127.0.0.1", &old_c, &old_k, &[]),
    ];
    let cases: &[(usize, &[&str])] = &[
        (0, &[]),
        (0, &["--no-colour", "--show-sigs", "--xml=-"]),
        (1, &[]),
        (1, &["--no-colour", "--iana-names", "--show-cipher-ids"]),
        (2, &["--no-colour", "--no-ciphersuites", "--no-groups"]),
        (2, &["--tls12", "--no-cipher-details"]),
    ];
    for (i, args) in cases {
        let target = servers[*i].target();
        assert_eq!(
            scan(ours, args, &target),
            scan(&orig, args, &target),
            "server {i} {args:?}"
        );
    }
}
