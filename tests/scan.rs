//! Scans of local servers: rustls, a scripted legacy server and, when
//! openssl is installed, `openssl s_server` with chosen protocols, suites,
//! groups and certificates. Every server listens on 127.0.0.1 or ::1 and
//! is stopped at the end of its test.

mod common;

use std::process::Command;
use std::time::Duration;

use common::*;
use sslscan_rs::report::Report;
use sslscan_rs::scan::{Fallback, Renegotiation};
use sslscan_rs::tls::KxParams;
use sslscan_rs::{Options, Version, scan_target};

fn opts() -> Options {
    Options {
        timeout: Duration::from_secs(2),
        connect_timeout: Duration::from_secs(2),
        ..Options::default()
    }
}

fn scan(target: &str, o: &Options) -> Report {
    scan_target(target, o, &mut |_, _| {})
}

fn enabled(r: &Report) -> Vec<Version> {
    r.enabled()
}

fn suites(r: &Report, v: Version) -> Vec<u32> {
    r.ciphers
        .iter()
        .filter(|c| c.version == v)
        .map(|c| c.id)
        .collect()
}

fn group_ids(r: &Report, v: Version) -> Vec<u16> {
    r.groups
        .iter()
        .filter(|(gv, _)| *gv == v)
        .map(|(_, g)| g.id)
        .collect()
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sslscan-rs"))
}

#[test]
fn rustls_server() {
    let cert = TestCert::new("localhost", None);
    let srv = RustlsServer::start("127.0.0.1", &cert, Preamble::None);
    let mut o = opts();
    o.sigalgs = true;
    o.sni = Some("localhost".into());
    let mut sections = Vec::new();
    let r = scan_target(&srv.target(), &o, &mut |s, _| sections.push(s));
    assert_eq!(r.error, None);
    assert_eq!(sections.len(), 10);
    assert_eq!(enabled(&r), vec![Version::Tls12, Version::Tls13]);
    let mut t13 = suites(&r, Version::Tls13);
    t13.sort();
    assert_eq!(t13, vec![0x1301, 0x1302, 0x1303]);
    let mut t12 = suites(&r, Version::Tls12);
    t12.sort();
    assert_eq!(t12, vec![0xC02B, 0xC02C, 0xCCA9]);
    let first12 = r
        .ciphers
        .iter()
        .find(|c| c.version == Version::Tls12)
        .unwrap();
    assert!(first12.preferred);
    // rustls with ring prefers P-384 over the client's order.
    assert_eq!(first12.kx, Some(KxParams::Ec { group: 24 }));
    assert_eq!(r.ciphers.iter().filter(|c| c.preferred).count(), 2);
    let tls13 = group_ids(&r, Version::Tls13);
    for g in [23, 24, 29] {
        assert!(tls13.contains(&g), "{tls13:?}");
    }
    assert_eq!(group_ids(&r, Version::Tls12), vec![23, 24, 29]);
    let sigs: Vec<u16> = r.sigalgs.iter().map(|(_, s)| s.id).collect();
    assert!(sigs.contains(&0x0403), "{sigs:?}");
    assert!(!sigs.contains(&0x0804));
    assert_eq!(r.compression, Some(false));
    assert_eq!(r.renegotiation, Some(Renegotiation::Secure));
    assert!(r.fallback.is_some());
    assert_eq!(
        r.heartbleed,
        vec![(Version::Tls13, false), (Version::Tls12, false)]
    );
    assert_eq!(r.certs.len(), 1);
    assert_eq!(r.certs[0].subject, "localhost");
    assert!(r.certs[0].self_signed);
}

#[test]
fn rustls_server_on_ipv6() {
    let cert = TestCert::new("localhost", None);
    let Ok(probe) = std::net::TcpListener::bind("[::1]:0") else {
        eprintln!("no IPv6 loopback, skipping");
        return;
    };
    drop(probe);
    let srv = RustlsServer::start("::1", &cert, Preamble::None);
    let mut o = opts();
    o.versions = vec![Version::Tls13];
    o.groups = false;
    o.family = sslscan_rs::net::Family::V6;
    o.sleep = Duration::from_millis(1);
    let r = scan(&srv.target(), &o);
    assert_eq!(r.ip, Some("::1".parse().unwrap()));
    assert_eq!(r.protocols, vec![(Version::Tls13, true)]);
    assert_eq!(suites(&r, Version::Tls13).len(), 3);
    // Seen after answering the server's HelloRetryRequest for P-384.
    assert_eq!(r.ciphers[0].kx, Some(KxParams::Ec { group: 24 }));
    assert!(matches!(
        r.fallback,
        Some(Fallback::Supported | Fallback::NotSupported)
    ));
}

#[test]
fn starttls() {
    let cert = TestCert::new("mail.test", None);
    for (p, flag) in [
        (Preamble::Smtp, sslscan_rs::net::StartTls::Smtp),
        (Preamble::Imap, sslscan_rs::net::StartTls::Imap),
        (Preamble::Pop3, sslscan_rs::net::StartTls::Pop3),
        (Preamble::Ftp, sslscan_rs::net::StartTls::Ftp),
    ] {
        let srv = RustlsServer::start("127.0.0.1", &cert, p);
        let mut o = opts();
        o.starttls = Some(flag);
        o.versions = vec![Version::Tls12, Version::Tls13];
        o.groups = false;
        o.heartbleed = false;
        o.fallback = false;
        let r = scan(&srv.target(), &o);
        assert_eq!(r.error, None, "{p:?}");
        assert_eq!(r.starttls, Some(flag));
        assert_eq!(enabled(&r), vec![Version::Tls12, Version::Tls13], "{p:?}");
        assert_eq!(r.ciphers.len(), 6, "{p:?}");
        assert_eq!(r.certs[0].subject, "mail.test");
    }
}

#[test]
fn starttls_refused() {
    // A TLS server that never speaks SMTP: the STARTTLS exchange fails.
    let cert = TestCert::new("localhost", None);
    let srv = RustlsServer::start("127.0.0.1", &cert, Preamble::None);
    let mut o = opts();
    o.starttls = Some(sslscan_rs::net::StartTls::Smtp);
    o.timeout = Duration::from_millis(300);
    let r = scan(&srv.target(), &o);
    let err = r.error.unwrap();
    assert!(
        err.starts_with("Could not open a connection to host 127.0.0.1"),
        "{err}"
    );
}

#[test]
fn legacy_server() {
    let cert = TestCert::new("legacy.test", None);
    let srv = LegacyServer::start(&cert);
    let r = scan(&srv.target(), &opts());
    assert_eq!(r.error, None);
    assert_eq!(
        enabled(&r),
        vec![Version::Ssl2, Version::Ssl3, Version::Tls10, Version::Tls11]
    );
    assert_eq!(r.fallback, Some(Fallback::NotSupported));
    assert_eq!(r.renegotiation, Some(Renegotiation::Insecure));
    assert_eq!(r.compression, Some(true));
    assert_eq!(
        r.heartbleed,
        vec![(Version::Tls11, true), (Version::Tls10, true)]
    );
    for v in [Version::Ssl3, Version::Tls10, Version::Tls11] {
        assert_eq!(suites(&r, v), vec![0x000A, 0x0005, 0x0004], "{v:?}");
    }
    assert_eq!(suites(&r, Version::Ssl2), vec![0x0700C0, 0x010080]);
    assert!(r.groups.is_empty());
    assert_eq!(r.certs[0].subject, "legacy.test");

    // The same through the binary, as text with colours and as XML.
    let out = bin()
        .arg("--show-cipher-ids")
        .arg(srv.target())
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("SSLv2     \x1b[31menabled\x1b[0m"), "{text}");
    assert!(text.contains("Compression \x1b[31menabled\x1b[0m (CRIME)"));
    assert!(text.contains("\x1b[31mInsecure\x1b[0m session renegotiation supported"));
    assert!(text.contains("TLSv1.1 \x1b[31mvulnerable\x1b[0m to heartbleed"));
    assert!(text.contains("Server \x1b[31mdoes not\x1b[0m support TLS Fallback SCSV"));
    assert!(text.contains("\x1b[32mPreferred\x1b[0m \x1b[31mSSLv3\x1b[0m  \x1b[32m112\x1b[0m bits    0x000A \x1b[33mDES-CBC3-SHA"));
    assert!(text.contains("0x0700C0 \x1b[33mDES-CBC3-MD5"));
    let out = bin()
        .args(["--xml=-", "--no-groups"])
        .arg(srv.target())
        .output()
        .unwrap();
    let xml = String::from_utf8_lossy(&out.stdout);
    assert!(xml.contains("<protocol type=\"ssl\" version=\"2\" enabled=\"1\" />"));
    assert!(xml.contains("<heartbleed sslversion=\"TLSv1.0\" vulnerable=\"1\" />"));
    assert!(xml.contains("<compression supported=\"1\" />"));
    assert!(xml.contains("cipher=\"RC4-SHA\" id=\"0x0005\" strength=\"medium\""));
}

#[test]
fn not_a_tls_server() {
    let srv = CannedServer::start(b"SSH-2.0-OpenSSH_9.9\r\n".to_vec());
    let mut o = opts();
    o.certificate = true;
    let r = scan(&srv.addr.to_string(), &o);
    assert_eq!(r.error, None);
    assert!(enabled(&r).is_empty());
    assert_eq!(r.fallback, Some(Fallback::NoTls));
    assert_eq!(r.renegotiation, Some(Renegotiation::NotSupported));
    assert!(r.ciphers.is_empty());
    assert!(r.certs.is_empty());
    let out = bin()
        .args(["--no-colour"])
        .arg(srv.addr.to_string())
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Server doesn't support TLS - skipping TLS Fallback SCSV check"));
    assert!(text.contains("Unable to retrieve the server certificate"));
}

#[test]
fn closed_port_and_targets_file() {
    // Bind and drop to find a port nothing listens on.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let cert = TestCert::new("localhost", None);
    let srv = RustlsServer::start("127.0.0.1", &cert, Preamble::None);
    let dir = TempDir::new("targets");
    let list = dir.path("targets.txt");
    std::fs::write(
        &list,
        format!("# local servers\n127.0.0.1:{port}\n{}\n", srv.target()),
    )
    .unwrap();
    let json = dir.path("out.json");
    let out = bin()
        .arg("--no-colour")
        .arg(format!("--targets={}", list.display()))
        .arg(format!("--json={}", json.display()))
        .args(["--tls13", "--no-groups", "--no-heartbleed"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains(&format!("ERROR: Could not open a connection to host 127.0.0.1 (127.0.0.1) on port {port} (connect: Connection refused).")), "{err}");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains(&format!(
        "Testing SSL server 127.0.0.1 on port {} using SNI name 127.0.0.1",
        srv.addr.port()
    )));
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json).unwrap()).unwrap();
    assert!(
        doc["targets"][0]["error"]
            .as_str()
            .unwrap()
            .contains("Connection refused")
    );
    assert_eq!(doc["targets"][1]["protocols"][0]["version"], "TLSv1.3");
    assert_eq!(doc["targets"][1]["ciphers"].as_array().unwrap().len(), 3);
    assert_eq!(doc["targets"][1]["certificates"][0]["subject"], "localhost");
}

#[test]
fn json_and_xml_to_stdout() {
    let cert = TestCert::new("localhost", None);
    let srv = RustlsServer::start("127.0.0.1", &cert, Preamble::None);
    let out = bin()
        .args(["--json=-", "--tls12", "--show-sigs"])
        .arg(srv.target())
        .output()
        .unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["targets"][0]["ciphers"][0]["version"], "TLSv1.2");
    assert_eq!(doc["targets"][0]["ciphers"][0]["curve"], "P-384");
    let out = bin()
        .args(["--xml=-", "--tls13", "--iana-names"])
        .arg(srv.target())
        .output()
        .unwrap();
    let xml = String::from_utf8_lossy(&out.stdout);
    assert!(xml.starts_with(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<document title=\"SSLScan Results\""
    ));
    assert!(xml.contains("<protocol type=\"tls\" version=\"1.3\" enabled=\"1\" />"));
    assert!(xml.contains("cipher=\"TLS_AES_256_GCM_SHA384\""));
    assert!(
        xml.contains("<group sslversion=\"TLSv1.3\" bits=\"128\" name=\"x25519\" id=\"0x001d\" />")
    );
    assert!(xml.trim_end().ends_with("</document>"));
}

/// Skips the test when openssl is not installed.
macro_rules! need_openssl {
    () => {
        if !have_openssl() {
            eprintln!("openssl not installed, skipping");
            return;
        }
    };
}

#[test]
fn openssl_tls12_suites_in_server_order() {
    need_openssl!();
    let dir = TempDir::new("tls12");
    let (c, k) = openssl_rsa_cert(&dir.0, "rsa.test", 2048, &["-days", "30"]);
    let srv = OpenSslServer::start(
        "127.0.0.1",
        &c,
        &k,
        &[
            "-tls1_2",
            "-serverpref",
            "-cipher",
            "ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA:DHE-RSA-AES128-SHA",
            "-groups",
            "P-256:X25519",
        ],
    );
    let mut o = opts();
    o.sigalgs = true;
    let r = scan(&srv.target(), &o);
    assert_eq!(enabled(&r), vec![Version::Tls12]);
    assert_eq!(suites(&r, Version::Tls12), vec![0xC02F, 0x0035, 0x0033]);
    assert_eq!(r.ciphers[0].kx, Some(KxParams::Ec { group: 23 }));
    assert_eq!(r.ciphers[1].kx, None);
    assert!(matches!(r.ciphers[2].kx, Some(KxParams::Dh { bits }) if bits >= 2048));
    assert_eq!(group_ids(&r, Version::Tls12), vec![23, 29]);
    let sigs: Vec<&str> = r.sigalgs.iter().map(|(_, s)| s.name).collect();
    assert!(
        sigs.contains(&"rsa_pss_rsae_sha256") && sigs.contains(&"rsa_pkcs1_sha256"),
        "{sigs:?}"
    );
    assert_eq!(r.fallback, Some(Fallback::Supported));
    assert_eq!(r.renegotiation, Some(Renegotiation::Secure));
    assert_eq!(r.heartbleed, vec![(Version::Tls12, false)]);
    let info = &r.certs[0];
    assert_eq!(info.subject, "rsa.test");
    assert_eq!(info.sig_alg, "sha256WithRSAEncryption");
    assert!(matches!(
        info.key,
        sslscan_rs::cert::Key::Rsa { bits: 2048, .. }
    ));
    assert!(info.self_signed);
}

#[test]
fn openssl_tls13_suites_and_groups() {
    need_openssl!();
    let dir = TempDir::new("tls13");
    let cert = TestCert::new("tls13.test", None);
    let (c, k) = cert.write(&dir.0, "ec");
    let srv = OpenSslServer::start(
        "127.0.0.1",
        &c,
        &k,
        &[
            "-tls1_3",
            "-ciphersuites",
            "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256",
            "-groups",
            "P-384:ffdhe2048",
        ],
    );
    let mut o = opts();
    o.sigalgs = true;
    let r = scan(&srv.target(), &o);
    assert_eq!(enabled(&r), vec![Version::Tls13]);
    assert_eq!(suites(&r, Version::Tls13), vec![0x1302, 0x1303]);
    // No x25519 share in common: the server asks for P-384 in a
    // HelloRetryRequest, which the scanner answers.
    assert!(
        r.ciphers
            .iter()
            .all(|c| c.kx == Some(KxParams::Ec { group: 24 }))
    );
    assert_eq!(group_ids(&r, Version::Tls13), vec![24, 256]);
    assert_eq!(r.renegotiation, Some(Renegotiation::NotSupported));
    assert_eq!(r.fallback, Some(Fallback::Supported));
    let sigs: Vec<&str> = r.sigalgs.iter().map(|(_, s)| s.name).collect();
    assert_eq!(sigs, vec!["ecdsa_secp256r1_sha256"]);
    assert_eq!(r.certs[0].subject, "tls13.test");
}

#[test]
fn openssl_legacy_tls10() {
    need_openssl!();
    let dir = TempDir::new("tls10");
    let (c, k) = openssl_rsa_cert(&dir.0, "weak.test", 1024, &["-sha1", "-days", "30"]);
    let srv = OpenSslServer::start(
        "127.0.0.1",
        &c,
        &k,
        &["-tls1", "-cipher", "ALL:@SECLEVEL=0"],
    );
    let r = scan(&srv.target(), &opts());
    if !enabled(&r).contains(&Version::Tls10) {
        eprintln!("this OpenSSL does not serve TLS 1.0, skipping");
        return;
    }
    assert_eq!(enabled(&r), vec![Version::Tls10]);
    assert!(r.ciphers.len() > 5);
    assert!(r.ciphers.iter().all(|c| c.version == Version::Tls10));
    assert!(r.ciphers.iter().any(|c| c.name == "ADH-AES256-SHA"));
    assert_eq!(r.fallback, Some(Fallback::NotSupported));
    assert_eq!(r.renegotiation, Some(Renegotiation::Secure));
    let info = &r.certs[0];
    assert_eq!(info.sig_alg, "sha1WithRSAEncryption");
    assert!(info.key.weak());
    let out = bin()
        .arg(srv.target())
        .args(["--no-ciphersuites", "--no-groups"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("RSA Key Strength:    \x1b[31m1024\x1b[0m"),
        "{text}"
    );
    assert!(text.contains("Signature Algorithm: \x1b[31msha1WithRSAEncryption"));
}

#[test]
fn openssl_expired_certificate() {
    need_openssl!();
    let dir = TempDir::new("expired");
    let cert = TestCert::new("expired.test", Some((2020, 2021)));
    let (c, k) = cert.write(&dir.0, "old");
    let srv = OpenSslServer::start("127.0.0.1", &c, &k, &[]);
    let mut o = opts();
    o.ciphers = false;
    o.groups = false;
    let r = scan(&srv.target(), &o);
    let info = &r.certs[0];
    assert!(info.expired(sslscan_rs::cert::now()));
    assert!(info.self_signed);
    let out = bin()
        .arg(srv.target())
        .args([
            "--no-ciphersuites",
            "--no-groups",
            "--no-heartbleed",
            "--show-certificate",
        ])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("Not valid after:  \x1b[31mJan  1 00:00:00 2021 GMT\x1b[0m"),
        "{text}"
    );
    assert!(text.contains("    Certificate blob:\n-----BEGIN CERTIFICATE-----\n"));
    assert!(text.contains("    self-signed certificate\n"));
    let out = bin()
        .arg(srv.target())
        .args(["--xml=-", "--no-ciphersuites", "--no-groups"])
        .output()
        .unwrap();
    let xml = String::from_utf8_lossy(&out.stdout);
    assert!(xml.contains("<expired>true</expired>"));
    assert!(
        xml.contains("<pk error=\"false\" type=\"EC\" curve_name=\"prime256v1\" bits=\"128\" />")
    );
}
