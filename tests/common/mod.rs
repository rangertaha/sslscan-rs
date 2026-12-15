//! Local test servers. Every listener binds 127.0.0.1 or ::1 on port 0
//! and is stopped when its handle is dropped.

#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// A temporary directory, removed on drop.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let p =
            std::env::temp_dir().join(format!("sslscan-rs-test-{tag}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn have_openssl() -> bool {
    Command::new("openssl")
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// An ECDSA P-256 certificate and key from rcgen.
pub struct TestCert {
    pub cert: rcgen::Certificate,
    pub key: rcgen::KeyPair,
}

impl TestCert {
    pub fn new(cn: &str, valid: Option<(i32, i32)>) -> Self {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        if let Some((from, to)) = valid {
            params.not_before = rcgen::date_time_ymd(from, 1, 1);
            params.not_after = rcgen::date_time_ymd(to, 1, 1);
        }
        let cert = params.self_signed(&key).unwrap();
        TestCert { cert, key }
    }

    /// Writes cert.pem and key.pem into `dir`.
    pub fn write(&self, dir: &Path, name: &str) -> (PathBuf, PathBuf) {
        let c = dir.join(format!("{name}.crt"));
        let k = dir.join(format!("{name}.key"));
        std::fs::write(&c, self.cert.pem()).unwrap();
        std::fs::write(&k, self.key.serialize_pem()).unwrap();
        (c, k)
    }
}

/// Makes an RSA certificate with openssl.
pub fn openssl_rsa_cert(dir: &Path, name: &str, bits: u32, extra: &[&str]) -> (PathBuf, PathBuf) {
    let c = dir.join(format!("{name}.crt"));
    let k = dir.join(format!("{name}.key"));
    let st = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            &format!("rsa:{bits}"),
            "-nodes",
            "-subj",
            &format!("/CN={name}"),
        ])
        .args(extra)
        .arg("-keyout")
        .arg(&k)
        .arg("-out")
        .arg(&c)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success());
    (c, k)
}

/// An `openssl s_server` on 127.0.0.1 or ::1, killed on drop.
pub struct OpenSslServer {
    child: Child,
    pub port: u16,
}

impl OpenSslServer {
    pub fn start(host: &str, cert: &Path, key: &Path, args: &[&str]) -> Self {
        assert!(
            host == "127.0.0.1" || host == "::1",
            "test servers bind loopback only"
        );
        let accept = if host.contains(':') {
            format!("[{host}]:0")
        } else {
            format!("{host}:0")
        };
        let mut child = Command::new("openssl")
            .args(["s_server", "-accept", &accept, "-www"])
            .arg("-cert")
            .arg(cert)
            .arg("-key")
            .arg(key)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut port = 0;
        let mut line = String::new();
        while out.read_line(&mut line).unwrap_or(0) > 0 {
            if let Some(addr) = line.trim().strip_prefix("ACCEPT ") {
                port = addr.rsplit(':').next().unwrap().parse().unwrap();
                break;
            }
            line.clear();
        }
        assert!(port != 0, "s_server did not start");
        // Keep reading so the server never blocks on a full pipe.
        std::thread::spawn(move || {
            let mut sink = Vec::new();
            let _ = out.read_to_end(&mut sink);
        });
        OpenSslServer { child, port }
    }

    pub fn target(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }
}

impl Drop for OpenSslServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A plain text exchange the test server runs before TLS.
#[derive(Clone, Copy, Debug)]
pub enum Preamble {
    None,
    Smtp,
    Imap,
    Pop3,
    Ftp,
}

fn read_line(s: &mut TcpStream) -> String {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    while let Ok(1) = s.read(&mut b) {
        line.push(b[0]);
        if b[0] == b'\n' {
            break;
        }
    }
    String::from_utf8_lossy(&line).into_owned()
}

fn preamble(s: &mut TcpStream, p: Preamble) -> bool {
    let w = |s: &mut TcpStream, t: &str| s.write_all(t.as_bytes()).is_ok();
    match p {
        Preamble::None => true,
        Preamble::Smtp => {
            w(s, "220-test ESMTP\r\n220 ready\r\n")
                && read_line(s).starts_with("EHLO")
                && w(s, "250-test\r\n250-STARTTLS\r\n250 OK\r\n")
                && read_line(s).starts_with("STARTTLS")
                && w(s, "220 go ahead\r\n")
        }
        Preamble::Imap => {
            w(s, "* OK IMAP ready\r\n")
                && read_line(s).contains("STARTTLS")
                && w(s, "* CAPABILITY IMAP4rev1\r\na OK begin TLS\r\n")
        }
        Preamble::Pop3 => {
            w(s, "+OK POP3 ready\r\n") && read_line(s).starts_with("STLS") && w(s, "+OK\r\n")
        }
        Preamble::Ftp => {
            w(s, "220 FTP ready\r\n") && read_line(s).starts_with("AUTH TLS") && w(s, "234 OK\r\n")
        }
    }
}

/// A rustls server on 127.0.0.1 or ::1 in a thread, stopped on drop.
pub struct RustlsServer {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl RustlsServer {
    pub fn start(host: &str, cert: &TestCert, p: Preamble) -> Self {
        assert!(
            host == "127.0.0.1" || host == "::1",
            "test servers bind loopback only"
        );
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key.serialize_der())),
            )
            .unwrap();
        let config = Arc::new(config);
        let listener = TcpListener::bind((host, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let thread = std::thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let config = config.clone();
                        std::thread::spawn(move || {
                            let _ = s.set_nonblocking(false);
                            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                            if !preamble(&mut s, p) {
                                return;
                            }
                            let Ok(mut conn) = rustls::ServerConnection::new(config) else {
                                return;
                            };
                            while conn.is_handshaking() {
                                if conn.complete_io(&mut s).is_err() {
                                    return;
                                }
                            }
                            conn.send_close_notify();
                            let _ = conn.complete_io(&mut s);
                        });
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        RustlsServer {
            addr,
            stop,
            thread: Some(thread),
        }
    }

    pub fn target(&self) -> String {
        match self.addr {
            SocketAddr::V4(a) => a.to_string(),
            SocketAddr::V6(a) => format!("[{}]:{}", a.ip(), a.port()),
        }
    }
}

impl Drop for RustlsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A server that answers every connection with `reply` and closes.
pub struct CannedServer {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl CannedServer {
    pub fn start(reply: Vec<u8>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let thread = std::thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut buf = [0u8; 4096];
                        let _ = s.read(&mut buf);
                        let _ = s.write_all(&reply);
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        CannedServer {
            addr,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for CannedServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A scripted server that behaves like an old, badly configured one: it
/// answers SSLv2, negotiates SSLv3 to TLS 1.1 only, prefers its own
/// order of 3DES and RC4 suites, takes DEFLATE compression, sends no
/// renegotiation_info, ignores TLS_FALLBACK_SCSV and answers heartbeat
/// requests. It is all canned bytes; nothing is encrypted.
pub struct LegacyServer {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

const LEGACY_SUITES: [u16; 3] = [0x000A, 0x0005, 0x0004];

fn handshake(typ: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![
        typ,
        (body.len() >> 16) as u8,
        (body.len() >> 8) as u8,
        body.len() as u8,
    ];
    m.extend_from_slice(body);
    m
}

fn legacy_connection(mut s: TcpStream, cert: &[u8]) {
    use sslscan_rs::tls;
    let mut first = [0u8; 2];
    if s.read_exact(&mut first).is_err() {
        return;
    }
    if first[0] & 0x80 != 0 {
        // SSLv2 CLIENT-HELLO: answer with a SERVER-HELLO.
        let mut m = vec![4, 0, 1, 0, 2];
        m.extend_from_slice(&(cert.len() as u16).to_be_bytes());
        m.extend_from_slice(&[0, 6, 0, 16]);
        m.extend_from_slice(cert);
        m.extend_from_slice(&[7, 0, 0xC0, 1, 0, 0x80]);
        m.extend_from_slice(&[0x55; 16]);
        let mut out = vec![0x80 | (m.len() >> 8) as u8, m.len() as u8];
        out.extend(m);
        let _ = s.write_all(&out);
        return;
    }
    let mut rest = [0u8; 3];
    if s.read_exact(&mut rest).is_err() {
        return;
    }
    let len = u16::from_be_bytes([rest[1], rest[2]]) as usize;
    let mut body = vec![0u8; len];
    if s.read_exact(&mut body).is_err() || body.len() < 40 {
        return;
    }
    let client_version = u16::from_be_bytes([body[4], body[5]]);
    let sid_len = body[38] as usize;
    let mut at = 39 + sid_len;
    let n = u16::from_be_bytes([body[at], body[at + 1]]) as usize;
    let offered: Vec<u16> = body[at + 2..at + 2 + n]
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    at += 2 + n;
    let deflate = body[at + 1..at + 1 + body[at] as usize].contains(&1);
    let version = client_version.min(0x0302);
    let Some(cipher) = LEGACY_SUITES.iter().copied().find(|c| offered.contains(c)) else {
        let _ = s.write_all(&tls::record(tls::CT_ALERT, 0x0301, &[2, 40]));
        return;
    };
    if version < 0x0300 {
        let _ = s.write_all(&tls::record(tls::CT_ALERT, 0x0301, &[2, 70]));
        return;
    }
    let mut sh = version.to_be_bytes().to_vec();
    sh.extend_from_slice(&[0x42; 32]);
    sh.push(0);
    sh.extend_from_slice(&cipher.to_be_bytes());
    sh.push(u8::from(deflate));
    if version >= 0x0301 {
        sh.extend_from_slice(&[0, 5, 0, 15, 0, 1, 1]);
    }
    let mut certs = Vec::new();
    certs.extend_from_slice(&[0, (cert.len() >> 8) as u8, cert.len() as u8]);
    certs.extend_from_slice(cert);
    let mut cmsg = vec![0, (certs.len() >> 8) as u8, certs.len() as u8];
    cmsg.extend(certs);
    let mut flight = handshake(tls::HT_SERVER_HELLO, &sh);
    flight.extend(handshake(tls::HT_CERTIFICATE, &cmsg));
    flight.extend(handshake(tls::HT_SERVER_HELLO_DONE, &[]));
    if s.write_all(&tls::record(tls::CT_HANDSHAKE, version, &flight))
        .is_err()
    {
        return;
    }
    let mut hdr = [0u8; 5];
    if s.read_exact(&mut hdr).is_ok() && hdr[0] == tls::CT_HEARTBEAT {
        let mut req = vec![0u8; u16::from_be_bytes([hdr[3], hdr[4]]) as usize];
        let _ = s.read_exact(&mut req);
        // A vulnerable server would copy memory here; this one sends a
        // fixed pattern of the claimed length plus padding.
        let claimed = u16::from_be_bytes([req[1], req[2]]) as usize;
        let mut resp = vec![2, req[1], req[2]];
        resp.extend(std::iter::repeat_n(0xAB, claimed + 16));
        let _ = s.write_all(&tls::record(tls::CT_HEARTBEAT, version, &resp));
    }
}

impl LegacyServer {
    pub fn start(cert: &TestCert) -> Self {
        let der = cert.cert.der().to_vec();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let thread = std::thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((s, _)) => {
                        let der = der.clone();
                        std::thread::spawn(move || {
                            let _ = s.set_nonblocking(false);
                            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                            legacy_connection(s, &der);
                        });
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        LegacyServer {
            addr,
            stop,
            thread: Some(thread),
        }
    }

    pub fn target(&self) -> String {
        self.addr.to_string()
    }
}

impl Drop for LegacyServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
