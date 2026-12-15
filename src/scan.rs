//! The probes. Each one opens a connection, sends a hand-built ClientHello
//! and reads the server's first flight (ServerHello up to
//! ServerHelloDone, or an alert), then closes the connection. No
//! handshake is ever completed, except the optional rustls connection
//! that reads the certificate from servers that only speak TLS 1.3.

use std::io::{self, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};

use crate::Version;
use crate::ciphers::{self, Group, Kx, SigAlg, Suite};
use crate::net::Endpoint;
use crate::tls::{self, ClientHello, KxParams, Message, RecordReader, ServerHello};

/// The server's answer to a ClientHello.
#[derive(Debug)]
pub enum Outcome {
    /// A ServerHello, with what followed it in the same flight.
    Hello(Box<Flight>),
    /// A fatal alert before any ServerHello.
    Alert(u8),
    /// The server closed the connection or sent something that is not TLS.
    Closed,
    /// The connection failed or timed out.
    Error(io::Error),
}

/// The server's first flight.
#[derive(Debug)]
pub struct Flight {
    pub hello: ServerHello,
    pub certificates: Vec<Vec<u8>>,
    pub key_exchange: Option<Vec<u8>>,
    /// ServerHelloDone arrived.
    pub done: bool,
}

/// One accepted cipher suite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    pub version: Version,
    /// Two bytes, or three for SSLv2.
    pub id: u32,
    pub name: &'static str,
    pub iana: &'static str,
    pub bits: u16,
    pub preferred: bool,
    pub kx: Option<KxParams>,
}

/// TLS Fallback SCSV result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fallback {
    Supported,
    NotSupported,
    /// No TLS version is enabled, so there is nothing to check.
    NoTls,
}

/// Renegotiation result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Renegotiation {
    /// The server confirmed RFC 5746 secure renegotiation.
    Secure,
    /// The server answered without the renegotiation_info extension.
    Insecure,
    /// No SSL 3.0 to TLS 1.2 handshake was possible.
    NotSupported,
}

/// Runs probes against one endpoint.
pub struct Scanner {
    pub ep: Endpoint,
    /// Name sent in SNI (not sent when it is an IP address).
    pub sni: String,
}

/// TLS 1.3 key shares as a current OpenSSL client sends them:
/// X25519MLKEM768 and x25519.
fn key_shares() -> Vec<(u16, Vec<u8>)> {
    [0x11EC, 29]
        .iter()
        .filter_map(|g| key_share(*g).map(|k| (*g, k)))
        .collect()
}

/// A public key for `group` that the server can use. For X25519MLKEM768
/// the ML-KEM part is an all-zero vector with a random seed: well formed,
/// which is all the server checks before it answers. For the ffdhe groups
/// it is the generator 2, a valid public value.
fn key_share(group: u16) -> Option<Vec<u8>> {
    use ring::agreement;
    match group {
        0x11EC => {
            let mut k = vec![0u8; 1184];
            tls::random_bytes(&mut k[1152..]);
            k.extend(key_share(29)?);
            return Some(k);
        }
        30 => {
            let mut k = vec![0u8; 56];
            tls::random_bytes(&mut k);
            return Some(k);
        }
        256..=260 => {
            let len = [256, 384, 512, 768, 1024][(group - 256) as usize];
            let mut k = vec![0u8; len];
            k[len - 1] = 2;
            return Some(k);
        }
        _ => {}
    }
    let alg = match group {
        29 => &agreement::X25519,
        23 => &agreement::ECDH_P256,
        24 => &agreement::ECDH_P384,
        _ => return None,
    };
    let rng = ring::rand::SystemRandom::new();
    let key = agreement::EphemeralPrivateKey::generate(alg, &rng).ok()?;
    Some(key.compute_public_key().ok()?.as_ref().to_vec())
}

fn ids(suites: &[&Suite]) -> Vec<u16> {
    suites.iter().map(|s| s.id).collect()
}

impl Scanner {
    pub fn new(ep: Endpoint, sni: String) -> Self {
        Scanner { ep, sni }
    }

    /// A hello for `v` offering `suites`, with SNI and key shares.
    pub fn hello(&self, v: Version, suites: Vec<u16>) -> ClientHello {
        let mut h = ClientHello::new(v, suites);
        h.sni = Some(self.sni.clone());
        if v == Version::Tls13 {
            h.key_shares = key_shares();
        }
        h
    }

    fn send(&self, hello: &ClientHello) -> io::Result<TcpStream> {
        let mut s = self.ep.connect()?;
        s.write_all(&hello.encode())?;
        Ok(s)
    }

    /// Sends a TLS 1.3 hello, and answers a HelloRetryRequest for a group
    /// it can make a key share for, so the outcome shows the group the
    /// server really uses.
    fn exchange13(&self, h: &mut ClientHello) -> Outcome {
        let outcome = self.exchange(h, false);
        if let Outcome::Hello(f) = &outcome
            && f.hello.hrr
            && let Some(g) = f.hello.key_share_group()
            && let Some(k) = key_share(g)
        {
            h.key_shares = vec![(g, k)];
            return self.exchange(h, false);
        }
        outcome
    }

    /// Sends `hello` and reads the answer. With `full`, reading goes on
    /// to ServerHelloDone for TLS 1.2 and older.
    pub fn exchange(&self, hello: &ClientHello, full: bool) -> Outcome {
        match self.send(hello) {
            Ok(s) => read_flight(&mut RecordReader::new(s), full).0,
            Err(e) => Outcome::Error(e),
        }
    }

    /// Whether the server accepts `v`.
    pub fn version_enabled(&self, v: Version) -> bool {
        if v == Version::Ssl2 {
            return self.ssl2().is_some();
        }
        let mut h = self.hello(v, ids(&ciphers::for_version(v)));
        let outcome = if v == Version::Tls13 {
            self.exchange13(&mut h)
        } else {
            self.exchange(&h, false)
        };
        matches!(outcome, Outcome::Hello(f) if negotiated(&f.hello, v))
    }

    /// The cipher kinds an SSLv2 server lists, or None if it does not
    /// speak SSLv2.
    pub fn ssl2(&self) -> Option<Vec<u32>> {
        use std::io::Read;
        let kinds: Vec<u32> = ciphers::SSL2_CIPHERS.iter().map(|c| c.id).collect();
        let mut s = self.ep.connect().ok()?;
        s.write_all(&tls::ssl2_client_hello(&kinds)).ok()?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while buf.len() < 2 || buf.len() < 2 + ((((buf[0] & 0x7F) as usize) << 8) | buf[1] as usize)
        {
            match s.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
            if buf.len() > 65536 {
                break;
            }
        }
        tls::parse_ssl2_server_hello(&buf)
    }

    /// Every suite the server accepts for `v`, in the order it picks them
    /// when the one it picked last is no longer offered.
    pub fn ciphers(&self, v: Version) -> Vec<Accepted> {
        if v == Version::Ssl2 {
            return self
                .ssl2()
                .unwrap_or_default()
                .into_iter()
                .filter_map(ciphers::ssl2_by_id)
                .enumerate()
                .map(|(i, c)| Accepted {
                    version: v,
                    id: c.id,
                    name: c.name,
                    iana: c.name,
                    bits: c.bits,
                    preferred: i == 0,
                    kx: None,
                })
                .collect();
        }
        let mut offer = ciphers::for_version(v);
        let mut out = Vec::new();
        while !offer.is_empty() {
            let mut h = self.hello(v, ids(&offer));
            let outcome = if v == Version::Tls13 {
                self.exchange13(&mut h)
            } else {
                self.exchange(&h, true)
            };
            let Outcome::Hello(f) = outcome else { break };
            if !negotiated(&f.hello, v) {
                break;
            }
            let Some(pos) = offer.iter().position(|s| s.id == f.hello.cipher) else {
                break;
            };
            let suite = offer.remove(pos);
            let kx = if v == Version::Tls13 {
                f.hello
                    .key_share_group()
                    .filter(|_| !f.hello.hrr)
                    .and_then(tls13_kx)
            } else {
                f.key_exchange
                    .as_deref()
                    .and_then(|b| {
                        tls::parse_server_key_exchange(b, suite.kx, suite.anon, v == Version::Tls12)
                            .ok()
                    })
                    .map(|k| k.params)
            };
            out.push(Accepted {
                version: v,
                id: suite.id as u32,
                name: suite.name,
                iana: suite.iana,
                bits: suite.bits,
                preferred: out.is_empty(),
                kx,
            });
        }
        out
    }

    /// The key exchange groups the server accepts for `v`: in TLS 1.3 any
    /// group it asks for in a HelloRetryRequest or answers with; in older
    /// versions the curves it uses for ECDHE.
    pub fn groups(&self, v: Version) -> Vec<&'static Group> {
        let mut out = Vec::new();
        if v == Version::Tls13 {
            let suites = ids(&ciphers::for_version(v));
            for g in ciphers::GROUPS.iter().filter(|g| g.tls13) {
                let mut h = self.hello(v, suites.clone());
                h.groups = vec![g.id];
                h.key_shares.clear();
                if let Outcome::Hello(f) = self.exchange(&h, false)
                    && negotiated(&f.hello, v)
                    && f.hello.key_share_group() == Some(g.id)
                {
                    out.push(g);
                }
            }
            return out;
        }
        let suites: Vec<u16> = ciphers::for_version(v)
            .into_iter()
            .filter(|s| s.kx == Kx::Ecdhe && !s.anon)
            .map(|s| s.id)
            .collect();
        if suites.is_empty() {
            return out;
        }
        for g in ciphers::GROUPS.iter().filter(|g| g.tls12) {
            let mut h = self.hello(v, suites.clone());
            h.groups = vec![g.id];
            if let Some((_, ske)) = self.key_exchange(&h, v)
                && ske.params == (KxParams::Ec { group: g.id })
            {
                out.push(g);
            }
        }
        out
    }

    /// Sends `h` and parses the ServerKeyExchange, if the server sent one.
    fn key_exchange(&self, h: &ClientHello, v: Version) -> Option<(u16, tls::ServerKeyExchange)> {
        let Outcome::Hello(f) = self.exchange(h, true) else {
            return None;
        };
        if !negotiated(&f.hello, v) {
            return None;
        }
        let suite = ciphers::by_id(f.hello.cipher)?;
        let ske = tls::parse_server_key_exchange(
            f.key_exchange.as_deref()?,
            suite.kx,
            suite.anon,
            v == Version::Tls12,
        )
        .ok()?;
        Some((suite.id, ske))
    }

    /// The signature algorithms the server signs its handshake with for
    /// `v` (TLS 1.2 and 1.3 only).
    pub fn sigalgs(&self, v: Version) -> Vec<&'static SigAlg> {
        let mut out = Vec::new();
        if v == Version::Tls13 {
            let suites = ids(&ciphers::for_version(v));
            for sa in ciphers::SIGALGS.iter().filter(|s| s.tls13) {
                let mut h = self.hello(v, suites.clone());
                h.sigalgs = vec![sa.id];
                if self.tls13_signs(&mut h) {
                    out.push(sa);
                }
            }
            return out;
        }
        if v != Version::Tls12 {
            return out;
        }
        let suites: Vec<u16> = ciphers::for_version(v)
            .into_iter()
            .filter(|s| matches!(s.kx, Kx::Ecdhe | Kx::Dhe) && !s.anon)
            .map(|s| s.id)
            .collect();
        for sa in ciphers::SIGALGS {
            let mut h = self.hello(v, suites.clone());
            h.sigalgs = vec![sa.id];
            if let Some((_, ske)) = self.key_exchange(&h, v)
                && ske.sigalg == Some(sa.id)
            {
                out.push(sa);
            }
        }
        out
    }

    /// Whether a TLS 1.3 server goes on after its ServerHello. Some
    /// servers pick the signature scheme only after the ServerHello and
    /// then send an encrypted alert, which is always 19 bytes long (2
    /// bytes, the content type and a 16 byte tag); anything else is the
    /// encrypted rest of the handshake.
    fn tls13_signs(&self, h: &mut ClientHello) -> bool {
        for _ in 0..2 {
            let Ok(s) = self.send(h) else { return false };
            let mut r = RecordReader::new(s);
            let Outcome::Hello(f) = read_flight(&mut r, false).0 else {
                return false;
            };
            if f.hello.hrr {
                match f
                    .hello
                    .key_share_group()
                    .and_then(|g| key_share(g).map(|k| (g, k)))
                {
                    Some(share) => {
                        h.key_shares = vec![share];
                        continue;
                    }
                    None => return false,
                }
            }
            if !negotiated(&f.hello, Version::Tls13) {
                return false;
            }
            loop {
                match r.read_message() {
                    Ok(Some(Message::ChangeCipherSpec)) => continue,
                    Ok(Some(Message::ApplicationData { len })) => return len != 19,
                    _ => return false,
                }
            }
        }
        false
    }

    /// TLS Fallback SCSV: offers the version below the highest enabled
    /// one with TLS_FALLBACK_SCSV. A server that supports it refuses.
    pub fn fallback(&self, enabled: &[Version]) -> Fallback {
        let Some(top) = enabled
            .iter()
            .copied()
            .filter(|v| *v >= Version::Tls10)
            .max()
        else {
            return Fallback::NoTls;
        };
        let Some(down) = top.below() else {
            return Fallback::NotSupported;
        };
        if down == Version::Ssl3 && !enabled.contains(&Version::Ssl3) {
            // Nothing to fall back to below TLS 1.0.
            return Fallback::NotSupported;
        }
        let mut h = self.hello(down, ids(&ciphers::for_version(down)));
        h.fallback_scsv = true;
        match self.exchange(&h, false) {
            Outcome::Hello(f) if negotiated(&f.hello, down) => Fallback::NotSupported,
            _ => Fallback::Supported,
        }
    }

    /// A TLS 1.2 (or older) hello that offers every older suite too.
    fn legacy_hello(&self) -> ClientHello {
        self.hello(Version::Tls12, ids(&ciphers::for_version(Version::Tls12)))
    }

    /// Whether the server confirms secure renegotiation.
    pub fn renegotiation(&self) -> Renegotiation {
        match self.exchange(&self.legacy_hello(), false) {
            Outcome::Hello(f) if f.hello.version <= 0x0303 && f.hello.version >= 0x0300 => {
                if f.hello.secure_renegotiation() {
                    Renegotiation::Secure
                } else {
                    Renegotiation::Insecure
                }
            }
            _ => Renegotiation::NotSupported,
        }
    }

    /// Whether the server picks DEFLATE compression when offered (CRIME).
    pub fn compression(&self) -> bool {
        let mut h = self.legacy_hello();
        h.deflate = true;
        matches!(self.exchange(&h, false), Outcome::Hello(f) if f.hello.compression == 1)
    }

    /// The Heartbleed check for `v`: after the server's first flight, send
    /// a heartbeat request that claims 16 bytes of payload and carries
    /// none. A patched server ignores or rejects it; a vulnerable one
    /// answers with a heartbeat response. Only the type of the answer is
    /// looked at; its content is dropped unread.
    pub fn heartbleed(&self, v: Version) -> bool {
        let hv = v.min(Version::Tls12);
        let mut h = self.hello(hv, ids(&ciphers::for_version(hv)));
        h.heartbeat = true;
        let Ok(s) = self.send(&h) else { return false };
        let mut r = RecordReader::new(s);
        let (outcome, ok) = read_flight(&mut r, true);
        let Outcome::Hello(f) = outcome else {
            return false;
        };
        if !ok || !f.done {
            return false;
        }
        if r.inner_mut()
            .write_all(&tls::heartbeat_request(f.hello.version, 16))
            .is_err()
        {
            return false;
        }
        loop {
            match r.read_message() {
                Ok(Some(Message::Heartbeat { .. })) => return true,
                Ok(Some(Message::Handshake { .. })) => continue,
                _ => return false,
            }
        }
    }

    /// The server's certificate chain: from a rustls handshake (TLS 1.3
    /// or 1.2), or from the plain text Certificate message of an older
    /// handshake.
    pub fn certificates(&self) -> Vec<Vec<u8>> {
        let chain = self.rustls_chain();
        if !chain.is_empty() {
            return chain;
        }
        for v in [
            Version::Tls12,
            Version::Tls11,
            Version::Tls10,
            Version::Ssl3,
        ] {
            if let Outcome::Hello(f) =
                self.exchange(&self.hello(v, ids(&ciphers::for_version(v))), true)
                && !f.certificates.is_empty()
            {
                return f.certificates;
            }
        }
        Vec::new()
    }

    fn rustls_chain(&self) -> Vec<Vec<u8>> {
        // ring has no post-quantum groups, which only matters for real
        // connections; this one only reads the certificate.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let verifier = Arc::new(Capture {
            provider: provider.clone(),
            seen: seen.clone(),
        });
        let Ok(builder) = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
        else {
            return Vec::new();
        };
        let config = builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        let name = match rustls::pki_types::ServerName::try_from(self.sni.clone()) {
            Ok(n) => n,
            Err(_) => rustls::pki_types::ServerName::IpAddress(self.ep.addr.ip().into()),
        };
        let Ok(mut conn) = rustls::ClientConnection::new(Arc::new(config), name) else {
            return Vec::new();
        };
        let Ok(mut sock) = self.ep.connect() else {
            return Vec::new();
        };
        while conn.is_handshaking() {
            if conn.complete_io(&mut sock).is_err() {
                break;
            }
        }
        std::mem::take(&mut *seen.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// The key exchange of a TLS 1.3 handshake on `group`, described the way
/// sslscan shows the server's temporary key. Hybrid groups have none.
fn tls13_kx(group: u16) -> Option<KxParams> {
    match group {
        256..=260 => Some(KxParams::Dh {
            bits: [2048, 3072, 4096, 6144, 8192][(group - 256) as usize],
        }),
        1..=33 => Some(KxParams::Ec { group }),
        _ => None,
    }
}

/// Whether `sh` negotiated version `v`.
fn negotiated(sh: &ServerHello, v: Version) -> bool {
    sh.version == v.wire()
}

/// Reads the server's first flight. The flag is false when reading
/// stopped on an error after the ServerHello.
fn read_flight<R: io::Read>(r: &mut RecordReader<R>, full: bool) -> (Outcome, bool) {
    let mut flight: Option<Flight> = None;
    loop {
        let msg = match r.read_message() {
            Ok(m) => m,
            Err(e) => {
                return match flight {
                    Some(f) => (Outcome::Hello(Box::new(f)), false),
                    None if e.kind() == io::ErrorKind::InvalidData => (Outcome::Closed, false),
                    None => (Outcome::Error(e), false),
                };
            }
        };
        match (msg, flight.as_mut()) {
            (
                Some(Message::Handshake {
                    typ: tls::HT_SERVER_HELLO,
                    body,
                }),
                None,
            ) => {
                let Ok(hello) = ServerHello::parse(&body) else {
                    return (Outcome::Closed, false);
                };
                let stop = !full || hello.hrr || hello.version >= 0x0304;
                flight = Some(Flight {
                    hello,
                    certificates: Vec::new(),
                    key_exchange: None,
                    done: false,
                });
                if stop {
                    break;
                }
            }
            (Some(Message::Handshake { typ, body }), Some(f)) => match typ {
                tls::HT_CERTIFICATE => {
                    f.certificates = tls::parse_certificates(&body).unwrap_or_default()
                }
                tls::HT_SERVER_KEY_EXCHANGE => f.key_exchange = Some(body),
                tls::HT_SERVER_HELLO_DONE => {
                    f.done = true;
                    break;
                }
                _ => {}
            },
            (Some(Message::Alert { desc, .. }), None) => return (Outcome::Alert(desc), true),
            (Some(Message::Alert { .. }), Some(_)) | (None, _) => break,
            (Some(_), None) => return (Outcome::Closed, false),
            (Some(_), Some(_)) => break,
        }
    }
    match flight {
        Some(f) => (Outcome::Hello(Box::new(f)), true),
        None => (Outcome::Closed, true),
    }
}

/// A rustls certificate verifier that accepts anything and keeps the
/// chain. It is only used to read the certificate; nothing is sent over
/// the connection.
#[derive(Debug)]
struct Capture {
    provider: Arc<rustls::crypto::CryptoProvider>,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl rustls::client::danger::ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.push(end_entity.to_vec());
        seen.extend(intermediates.iter().map(|c| c.to_vec()));
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_shares_are_valid_lengths() {
        let ks = key_shares();
        assert_eq!(ks.len(), 2);
        assert_eq!(ks[0].0, 0x11EC);
        assert_eq!(ks[0].1.len(), 1216);
        assert_eq!(ks[1].0, 29);
        assert_eq!(ks[1].1.len(), 32);
        assert_eq!(key_share(23).unwrap().len(), 65);
        assert_eq!(key_share(24).unwrap().len(), 97);
        assert_eq!(key_share(30).unwrap().len(), 56);
        let ff = key_share(257).unwrap();
        assert_eq!((ff.len(), ff[383]), (384, 2));
        assert!(key_share(25).is_none());
    }

    #[test]
    fn tls13_key_exchange_details() {
        assert_eq!(tls13_kx(29), Some(KxParams::Ec { group: 29 }));
        assert_eq!(tls13_kx(257), Some(KxParams::Dh { bits: 3072 }));
        assert_eq!(tls13_kx(0x11EC), None);
    }

    fn rec(typ: u8, data: &[u8]) -> Vec<u8> {
        tls::record(typ, 0x0303, data)
    }

    fn server_hello(version: u16, cipher: u16) -> Vec<u8> {
        let mut b = version.to_be_bytes().to_vec();
        b.extend_from_slice(&[1; 32]);
        b.push(0);
        b.extend_from_slice(&cipher.to_be_bytes());
        b.push(0);
        let mut hs = vec![tls::HT_SERVER_HELLO, 0, 0, b.len() as u8];
        hs.extend(b);
        hs
    }

    #[test]
    fn flight_until_server_hello_done() {
        let mut wire = rec(tls::CT_HANDSHAKE, &server_hello(0x0303, 0xC02F));
        wire.extend(rec(
            tls::CT_HANDSHAKE,
            &[tls::HT_CERTIFICATE, 0, 0, 6, 0, 0, 3, 0, 0, 0],
        ));
        wire.extend(rec(
            tls::CT_HANDSHAKE,
            &[tls::HT_SERVER_KEY_EXCHANGE, 0, 0, 2, 9, 9],
        ));
        wire.extend(rec(
            tls::CT_HANDSHAKE,
            &[tls::HT_CERTIFICATE_REQUEST, 0, 0, 0],
        ));
        wire.extend(rec(
            tls::CT_HANDSHAKE,
            &[tls::HT_SERVER_HELLO_DONE, 0, 0, 0],
        ));
        let (o, ok) = read_flight(&mut RecordReader::new(&wire[..]), true);
        assert!(ok);
        let Outcome::Hello(f) = o else {
            panic!("{o:?}")
        };
        assert_eq!(f.hello.cipher, 0xC02F);
        assert_eq!(f.certificates, vec![Vec::<u8>::new()]);
        assert_eq!(f.key_exchange, Some(vec![9, 9]));
        assert!(f.done);

        let (o, _) = read_flight(&mut RecordReader::new(&wire[..]), false);
        let Outcome::Hello(f) = o else {
            panic!("{o:?}")
        };
        assert!(!f.done);
        assert!(f.key_exchange.is_none());
    }

    #[test]
    fn flight_alerts_and_garbage() {
        let wire = rec(tls::CT_ALERT, &[2, 40]);
        let (o, _) = read_flight(&mut RecordReader::new(&wire[..]), true);
        assert!(matches!(o, Outcome::Alert(40)));
        let (o, _) = read_flight(&mut RecordReader::new(&b"SSH-2.0-OpenSSH\r\n"[..]), true);
        assert!(matches!(o, Outcome::Closed));
        let (o, _) = read_flight(&mut RecordReader::new(&[][..]), true);
        assert!(matches!(o, Outcome::Closed));
        let wire = rec(tls::CT_CHANGE_CIPHER_SPEC, &[1]);
        let (o, _) = read_flight(&mut RecordReader::new(&wire[..]), true);
        assert!(matches!(o, Outcome::Closed));
        let wire = rec(tls::CT_HANDSHAKE, &[tls::HT_SERVER_HELLO, 0, 0, 2, 3, 3]);
        let (o, _) = read_flight(&mut RecordReader::new(&wire[..]), true);
        assert!(matches!(o, Outcome::Closed));
        // An alert after the ServerHello still returns the hello.
        let mut wire = rec(tls::CT_HANDSHAKE, &server_hello(0x0301, 0x002F));
        wire.extend(rec(tls::CT_ALERT, &[2, 80]));
        let (o, ok) = read_flight(&mut RecordReader::new(&wire[..]), true);
        assert!(ok);
        assert!(matches!(o, Outcome::Hello(f) if f.hello.version == 0x0301 && !f.done));
    }

    #[test]
    fn negotiated_versions() {
        let sh = ServerHello::parse(&server_hello(0x0302, 0x002F)[4..]).unwrap();
        assert!(negotiated(&sh, Version::Tls11));
        assert!(!negotiated(&sh, Version::Tls12));
    }
}
