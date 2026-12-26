//! The parts of the SSL/TLS wire format the scanner needs: ClientHello
//! messages built by hand (so any version and any cipher suite can be
//! offered), and parsers for the server's records, ServerHello, alerts,
//! Certificate and ServerKeyExchange messages. Nothing here encrypts: the
//! scanner never gets past the server's first flight.

use std::io::{self, Read};

use crate::Version;
use crate::ciphers::Kx;

pub const CT_CHANGE_CIPHER_SPEC: u8 = 20;
pub const CT_ALERT: u8 = 21;
pub const CT_HANDSHAKE: u8 = 22;
pub const CT_APPLICATION_DATA: u8 = 23;
pub const CT_HEARTBEAT: u8 = 24;

pub const HT_CLIENT_HELLO: u8 = 1;
pub const HT_SERVER_HELLO: u8 = 2;
pub const HT_CERTIFICATE: u8 = 11;
pub const HT_SERVER_KEY_EXCHANGE: u8 = 12;
pub const HT_CERTIFICATE_REQUEST: u8 = 13;
pub const HT_SERVER_HELLO_DONE: u8 = 14;

pub const EXT_SERVER_NAME: u16 = 0;
pub const EXT_STATUS_REQUEST: u16 = 5;
pub const EXT_SUPPORTED_GROUPS: u16 = 10;
pub const EXT_EC_POINT_FORMATS: u16 = 11;
pub const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
pub const EXT_HEARTBEAT: u16 = 15;
pub const EXT_PADDING: u16 = 21;
pub const EXT_ENCRYPT_THEN_MAC: u16 = 22;
pub const EXT_EXTENDED_MASTER_SECRET: u16 = 23;
pub const EXT_SESSION_TICKET: u16 = 35;
pub const EXT_SUPPORTED_VERSIONS: u16 = 43;
pub const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 45;
pub const EXT_KEY_SHARE: u16 = 51;
pub const EXT_RENEGOTIATION_INFO: u16 = 0xFF01;

/// TLS_EMPTY_RENEGOTIATION_INFO_SCSV (RFC 5746).
pub const SCSV_RENEGOTIATION: u16 = 0x00FF;
/// TLS_FALLBACK_SCSV (RFC 7507).
pub const SCSV_FALLBACK: u16 = 0x5600;

pub const ALERT_HANDSHAKE_FAILURE: u8 = 40;
pub const ALERT_PROTOCOL_VERSION: u8 = 70;
pub const ALERT_INAPPROPRIATE_FALLBACK: u8 = 86;

/// The random value that marks a ServerHello as a HelloRetryRequest.
pub const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// The largest record the parser accepts (2^14 plus room for expansion).
const MAX_RECORD: usize = 18432;

fn put_u8(b: &mut Vec<u8>, v: u8) {
    b.push(v);
}

fn put_u16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_be_bytes());
}

fn put_u24(b: &mut Vec<u8>, v: usize) {
    b.extend_from_slice(&[(v >> 16) as u8, (v >> 8) as u8, v as u8]);
}

/// Appends `data` with a big-endian length prefix of `n` bytes.
fn put_vec(b: &mut Vec<u8>, n: usize, data: &[u8]) {
    match n {
        1 => put_u8(b, data.len() as u8),
        2 => put_u16(b, data.len() as u16),
        _ => put_u24(b, data.len()),
    }
    b.extend_from_slice(data);
}

fn put_ext(b: &mut Vec<u8>, typ: u16, data: &[u8]) {
    put_u16(b, typ);
    put_vec(b, 2, data);
}

/// Fills `buf` with random bytes.
pub fn random_bytes(buf: &mut [u8]) {
    use ring::rand::SecureRandom;
    // SystemRandom only fails when the OS has no randomness source; a
    // predictable client random does not matter for a scan.
    let _ = ring::rand::SystemRandom::new().fill(buf);
}

/// A ClientHello to send. Every field is chosen by the scanner, so it can
/// offer versions, suites and groups no TLS library would.
#[derive(Clone, Debug)]
pub struct ClientHello {
    /// The highest version offered.
    pub version: Version,
    pub ciphers: Vec<u16>,
    /// Host name for SNI. IP addresses are not sent (RFC 6066).
    pub sni: Option<String>,
    pub groups: Vec<u16>,
    pub sigalgs: Vec<u16>,
    /// TLS 1.3 key shares: (group, public key).
    pub key_shares: Vec<(u16, Vec<u8>)>,
    /// Offer DEFLATE compression as well as none.
    pub deflate: bool,
    /// Send the heartbeat extension.
    pub heartbeat: bool,
    /// Ask for a stapled OCSP response.
    pub status_request: bool,
    /// Append TLS_EMPTY_RENEGOTIATION_INFO_SCSV.
    pub reneg_scsv: bool,
    /// Append TLS_FALLBACK_SCSV.
    pub fallback_scsv: bool,
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
}

impl ClientHello {
    /// A hello for `version` offering `ciphers`, with the extensions an
    /// OpenSSL client sends.
    pub fn new(version: Version, ciphers: Vec<u16>) -> Self {
        let mut random = [0u8; 32];
        random_bytes(&mut random);
        let mut session_id = vec![0u8; 32];
        random_bytes(&mut session_id);
        ClientHello {
            version,
            ciphers,
            sni: None,
            groups: crate::ciphers::default_groups(version),
            sigalgs: crate::ciphers::default_sigalgs(),
            key_shares: Vec::new(),
            deflate: false,
            heartbeat: false,
            status_request: false,
            reneg_scsv: version != Version::Tls13,
            fallback_scsv: false,
            random,
            session_id,
        }
    }

    fn extensions(&self) -> Vec<u8> {
        let mut e = Vec::new();
        if let Some(name) = &self.sni
            && !name.is_empty()
            && name.parse::<std::net::IpAddr>().is_err()
        {
            let mut entry = vec![0u8];
            put_vec(&mut entry, 2, name.as_bytes());
            let mut list = Vec::new();
            put_vec(&mut list, 2, &entry);
            put_ext(&mut e, EXT_SERVER_NAME, &list);
        }
        if self.version != Version::Tls13 {
            put_ext(&mut e, EXT_EC_POINT_FORMATS, &[1, 0]);
        }
        if !self.groups.is_empty() {
            let mut list = Vec::new();
            for g in &self.groups {
                put_u16(&mut list, *g);
            }
            let mut d = Vec::new();
            put_vec(&mut d, 2, &list);
            put_ext(&mut e, EXT_SUPPORTED_GROUPS, &d);
        }
        put_ext(&mut e, EXT_SESSION_TICKET, &[]);
        if self.status_request {
            put_ext(&mut e, EXT_STATUS_REQUEST, &[1, 0, 0, 0, 0]);
        }
        if self.heartbeat {
            put_ext(&mut e, EXT_HEARTBEAT, &[1]);
        }
        if self.version != Version::Tls13 {
            put_ext(&mut e, EXT_ENCRYPT_THEN_MAC, &[]);
            put_ext(&mut e, EXT_EXTENDED_MASTER_SECRET, &[]);
        }
        if self.version >= Version::Tls12 && !self.sigalgs.is_empty() {
            let mut list = Vec::new();
            for s in &self.sigalgs {
                put_u16(&mut list, *s);
            }
            let mut d = Vec::new();
            put_vec(&mut d, 2, &list);
            put_ext(&mut e, EXT_SIGNATURE_ALGORITHMS, &d);
        }
        if self.version == Version::Tls13 {
            put_ext(&mut e, EXT_SUPPORTED_VERSIONS, &[2, 0x03, 0x04]);
            put_ext(&mut e, EXT_PSK_KEY_EXCHANGE_MODES, &[1, 1]);
            let mut shares = Vec::new();
            for (group, key) in &self.key_shares {
                put_u16(&mut shares, *group);
                put_vec(&mut shares, 2, key);
            }
            let mut d = Vec::new();
            put_vec(&mut d, 2, &shares);
            put_ext(&mut e, EXT_KEY_SHARE, &d);
        }
        e
    }

    /// The ClientHello handshake message body.
    fn body(&self) -> Vec<u8> {
        let mut b = Vec::new();
        let legacy = if self.version == Version::Tls13 {
            0x0303
        } else {
            self.version.wire()
        };
        put_u16(&mut b, legacy);
        b.extend_from_slice(&self.random);
        put_vec(&mut b, 1, &self.session_id);
        let mut suites = Vec::new();
        for c in &self.ciphers {
            put_u16(&mut suites, *c);
        }
        if self.reneg_scsv {
            put_u16(&mut suites, SCSV_RENEGOTIATION);
        }
        if self.fallback_scsv {
            put_u16(&mut suites, SCSV_FALLBACK);
        }
        put_vec(&mut b, 2, &suites);
        if self.deflate {
            put_vec(&mut b, 1, &[1, 0]);
        } else {
            put_vec(&mut b, 1, &[0]);
        }
        // SSLv3 servers may not parse extensions at all.
        if self.version >= Version::Tls10 {
            let mut ext = self.extensions();
            // Some servers fail on hellos between 256 and 511 bytes long;
            // pad those to 512 like OpenSSL does.
            let len = 4 + b.len() + 2 + ext.len();
            if (256..512).contains(&len) {
                let pad = (512 - len).saturating_sub(4);
                put_ext(&mut ext, EXT_PADDING, &vec![0u8; pad]);
            }
            put_vec(&mut b, 2, &ext);
        }
        b
    }

    /// The hello as a complete record, ready to write to the socket.
    pub fn encode(&self) -> Vec<u8> {
        let body = self.body();
        let mut hs = vec![HT_CLIENT_HELLO];
        put_vec(&mut hs, 3, &body);
        let record_version = if self.version == Version::Ssl3 {
            0x0300
        } else {
            0x0301
        };
        record(CT_HANDSHAKE, record_version, &hs)
    }
}

/// Wraps `data` in records of type `typ`.
pub fn record(typ: u8, version: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 5);
    for chunk in data.chunks(16384) {
        put_u8(&mut out, typ);
        put_u16(&mut out, version);
        put_vec(&mut out, 2, chunk);
    }
    out
}

/// A heartbeat request record whose payload_length claims `claimed`
/// bytes but carries none. A server that echoes anything back read past
/// the end of the message (CVE-2014-0160).
pub fn heartbeat_request(version: u16, claimed: u16) -> Vec<u8> {
    let mut msg = vec![1u8];
    put_u16(&mut msg, claimed);
    record(CT_HEARTBEAT, version, &msg)
}

/// An SSLv2 CLIENT-HELLO offering `ciphers` (three-byte kinds).
pub fn ssl2_client_hello(ciphers: &[u32]) -> Vec<u8> {
    let mut challenge = [0u8; 16];
    random_bytes(&mut challenge);
    let mut m = vec![1u8];
    put_u16(&mut m, 0x0002);
    put_u16(&mut m, (ciphers.len() * 3) as u16);
    put_u16(&mut m, 0);
    put_u16(&mut m, challenge.len() as u16);
    for c in ciphers {
        m.extend_from_slice(&c.to_be_bytes()[1..]);
    }
    m.extend_from_slice(&challenge);
    let mut out = vec![0x80 | ((m.len() >> 8) as u8), m.len() as u8];
    out.extend_from_slice(&m);
    out
}

/// Parses an SSLv2 SERVER-HELLO (with its two-byte record header) and
/// returns the cipher kinds it lists, or None if `data` is not one.
pub fn parse_ssl2_server_hello(data: &[u8]) -> Option<Vec<u32>> {
    if data.len() < 2 || data[0] & 0x80 == 0 {
        return None;
    }
    let len = (((data[0] & 0x7F) as usize) << 8) | data[1] as usize;
    let m = data.get(2..2 + len)?;
    if m.len() < 11 || m[0] != 4 {
        return None;
    }
    let cert_len = u16::from_be_bytes([m[5], m[6]]) as usize;
    let specs_len = u16::from_be_bytes([m[7], m[8]]) as usize;
    let specs = m.get(11 + cert_len..11 + cert_len + specs_len)?;
    Some(
        specs
            .as_chunks::<3>()
            .0
            .iter()
            .map(|c| u32::from_be_bytes([0, c[0], c[1], c[2]]))
            .collect(),
    )
}

/// A parse error in a server message.
#[derive(Debug, PartialEq, Eq)]
pub struct ParseError(pub &'static str);

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// A cursor over a byte slice for the parsers.
struct Cur<'a> {
    b: &'a [u8],
}

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ParseError> {
        if self.b.len() < n {
            return Err(ParseError("message too short"));
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    fn u8(&mut self) -> Result<u8, ParseError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, ParseError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u24(&mut self) -> Result<usize, ParseError> {
        let b = self.take(3)?;
        Ok(((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize)
    }
    fn vec(&mut self, n: usize) -> Result<&'a [u8], ParseError> {
        let len = match n {
            1 => self.u8()? as usize,
            2 => self.u16()? as usize,
            _ => self.u24()?,
        };
        self.take(len)
    }
}

/// A parsed ServerHello (or HelloRetryRequest).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerHello {
    /// The negotiated version: supported_versions if present, otherwise
    /// the legacy version field.
    pub version: u16,
    pub cipher: u16,
    pub compression: u8,
    pub extensions: Vec<(u16, Vec<u8>)>,
    pub hrr: bool,
}

impl ServerHello {
    pub fn parse(body: &[u8]) -> Result<Self, ParseError> {
        let mut c = Cur { b: body };
        let legacy = c.u16()?;
        let random = c.take(32)?;
        c.vec(1)?;
        let cipher = c.u16()?;
        let compression = c.u8()?;
        let mut extensions = Vec::new();
        if !c.b.is_empty() {
            let mut e = Cur { b: c.vec(2)? };
            while !e.b.is_empty() {
                let typ = e.u16()?;
                let data = e.vec(2)?;
                extensions.push((typ, data.to_vec()));
            }
        }
        let mut sh = ServerHello {
            version: legacy,
            cipher,
            compression,
            extensions,
            hrr: random == HRR_RANDOM,
        };
        if let Some(v) = sh.ext(EXT_SUPPORTED_VERSIONS)
            && v.len() == 2
        {
            sh.version = u16::from_be_bytes([v[0], v[1]]);
        }
        Ok(sh)
    }

    pub fn ext(&self, typ: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(t, _)| *t == typ)
            .map(|(_, d)| d.as_slice())
    }

    /// The group in the key_share extension (the selected group of a
    /// HelloRetryRequest, or the server's share).
    pub fn key_share_group(&self) -> Option<u16> {
        let d = self.ext(EXT_KEY_SHARE)?;
        (d.len() >= 2).then(|| u16::from_be_bytes([d[0], d[1]]))
    }

    /// Whether the server confirmed secure renegotiation (RFC 5746).
    pub fn secure_renegotiation(&self) -> bool {
        self.ext(EXT_RENEGOTIATION_INFO).is_some()
    }
}

/// Splits a Certificate message into DER certificates (TLS 1.2 and older).
pub fn parse_certificates(body: &[u8]) -> Result<Vec<Vec<u8>>, ParseError> {
    let mut c = Cur { b: body };
    let mut list = Cur { b: c.vec(3)? };
    let mut certs = Vec::new();
    while !list.b.is_empty() {
        certs.push(list.vec(3)?.to_vec());
    }
    Ok(certs)
}

/// What a ServerKeyExchange says about the key agreement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KxParams {
    /// Finite field Diffie-Hellman with a prime of this many bits.
    Dh { bits: u16 },
    /// Elliptic curve Diffie-Hellman on this named group.
    Ec { group: u16 },
}

/// A parsed ServerKeyExchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerKeyExchange {
    pub params: KxParams,
    /// The signature scheme, sent in TLS 1.2 by authenticated suites.
    pub sigalg: Option<u16>,
}

/// The number of significant bits in a big-endian unsigned integer.
fn bit_length(n: &[u8]) -> u16 {
    let n = match n.iter().position(|b| *b != 0) {
        Some(i) => &n[i..],
        None => return 0,
    };
    (n.len() * 8 - n[0].leading_zeros() as usize) as u16
}

/// Parses a ServerKeyExchange for a suite with key exchange `kx`.
/// `tls12` says whether a signature algorithm field precedes the
/// signature.
pub fn parse_server_key_exchange(
    body: &[u8],
    kx: Kx,
    anon: bool,
    tls12: bool,
) -> Result<ServerKeyExchange, ParseError> {
    let mut c = Cur { b: body };
    if matches!(kx, Kx::DhePsk | Kx::EcdhePsk) {
        c.vec(2)?;
    }
    let params = match kx {
        Kx::Dhe | Kx::DhePsk => {
            let p = c.vec(2)?;
            c.vec(2)?;
            c.vec(2)?;
            KxParams::Dh {
                bits: bit_length(p),
            }
        }
        Kx::Ecdhe | Kx::EcdhePsk => {
            if c.u8()? != 3 {
                return Err(ParseError("only named curves are supported"));
            }
            let group = c.u16()?;
            c.vec(1)?;
            KxParams::Ec { group }
        }
        _ => return Err(ParseError("no ephemeral key exchange")),
    };
    let signed = !anon && matches!(kx, Kx::Dhe | Kx::Ecdhe);
    let sigalg = if signed && tls12 && c.b.len() >= 2 {
        Some(c.u16()?)
    } else {
        None
    };
    Ok(ServerKeyExchange { params, sigalg })
}

/// Something the server sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    Handshake {
        typ: u8,
        body: Vec<u8>,
    },
    Alert {
        level: u8,
        desc: u8,
    },
    ChangeCipherSpec,
    /// Encrypted data; only its length is kept.
    ApplicationData {
        len: usize,
    },
    /// A heartbeat message; only its length is kept.
    Heartbeat {
        len: usize,
    },
}

/// Reads records from the server and splits handshake records into
/// messages.
pub struct RecordReader<R> {
    inner: R,
    hs: Vec<u8>,
    /// The version field of the last record.
    pub record_version: u16,
}

impl<R: Read> RecordReader<R> {
    pub fn new(inner: R) -> Self {
        RecordReader {
            inner,
            hs: Vec::new(),
            record_version: 0,
        }
    }

    /// The underlying stream, to write to it.
    pub fn inner_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// The next message, or None when the server closed the connection.
    /// Read timeouts come back as errors.
    pub fn read_message(&mut self) -> io::Result<Option<Message>> {
        loop {
            if let Some(m) = self.pop_handshake() {
                return Ok(Some(m));
            }
            let mut hdr = [0u8; 5];
            match read_full(&mut self.inner, &mut hdr)? {
                0 => return Ok(None),
                n if n < 5 => return Ok(None),
                _ => {}
            }
            let typ = hdr[0];
            let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if !(CT_CHANGE_CIPHER_SPEC..=CT_HEARTBEAT).contains(&typ)
                || hdr[1] != 3
                || len > MAX_RECORD
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "not a TLS record",
                ));
            }
            self.record_version = u16::from_be_bytes([hdr[1], hdr[2]]);
            let mut data = vec![0u8; len];
            if read_full(&mut self.inner, &mut data)? < len {
                return Ok(None);
            }
            match typ {
                CT_HANDSHAKE => self.hs.extend_from_slice(&data),
                CT_ALERT if data.len() >= 2 => {
                    return Ok(Some(Message::Alert {
                        level: data[0],
                        desc: data[1],
                    }));
                }
                CT_ALERT => return Ok(None),
                CT_CHANGE_CIPHER_SPEC => return Ok(Some(Message::ChangeCipherSpec)),
                CT_APPLICATION_DATA => return Ok(Some(Message::ApplicationData { len })),
                _ => return Ok(Some(Message::Heartbeat { len: data.len() })),
            }
        }
    }

    fn pop_handshake(&mut self) -> Option<Message> {
        if self.hs.len() < 4 {
            return None;
        }
        let len =
            ((self.hs[1] as usize) << 16) | ((self.hs[2] as usize) << 8) | self.hs[3] as usize;
        if self.hs.len() < 4 + len {
            return None;
        }
        let typ = self.hs[0];
        let body = self.hs[4..4 + len].to_vec();
        self.hs.drain(..4 + len);
        Some(Message::Handshake { typ, body })
    }
}

/// Reads until `buf` is full or EOF; returns the bytes read.
fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if n > 0 && e.kind() == io::ErrorKind::ConnectionReset => break,
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// The name of an alert description, for messages.
pub fn alert_name(desc: u8) -> &'static str {
    match desc {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        22 => "record_overflow",
        40 => "handshake_failure",
        42 => "bad_certificate",
        47 => "illegal_parameter",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        86 => "inappropriate_fallback",
        109 => "missing_extension",
        110 => "unsupported_extension",
        112 => "unrecognized_name",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello_fields(rec: &[u8]) -> (u8, u16, Vec<u8>) {
        assert!(rec.len() > 9);
        let typ = rec[0];
        let ver = u16::from_be_bytes([rec[1], rec[2]]);
        let len = u16::from_be_bytes([rec[3], rec[4]]) as usize;
        assert_eq!(rec.len(), 5 + len);
        assert_eq!(rec[5], HT_CLIENT_HELLO);
        let hlen = ((rec[6] as usize) << 16) | ((rec[7] as usize) << 8) | rec[8] as usize;
        assert_eq!(hlen, len - 4);
        (typ, ver, rec[9..].to_vec())
    }

    /// Splits a ClientHello body into its fields.
    type Hello = (u16, Vec<u16>, Vec<u8>, Vec<(u16, Vec<u8>)>);

    fn parse_hello(body: &[u8]) -> Hello {
        let mut c = Cur { b: body };
        let v = c.u16().unwrap();
        c.take(32).unwrap();
        assert_eq!(c.vec(1).unwrap().len(), 32);
        let suites = c
            .vec(2)
            .unwrap()
            .chunks(2)
            .map(|x| u16::from_be_bytes([x[0], x[1]]))
            .collect();
        let comp = c.vec(1).unwrap().to_vec();
        let mut exts = Vec::new();
        if !c.b.is_empty() {
            let mut e = Cur {
                b: c.vec(2).unwrap(),
            };
            while !e.b.is_empty() {
                let t = e.u16().unwrap();
                exts.push((t, e.vec(2).unwrap().to_vec()));
            }
        }
        assert!(c.b.is_empty());
        (v, suites, comp, exts)
    }

    #[test]
    fn tls12_hello_layout() {
        let mut h = ClientHello::new(Version::Tls12, vec![0xC02F, 0x009C]);
        h.sni = Some("example.org".into());
        h.heartbeat = true;
        h.deflate = true;
        let (typ, rv, body) = hello_fields(&h.encode());
        assert_eq!((typ, rv), (CT_HANDSHAKE, 0x0301));
        let (v, suites, comp, exts) = parse_hello(&body);
        assert_eq!(v, 0x0303);
        assert_eq!(suites, vec![0xC02F, 0x009C, SCSV_RENEGOTIATION]);
        assert_eq!(comp, vec![1, 0]);
        let sni = &exts.iter().find(|(t, _)| *t == EXT_SERVER_NAME).unwrap().1;
        assert_eq!(&sni[..5], &[0, 14, 0, 0, 11]);
        assert_eq!(&sni[5..], b"example.org");
        assert!(exts.iter().any(|(t, d)| *t == EXT_HEARTBEAT && d == &[1]));
        assert!(exts.iter().any(|(t, _)| *t == EXT_SIGNATURE_ALGORITHMS));
        assert!(!exts.iter().any(|(t, _)| *t == EXT_SUPPORTED_VERSIONS));
    }

    #[test]
    fn hellos_are_padded_past_512_bytes() {
        let h = ClientHello::new(Version::Tls12, (1..40).collect());
        let rec = h.encode();
        let hs_len = rec.len() - 5;
        assert!(!(256..512).contains(&hs_len), "{hs_len}");
        let h = ClientHello::new(Version::Tls12, vec![1]);
        let hs_len = h.encode().len() - 5;
        assert!(!(256..512).contains(&hs_len), "{hs_len}");
    }

    #[test]
    fn tls13_hello_has_versions_and_shares() {
        let mut h = ClientHello::new(Version::Tls13, vec![0x1301]);
        h.key_shares = vec![(29, vec![9; 32])];
        h.groups = vec![29];
        let (_, rv, body) = hello_fields(&h.encode());
        assert_eq!(rv, 0x0301);
        let (v, suites, _, exts) = parse_hello(&body);
        assert_eq!(v, 0x0303);
        assert_eq!(suites, vec![0x1301]);
        let sv = &exts
            .iter()
            .find(|(t, _)| *t == EXT_SUPPORTED_VERSIONS)
            .unwrap()
            .1;
        assert_eq!(sv, &vec![2, 3, 4]);
        let ks = &exts.iter().find(|(t, _)| *t == EXT_KEY_SHARE).unwrap().1;
        assert_eq!(&ks[..6], &[0, 36, 0, 29, 0, 32]);
        assert!(!exts.iter().any(|(t, _)| *t == EXT_EC_POINT_FORMATS));
    }

    #[test]
    fn ssl3_hello_has_no_extensions_and_fallback_scsv() {
        let mut h = ClientHello::new(Version::Ssl3, vec![0x000A]);
        h.fallback_scsv = true;
        h.sni = Some("10.0.0.1".into());
        let (_, rv, body) = hello_fields(&h.encode());
        assert_eq!(rv, 0x0300);
        let (v, suites, _, exts) = parse_hello(&body);
        assert_eq!(v, 0x0300);
        assert_eq!(suites, vec![0x000A, SCSV_RENEGOTIATION, SCSV_FALLBACK]);
        assert!(exts.is_empty());
    }

    #[test]
    fn ip_addresses_are_not_sent_as_sni() {
        let mut h = ClientHello::new(Version::Tls12, vec![0x002F]);
        h.sni = Some("127.0.0.1".into());
        let (_, _, body) = hello_fields(&h.encode());
        let (_, _, _, exts) = parse_hello(&body);
        assert!(!exts.iter().any(|(t, _)| *t == EXT_SERVER_NAME));
    }

    /// A TLS 1.2 ServerHello as openssl s_server sends it:
    /// ECDHE-RSA-AES256-GCM-SHA384, renegotiation_info and ec_point_formats.
    const SERVER_HELLO_12: &[u8] = &[
        0x03, 0x03, // version
        0x5c, 0x1e, 0x2a, 0x44, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a,
        0x1b, 0x1c, // random
        0x00, // session id
        0xc0, 0x30, // cipher
        0x00, // compression
        0x00, 0x0d, // extensions
        0xff, 0x01, 0x00, 0x01, 0x00, // renegotiation_info
        0x00, 0x0b, 0x00, 0x04, 0x03, 0x00, 0x01, 0x02, // ec_point_formats
    ];

    #[test]
    fn parses_tls12_server_hello() {
        let sh = ServerHello::parse(SERVER_HELLO_12).unwrap();
        assert_eq!(sh.version, 0x0303);
        assert_eq!(sh.cipher, 0xC030);
        assert_eq!(sh.compression, 0);
        assert!(!sh.hrr);
        assert!(sh.secure_renegotiation());
        assert_eq!(sh.key_share_group(), None);
        assert!(ServerHello::parse(&SERVER_HELLO_12[..20]).is_err());
    }

    #[test]
    fn parses_hello_retry_request() {
        let mut b = vec![0x03, 0x03];
        b.extend_from_slice(&HRR_RANDOM);
        b.extend_from_slice(&[0, 0x13, 0x02, 0]);
        b.extend_from_slice(&[0, 12, 0, 43, 0, 2, 3, 4, 0, 51, 0, 2, 0, 24]);
        let sh = ServerHello::parse(&b).unwrap();
        assert!(sh.hrr);
        assert_eq!(sh.version, 0x0304);
        assert_eq!(sh.cipher, 0x1302);
        assert_eq!(sh.key_share_group(), Some(24));
        assert!(!sh.secure_renegotiation());
    }

    #[test]
    fn parses_server_hello_without_extensions() {
        let mut b = vec![0x03, 0x00];
        b.extend_from_slice(&[7; 32]);
        b.extend_from_slice(&[0, 0x00, 0x0A, 1]);
        let sh = ServerHello::parse(&b).unwrap();
        assert_eq!((sh.version, sh.cipher, sh.compression), (0x0300, 0x000A, 1));
        assert!(sh.extensions.is_empty());
    }

    #[test]
    fn parses_certificate_message() {
        let body = [0, 0, 10, 0, 0, 3, 1, 2, 3, 0, 0, 1, 9];
        assert_eq!(
            parse_certificates(&body).unwrap(),
            vec![vec![1, 2, 3], vec![9]]
        );
        assert!(parse_certificates(&[0, 0, 5, 0, 0, 9, 1]).is_err());
    }

    #[test]
    fn parses_ecdhe_key_exchange() {
        let mut b = vec![3, 0, 29, 32];
        b.extend_from_slice(&[5; 32]);
        b.extend_from_slice(&[0x08, 0x04, 0, 2, 1, 2]);
        let ske = parse_server_key_exchange(&b, Kx::Ecdhe, false, true).unwrap();
        assert_eq!(ske.params, KxParams::Ec { group: 29 });
        assert_eq!(ske.sigalg, Some(0x0804));
        let ske = parse_server_key_exchange(&b, Kx::Ecdhe, false, false).unwrap();
        assert_eq!(ske.sigalg, None);
        assert!(parse_server_key_exchange(&[1, 0, 23], Kx::Ecdhe, false, true).is_err());
    }

    #[test]
    fn parses_dhe_key_exchange() {
        // A 1024-bit prime: 128 bytes with the top bit set, and a
        // leading zero byte as some servers send it.
        let mut b = vec![0, 129, 0];
        b.extend_from_slice(&[0x80; 128]);
        b.extend_from_slice(&[0, 1, 2, 0, 1, 7]);
        let ske = parse_server_key_exchange(&b, Kx::Dhe, true, true).unwrap();
        assert_eq!(ske.params, KxParams::Dh { bits: 1024 });
        assert_eq!(ske.sigalg, None);
        let mut psk = vec![0, 2, b'h', b'i'];
        psk.extend_from_slice(&b);
        let ske = parse_server_key_exchange(&psk, Kx::DhePsk, false, true).unwrap();
        assert_eq!(ske.params, KxParams::Dh { bits: 1024 });
        assert!(parse_server_key_exchange(&b, Kx::Rsa, false, true).is_err());
    }

    #[test]
    fn bit_lengths() {
        assert_eq!(bit_length(&[0, 0, 1]), 1);
        assert_eq!(bit_length(&[0x7f, 0]), 15);
        assert_eq!(bit_length(&[0, 0]), 0);
    }

    #[test]
    fn reads_records_and_reassembles_handshakes() {
        // ServerHello split over two records, then Certificate and
        // ServerHelloDone in one record, then an alert.
        let mut hs = vec![HT_SERVER_HELLO, 0, 0, SERVER_HELLO_12.len() as u8];
        hs.extend_from_slice(SERVER_HELLO_12);
        let (a, b) = hs.split_at(10);
        let mut wire = record(CT_HANDSHAKE, 0x0303, a);
        wire.extend(record(CT_HANDSHAKE, 0x0303, b));
        let mut second = vec![
            HT_CERTIFICATE,
            0,
            0,
            3,
            0,
            0,
            0,
            HT_SERVER_HELLO_DONE,
            0,
            0,
            0,
        ];
        wire.extend(record(CT_HANDSHAKE, 0x0303, &std::mem::take(&mut second)));
        wire.extend(record(CT_HEARTBEAT, 0x0303, &[2, 0, 16, 1, 2]));
        wire.extend(record(CT_CHANGE_CIPHER_SPEC, 0x0303, &[1]));
        wire.extend(record(CT_APPLICATION_DATA, 0x0303, &[1, 2]));
        wire.extend(record(CT_ALERT, 0x0303, &[2, 40]));
        let mut r = RecordReader::new(&wire[..]);
        match r.read_message().unwrap() {
            Some(Message::Handshake { typ, body }) => {
                assert_eq!(typ, HT_SERVER_HELLO);
                assert_eq!(body, SERVER_HELLO_12);
            }
            m => panic!("{m:?}"),
        }
        assert_eq!(r.record_version, 0x0303);
        assert!(matches!(
            r.read_message().unwrap(),
            Some(Message::Handshake {
                typ: HT_CERTIFICATE,
                ..
            })
        ));
        assert!(matches!(
            r.read_message().unwrap(),
            Some(Message::Handshake {
                typ: HT_SERVER_HELLO_DONE,
                ..
            })
        ));
        assert_eq!(
            r.read_message().unwrap(),
            Some(Message::Heartbeat { len: 5 })
        );
        assert_eq!(r.read_message().unwrap(), Some(Message::ChangeCipherSpec));
        assert_eq!(
            r.read_message().unwrap(),
            Some(Message::ApplicationData { len: 2 })
        );
        assert_eq!(
            r.read_message().unwrap(),
            Some(Message::Alert { level: 2, desc: 40 })
        );
        assert_eq!(r.read_message().unwrap(), None);
    }

    #[test]
    fn rejects_non_tls_data() {
        let mut r = RecordReader::new(&b"HTTP/1.1 400 Bad Request\r\n"[..]);
        assert!(r.read_message().is_err());
        let mut r = RecordReader::new(&[22u8, 3, 3][..]);
        assert_eq!(r.read_message().unwrap(), None);
        let mut r = RecordReader::new(&[21u8, 3, 3, 0, 1, 2][..]);
        assert_eq!(r.read_message().unwrap(), None);
    }

    #[test]
    fn heartbeat_request_claims_more_than_it_sends() {
        assert_eq!(
            heartbeat_request(0x0303, 16),
            vec![24, 3, 3, 0, 3, 1, 0, 16]
        );
    }

    #[test]
    fn ssl2_hello_and_server_hello() {
        let h = ssl2_client_hello(&[0x0700C0, 0x010080]);
        assert_eq!(h[0], 0x80);
        assert_eq!(h[1] as usize, h.len() - 2);
        assert_eq!(&h[2..5], &[1, 0, 2]);
        assert_eq!(&h[5..7], &[0, 6]);
        assert_eq!(&h[11..17], &[7, 0, 0xC0, 1, 0, 0x80]);

        // SERVER-HELLO with a 2-byte "certificate" and two cipher kinds.
        let mut m = vec![4, 0, 1, 0, 2, 0, 2, 0, 6, 0, 16, 0xAA, 0xBB];
        m.extend_from_slice(&[1, 0, 0x80, 7, 0, 0xC0]);
        m.extend_from_slice(&[0; 16]);
        let mut rec = vec![0x80, m.len() as u8];
        rec.extend_from_slice(&m);
        assert_eq!(
            parse_ssl2_server_hello(&rec),
            Some(vec![0x010080, 0x0700C0])
        );
        assert_eq!(parse_ssl2_server_hello(&[0x15, 3, 0, 0, 2, 2, 40]), None);
        assert_eq!(parse_ssl2_server_hello(&rec[..8]), None);
    }

    #[test]
    fn alert_names() {
        assert_eq!(
            alert_name(ALERT_INAPPROPRIATE_FALLBACK),
            "inappropriate_fallback"
        );
        assert_eq!(alert_name(ALERT_HANDSHAKE_FAILURE), "handshake_failure");
        assert_eq!(alert_name(ALERT_PROTOCOL_VERSION), "protocol_version");
        assert_eq!(alert_name(250), "unknown");
        assert_eq!(ParseError("x").to_string(), "x");
    }
}
