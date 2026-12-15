//! Certificate details, parsed with x509-parser and named the way OpenSSL
//! (and so sslscan) names them.

use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

/// The public key of a certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Key {
    Rsa {
        bits: u32,
        modulus: Vec<u8>,
        exponent: u64,
    },
    Ec {
        curve: String,
        bits: u32,
    },
    Dsa {
        bits: u32,
    },
    Ed25519,
    Ed448,
    Other(String),
}

impl Key {
    /// Whether sslscan would flag the key as weak.
    pub fn weak(&self) -> bool {
        match self {
            Key::Rsa { bits, .. } | Key::Dsa { bits } => *bits < 2048,
            Key::Ec { bits, .. } => *bits < 112,
            _ => false,
        }
    }

    pub fn type_name(&self) -> &str {
        match self {
            Key::Rsa { .. } => "RSA",
            Key::Ec { .. } => "EC",
            Key::Dsa { .. } => "DSA",
            Key::Ed25519 => "ED25519",
            Key::Ed448 => "ED448",
            Key::Other(s) => s,
        }
    }
}

/// What the scan reports about one certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertInfo {
    pub pem: String,
    pub version: u32,
    pub serial: String,
    /// OpenSSL's name for the signature algorithm.
    pub sig_alg: String,
    pub key_alg: String,
    pub key: Key,
    /// The common name, or the whole name when there is none.
    pub subject: String,
    pub issuer: String,
    /// `/C=US/O=Example/CN=example.org`.
    pub subject_line: String,
    pub issuer_line: String,
    /// `DNS:example.org, IP Address:192.0.2.1`.
    pub altnames: Option<String>,
    pub self_signed: bool,
    pub not_before: i64,
    pub not_after: i64,
    /// (name, critical, value lines) for --show-certificate.
    pub extensions: Vec<(String, bool, Vec<String>)>,
}

impl CertInfo {
    pub fn not_yet_valid(&self, now: i64) -> bool {
        now < self.not_before
    }

    pub fn expired(&self, now: i64) -> bool {
        now > self.not_after
    }
}

/// The current time in seconds since the epoch.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Days since 1970-01-01 to (year, month, day), from Howard Hinnant's
/// civil_from_days.
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// A time the way OpenSSL prints it: `Jan  1 00:00:00 2021 GMT`.
pub fn openssl_time(t: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (y, m, d) = civil(t.div_euclid(86_400));
    let s = t.rem_euclid(86_400);
    format!(
        "{} {:>2} {:02}:{:02}:{:02} {} GMT",
        MONTHS[(m - 1) as usize],
        d,
        s / 3600,
        s / 60 % 60,
        s % 60,
        y
    )
}

/// Base64 with 64 character lines, for the PEM block.
fn pem(der: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for chunk in der.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                b64.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                b64.push('=');
            }
        }
    }
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----");
    out
}

/// OpenSSL's names for signature algorithm OIDs.
fn sig_alg_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.2" => "md2WithRSAEncryption",
        "1.2.840.113549.1.1.4" => "md5WithRSAEncryption",
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "rsassaPss",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.113549.1.1.14" => "sha224WithRSAEncryption",
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1",
        "1.2.840.10045.4.3.1" => "ecdsa-with-SHA224",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.2.840.10040.4.3" => "dsaWithSHA1",
        "2.16.840.1.101.3.4.3.1" => "dsa_with_SHA224",
        "2.16.840.1.101.3.4.3.2" => "dsa_with_SHA256",
        "1.3.101.112" => "ED25519",
        "1.3.101.113" => "ED448",
        other => return other.to_string(),
    }
    .to_string()
}

fn key_alg_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.1" => "rsaEncryption",
        "1.2.840.113549.1.1.10" => "rsassaPss",
        "1.2.840.10045.2.1" => "id-ecPublicKey",
        "1.2.840.10040.4.1" => "dsaEncryption",
        "1.3.101.112" => "ED25519",
        "1.3.101.113" => "ED448",
        other => return other.to_string(),
    }
    .to_string()
}

/// OpenSSL's curve names and their strength in bits.
fn curve(oid: &str) -> (String, u32) {
    let (name, bits) = match oid {
        "1.2.840.10045.3.1.7" => ("prime256v1", 128),
        "1.3.132.0.34" => ("secp384r1", 192),
        "1.3.132.0.35" => ("secp521r1", 256),
        "1.3.132.0.33" => ("secp224r1", 112),
        "1.2.840.10045.3.1.1" => ("prime192v1", 96),
        "1.3.132.0.10" => ("secp256k1", 128),
        "1.3.36.3.3.2.8.1.1.7" => ("brainpoolP256r1", 128),
        "1.3.36.3.3.2.8.1.1.11" => ("brainpoolP384r1", 192),
        "1.3.36.3.3.2.8.1.1.13" => ("brainpoolP512r1", 256),
        other => return (other.to_string(), 0),
    };
    (name.to_string(), bits)
}

/// Short names for distinguished name attributes.
fn attr_name(oid: &str) -> String {
    match oid {
        "2.5.4.3" => "CN",
        "2.5.4.5" => "serialNumber",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.9" => "street",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "1.2.840.113549.1.9.1" => "emailAddress",
        "0.9.2342.19200300.100.1.25" => "DC",
        other => return other.to_string(),
    }
    .to_string()
}

/// An attribute value as text. Strings that x509-parser does not decode
/// (such as T61String) are read as UTF-8.
fn attr_value(attr: &AttributeTypeAndValue) -> String {
    attr.as_str()
        .map(str::to_string)
        .unwrap_or_else(|_| String::from_utf8_lossy(attr.attr_value().data).into_owned())
}

fn name_line(name: &X509Name) -> String {
    let mut out = String::new();
    for rdn in name.iter() {
        for attr in rdn.iter() {
            out.push('/');
            out.push_str(&attr_name(&attr.attr_type().to_id_string()));
            out.push('=');
            out.push_str(&attr_value(attr));
        }
    }
    out
}

fn common_name(name: &X509Name) -> String {
    match name.iter_common_name().next() {
        Some(cn) => attr_value(cn),
        None => name_line(name),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn ip_string(b: &[u8]) -> String {
    match b.len() {
        4 => std::net::Ipv4Addr::from([b[0], b[1], b[2], b[3]]).to_string(),
        16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(b);
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => hex(b),
    }
}

fn general_name(n: &GeneralName) -> String {
    match n {
        GeneralName::DNSName(s) => format!("DNS:{s}"),
        GeneralName::RFC822Name(s) => format!("email:{s}"),
        GeneralName::URI(s) => format!("URI:{s}"),
        GeneralName::IPAddress(b) => format!("IP Address:{}", ip_string(b)),
        GeneralName::DirectoryName(d) => format!("DirName:{}", name_line(d)),
        other => format!("{other:?}"),
    }
}

/// An extension as OpenSSL prints it: its name and value lines.
fn extension(ext: &X509Extension) -> (String, Vec<String>) {
    match ext.parsed_extension() {
        ParsedExtension::SubjectKeyIdentifier(k) => {
            ("X509v3 Subject Key Identifier".into(), vec![hex(k.0)])
        }
        ParsedExtension::AuthorityKeyIdentifier(a) => (
            "X509v3 Authority Key Identifier".into(),
            a.key_identifier
                .as_ref()
                .map(|k| vec![hex(k.0)])
                .unwrap_or_default(),
        ),
        ParsedExtension::BasicConstraints(b) => {
            let mut v = if b.ca {
                "CA:TRUE".to_string()
            } else {
                "CA:FALSE".to_string()
            };
            if let Some(p) = b.path_len_constraint {
                v.push_str(&format!(", pathlen:{p}"));
            }
            ("X509v3 Basic Constraints".into(), vec![v])
        }
        ParsedExtension::SubjectAlternativeName(s) => (
            "X509v3 Subject Alternative Name".into(),
            vec![
                s.general_names
                    .iter()
                    .map(general_name)
                    .collect::<Vec<_>>()
                    .join(", "),
            ],
        ),
        ParsedExtension::KeyUsage(k) => {
            let names = [
                (k.digital_signature(), "Digital Signature"),
                (k.non_repudiation(), "Non Repudiation"),
                (k.key_encipherment(), "Key Encipherment"),
                (k.data_encipherment(), "Data Encipherment"),
                (k.key_agreement(), "Key Agreement"),
                (k.key_cert_sign(), "Certificate Sign"),
                (k.crl_sign(), "CRL Sign"),
                (k.encipher_only(), "Encipher Only"),
                (k.decipher_only(), "Decipher Only"),
            ];
            let v: Vec<&str> = names
                .iter()
                .filter(|(on, _)| *on)
                .map(|(_, n)| *n)
                .collect();
            ("X509v3 Key Usage".into(), vec![v.join(", ")])
        }
        ParsedExtension::ExtendedKeyUsage(e) => {
            let mut v = Vec::new();
            if e.server_auth {
                v.push("TLS Web Server Authentication".to_string());
            }
            if e.client_auth {
                v.push("TLS Web Client Authentication".to_string());
            }
            if e.code_signing {
                v.push("Code Signing".to_string());
            }
            if e.email_protection {
                v.push("E-mail Protection".to_string());
            }
            if e.ocsp_signing {
                v.push("OCSP Signing".to_string());
            }
            v.extend(e.other.iter().map(|o| o.to_id_string()));
            ("X509v3 Extended Key Usage".into(), vec![v.join(", ")])
        }
        _ => (ext.oid.to_id_string(), vec![hex(ext.value)]),
    }
}

/// Parses a DER certificate.
pub fn parse(der: &[u8]) -> Result<CertInfo, String> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|e| format!("bad certificate: {e}"))?;
    let spki = cert.public_key();
    let key_oid = spki.algorithm.algorithm.to_id_string();
    let key = match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => {
            let modulus: Vec<u8> = rsa
                .modulus
                .iter()
                .copied()
                .skip_while(|b| *b == 0)
                .collect();
            let bits = (modulus.len() * 8) as u32
                - modulus.first().map(|b| b.leading_zeros()).unwrap_or(8);
            let exponent = rsa
                .exponent
                .iter()
                .fold(0u64, |acc, b| acc.wrapping_shl(8) | u64::from(*b));
            Key::Rsa {
                bits,
                modulus,
                exponent,
            }
        }
        Ok(PublicKey::EC(_)) => {
            let curve_oid = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|o| o.to_id_string())
                .unwrap_or_default();
            let (curve, bits) = curve(&curve_oid);
            Key::Ec { curve, bits }
        }
        Ok(PublicKey::DSA(y)) => Key::Dsa {
            bits: (y.len() * 8) as u32,
        },
        _ if key_oid == "1.3.101.112" => Key::Ed25519,
        _ if key_oid == "1.3.101.113" => Key::Ed448,
        _ => Key::Other(key_alg_name(&key_oid)),
    };
    let altnames = match cert.subject_alternative_name() {
        Ok(Some(san)) if !san.value.general_names.is_empty() => Some(
            san.value
                .general_names
                .iter()
                .map(general_name)
                .collect::<Vec<_>>()
                .join(", "),
        ),
        _ => None,
    };
    let extensions = cert
        .extensions()
        .iter()
        .map(|e| {
            let (name, lines) = extension(e);
            (name, e.critical, lines)
        })
        .collect();
    Ok(CertInfo {
        pem: pem(der),
        version: cert.version().0,
        serial: cert.raw_serial_as_string(),
        sig_alg: sig_alg_name(&cert.signature_algorithm.algorithm.to_id_string()),
        key_alg: key_alg_name(&key_oid),
        key,
        subject: common_name(cert.subject()),
        issuer: common_name(cert.issuer()),
        subject_line: name_line(cert.subject()),
        issuer_line: name_line(cert.issuer()),
        altnames,
        self_signed: cert.subject().as_raw() == cert.issuer().as_raw(),
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
        extensions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make(params: rcgen::CertificateParams, key: &rcgen::KeyPair) -> Vec<u8> {
        params.self_signed(key).unwrap().der().to_vec()
    }

    #[test]
    fn times_like_openssl() {
        assert_eq!(openssl_time(0), "Jan  1 00:00:00 1970 GMT");
        assert_eq!(openssl_time(1_609_459_200), "Jan  1 00:00:00 2021 GMT");
        assert_eq!(openssl_time(1_797_345_019), "Dec 15 14:30:19 2026 GMT");
        assert_eq!(openssl_time(951_782_400), "Feb 29 00:00:00 2000 GMT");
        assert_eq!(openssl_time(-86_400), "Dec 31 00:00:00 1969 GMT");
    }

    #[test]
    fn pem_encoding() {
        assert_eq!(
            pem(b"Man"),
            "-----BEGIN CERTIFICATE-----\nTWFu\n-----END CERTIFICATE-----"
        );
        assert!(pem(b"Ma").contains("TWE=\n"));
        assert!(pem(b"M").contains("TQ==\n"));
        let long = pem(&[0u8; 100]);
        assert_eq!(long.lines().nth(1).unwrap().len(), 64);
    }

    #[test]
    fn names() {
        assert_eq!(
            sig_alg_name("1.2.840.113549.1.1.5"),
            "sha1WithRSAEncryption"
        );
        assert_eq!(sig_alg_name("1.2.840.10045.4.3.2"), "ecdsa-with-SHA256");
        assert_eq!(sig_alg_name("1.2.3"), "1.2.3");
        assert_eq!(key_alg_name("1.2.840.10045.2.1"), "id-ecPublicKey");
        assert_eq!(curve("1.3.132.0.34"), ("secp384r1".into(), 192));
        assert_eq!(curve("1.2.3").1, 0);
        assert_eq!(attr_name("2.5.4.10"), "O");
        assert_eq!(ip_string(&[127, 0, 0, 1]), "127.0.0.1");
        assert_eq!(
            ip_string(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            "::1"
        );
        assert_eq!(ip_string(&[1, 2]), "01:02");
    }

    #[test]
    fn ecdsa_self_signed() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "localhost");
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "Test");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(1));
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyCertSign,
        ];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        let info = parse(&make(params, &key)).unwrap();
        assert_eq!(info.sig_alg, "ecdsa-with-SHA256");
        assert_eq!(
            info.key,
            Key::Ec {
                curve: "prime256v1".into(),
                bits: 128
            }
        );
        assert_eq!(info.key.type_name(), "EC");
        assert!(!info.key.weak());
        assert_eq!(info.subject, "localhost");
        assert_eq!(info.issuer, "localhost");
        assert!(info.subject_line.contains("/CN=localhost"));
        assert!(info.subject_line.contains("/O=Test"));
        assert_eq!(
            info.altnames.as_deref(),
            Some("DNS:localhost, IP Address:127.0.0.1")
        );
        assert!(info.self_signed);
        assert!(info.expired(now()));
        assert!(!info.not_yet_valid(now()));
        assert_eq!(openssl_time(info.not_after), "Jan  1 00:00:00 2021 GMT");
        assert_eq!(info.version, 2);
        assert!(info.pem.starts_with("-----BEGIN CERTIFICATE-----\nMII"));
        let names: Vec<&str> = info.extensions.iter().map(|e| e.0.as_str()).collect();
        assert!(names.contains(&"X509v3 Basic Constraints"));
        assert!(names.contains(&"X509v3 Key Usage"));
        assert!(names.contains(&"X509v3 Extended Key Usage"));
        assert!(names.contains(&"X509v3 Subject Alternative Name"));
        let bc = info
            .extensions
            .iter()
            .find(|e| e.0 == "X509v3 Basic Constraints")
            .unwrap();
        assert_eq!(bc.2, vec!["CA:TRUE, pathlen:1".to_string()]);
        let ku = info
            .extensions
            .iter()
            .find(|e| e.0 == "X509v3 Key Usage")
            .unwrap();
        assert_eq!(
            ku.2,
            vec!["Digital Signature, Certificate Sign".to_string()]
        );
    }

    #[test]
    fn ed25519_and_no_common_name() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "Only Org");
        let info = parse(&make(params, &key)).unwrap();
        assert_eq!(info.sig_alg, "ED25519");
        assert_eq!(info.key, Key::Ed25519);
        assert_eq!(info.subject, "/O=Only Org");
        assert_eq!(info.altnames, None);
        assert!(parse(b"not a certificate").is_err());
    }

    #[test]
    fn teletex_common_name() {
        // Some older CA-issued certificates use T61String for the CN.
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(
            rcgen::DnType::OrganizationalUnitName,
            "Domain Control Validated",
        );
        params.distinguished_name.push(
            rcgen::DnType::CommonName,
            rcgen::DnValue::TeletexString("*.example.org".try_into().unwrap()),
        );
        let info = parse(&make(params, &key)).unwrap();
        assert_eq!(info.subject, "*.example.org");
        assert_eq!(
            info.subject_line,
            "/OU=Domain Control Validated/CN=*.example.org"
        );
        assert_eq!(
            info.key,
            Key::Ec {
                curve: "prime256v1".into(),
                bits: 128
            }
        );
    }

    #[test]
    fn rsa_key_details() {
        let key = Key::Rsa {
            bits: 1024,
            modulus: vec![],
            exponent: 65537,
        };
        assert!(key.weak());
        assert_eq!(key.type_name(), "RSA");
        assert!(Key::Dsa { bits: 1024 }.weak());
        assert!(
            Key::Ec {
                curve: "x".into(),
                bits: 80
            }
            .weak()
        );
        assert_eq!(Key::Ed448.type_name(), "ED448");
        assert_eq!(Key::Other("foo".into()).type_name(), "foo");
        assert_eq!(Key::Dsa { bits: 2048 }.type_name(), "DSA");
    }
}
