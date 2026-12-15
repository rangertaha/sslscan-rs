//! Cipher suites, key exchange groups and signature algorithms, with the
//! OpenSSL and IANA names and strengths sslscan prints.
//!
//! The suites for SSLv3 to TLS 1.2 are in the order OpenSSL lists
//! `ALL:COMPLEMENTOFALL` (strongest first), followed by older suites that
//! current OpenSSL no longer builds. That order is the order a ClientHello
//! offers them in, so a server that follows the client's preference reports
//! its suites in the same order as sslscan does.

use crate::Version;

/// How a suite agrees on keys, as far as the scanner needs to know: which
/// ServerKeyExchange layout to expect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kx {
    /// TLS 1.3: negotiated separately.
    Any,
    Rsa,
    /// Ephemeral Diffie-Hellman (DHE, EDH, ADH).
    Dhe,
    /// Static Diffie-Hellman certificates.
    Dh,
    /// Ephemeral elliptic curve Diffie-Hellman (ECDHE, AECDH).
    Ecdhe,
    /// Static ECDH certificates.
    Ecdh,
    Psk,
    DhePsk,
    EcdhePsk,
    RsaPsk,
    Srp,
    Gost,
}

/// One cipher suite.
#[derive(Debug, PartialEq, Eq)]
pub struct Suite {
    pub id: u16,
    /// OpenSSL's name, as sslscan prints it.
    pub name: &'static str,
    /// The IANA name, for `--iana-names`.
    pub iana: &'static str,
    /// Symmetric strength in bits, as sslscan prints it.
    pub bits: u16,
    /// The oldest version the suite can be used with.
    pub min: Version,
    pub kx: Kx,
    /// No server authentication (ADH, AECDH).
    pub anon: bool,
}

impl Suite {
    pub fn display_name(&self, iana: bool) -> &'static str {
        if iana { self.iana } else { self.name }
    }

    /// Whether a ClientHello for `v` can offer this suite.
    pub fn usable(&self, v: Version) -> bool {
        match v {
            Version::Tls13 => self.min == Version::Tls13,
            Version::Ssl2 => false,
            _ => self.min != Version::Tls13 && self.min <= v,
        }
    }

    /// sslscan's strength label, also used for the colour of the name.
    pub fn strength(&self, v: Version) -> Strength {
        strength(self.name, v)
    }
}

/// sslscan's rating of a cipher suite, from its OpenSSL or IANA name.
pub fn strength(name: &str, v: Version) -> Strength {
    if name.contains("NULL") {
        Strength::Null
    } else if name.contains("ADH") || name.contains("AECDH") || name.contains("_anon_") {
        Strength::Anonymous
    } else if name.contains("EXP") {
        Strength::Weak
    } else if name.contains("RC4") || name.contains("DES") {
        Strength::Medium
    } else if v == Version::Tls13
        || ((name.contains("CHACHA20") || name.contains("GCM")) && name.contains("DHE"))
    {
        Strength::Strong
    } else {
        Strength::Acceptable
    }
}

/// sslscan's rating of a cipher suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strength {
    Null,
    Anonymous,
    Weak,
    Medium,
    Strong,
    Acceptable,
}

impl Strength {
    pub fn as_str(self) -> &'static str {
        match self {
            Strength::Null => "null",
            Strength::Anonymous => "anonymous",
            Strength::Weak => "weak",
            Strength::Medium => "medium",
            Strength::Strong => "strong",
            Strength::Acceptable => "acceptable",
        }
    }
}

const SSL3: Version = Version::Ssl3;
const TLS10: Version = Version::Tls10;
const TLS12: Version = Version::Tls12;
const TLS13: Version = Version::Tls13;

const fn s(
    id: u16,
    name: &'static str,
    iana: &'static str,
    bits: u16,
    min: Version,
    kx: Kx,
    anon: bool,
) -> Suite {
    Suite {
        id,
        name,
        iana,
        bits,
        min,
        kx,
        anon,
    }
}

/// TLS 1.3 suites, in the order they are offered.
pub static TLS13_SUITES: &[Suite] = &[
    s(
        0x1301,
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_128_GCM_SHA256",
        128,
        TLS13,
        Kx::Any,
        false,
    ),
    s(
        0x1302,
        "TLS_AES_256_GCM_SHA384",
        "TLS_AES_256_GCM_SHA384",
        256,
        TLS13,
        Kx::Any,
        false,
    ),
    s(
        0x1303,
        "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_CHACHA20_POLY1305_SHA256",
        256,
        TLS13,
        Kx::Any,
        false,
    ),
    s(
        0x1304,
        "TLS_AES_128_CCM_SHA256",
        "TLS_AES_128_CCM_SHA256",
        128,
        TLS13,
        Kx::Any,
        false,
    ),
    s(
        0x1305,
        "TLS_AES_128_CCM_8_SHA256",
        "TLS_AES_128_CCM_8_SHA256",
        64,
        TLS13,
        Kx::Any,
        false,
    ),
];

/// SSLv3 to TLS 1.2 suites, in the order they are offered.
pub static SUITES: &[Suite] = &[
    s(
        0xC02C,
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        256,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC030,
        "ECDHE-RSA-AES256-GCM-SHA384",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        256,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0x00A3,
        "DHE-DSS-AES256-GCM-SHA384",
        "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384",
        256,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0x009F,
        "DHE-RSA-AES256-GCM-SHA384",
        "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
        256,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0xCCA9,
        "ECDHE-ECDSA-CHACHA20-POLY1305",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        256,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xCCA8,
        "ECDHE-RSA-CHACHA20-POLY1305",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        256,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xCCAA,
        "DHE-RSA-CHACHA20-POLY1305",
        "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        256,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0xC0AD,
        "ECDHE-ECDSA-AES256-CCM",
        "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
        256,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC09F,
        "DHE-RSA-AES256-CCM",
        "TLS_DHE_RSA_WITH_AES_256_CCM",
        256,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0xC05D,
        "ECDHE-ECDSA-ARIA256-GCM-SHA384",
        "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384",
        256,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC061,
        "ECDHE-ARIA256-GCM-SHA384",
        "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384",
        256,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC057,
        "DHE-DSS-ARIA256-GCM-SHA384",
        "TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384",
        256,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0xC053,
        "DHE-RSA-ARIA256-GCM-SHA384",
        "TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384",
        256,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0x00A7,
        "ADH-AES256-GCM-SHA384",
        "TLS_DH_anon_WITH_AES_256_GCM_SHA384",
        256,
        TLS12,
        Kx::Dhe,
        true,
    ),
    s(
        0xC02B,
        "ECDHE-ECDSA-AES128-GCM-SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        128,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC02F,
        "ECDHE-RSA-AES128-GCM-SHA256",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        128,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0x00A2,
        "DHE-DSS-AES128-GCM-SHA256",
        "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256",
        128,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0x009E,
        "DHE-RSA-AES128-GCM-SHA256",
        "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
        128,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0xC0AC,
        "ECDHE-ECDSA-AES128-CCM",
        "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
        128,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC09E,
        "DHE-RSA-AES128-CCM",
        "TLS_DHE_RSA_WITH_AES_128_CCM",
        128,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0xC05C,
        "ECDHE-ECDSA-ARIA128-GCM-SHA256",
        "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256",
        128,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC060,
        "ECDHE-ARIA128-GCM-SHA256",
        "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256",
        128,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC056,
        "DHE-DSS-ARIA128-GCM-SHA256",
        "TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256",
        128,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0xC052,
        "DHE-RSA-ARIA128-GCM-SHA256",
        "TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256",
        128,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0x00A6,
        "ADH-AES128-GCM-SHA256",
        "TLS_DH_anon_WITH_AES_128_GCM_SHA256",
        128,
        TLS12,
        Kx::Dhe,
        true,
    ),
    s(
        0xC0AF,
        "ECDHE-ECDSA-AES256-CCM8",
        "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
        64,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC0AE,
        "ECDHE-ECDSA-AES128-CCM8",
        "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
        64,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC0A3,
        "DHE-RSA-AES256-CCM8",
        "TLS_DHE_RSA_WITH_AES_256_CCM_8",
        64,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0xC0A2,
        "DHE-RSA-AES128-CCM8",
        "TLS_DHE_RSA_WITH_AES_128_CCM_8",
        64,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0xC024,
        "ECDHE-ECDSA-AES256-SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
        256,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC028,
        "ECDHE-RSA-AES256-SHA384",
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        256,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0x006B,
        "DHE-RSA-AES256-SHA256",
        "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
        256,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0x006A,
        "DHE-DSS-AES256-SHA256",
        "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256",
        256,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0xC073,
        "ECDHE-ECDSA-CAMELLIA256-SHA384",
        "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",
        256,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC077,
        "ECDHE-RSA-CAMELLIA256-SHA384",
        "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384",
        256,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0x00C4,
        "DHE-RSA-CAMELLIA256-SHA256",
        "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256",
        256,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0x00C3,
        "DHE-DSS-CAMELLIA256-SHA256",
        "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256",
        256,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0x006D,
        "ADH-AES256-SHA256",
        "TLS_DH_anon_WITH_AES_256_CBC_SHA256",
        256,
        TLS12,
        Kx::Dhe,
        true,
    ),
    s(
        0x00C5,
        "ADH-CAMELLIA256-SHA256",
        "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256",
        256,
        TLS12,
        Kx::Dhe,
        true,
    ),
    s(
        0xC023,
        "ECDHE-ECDSA-AES128-SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        128,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC027,
        "ECDHE-RSA-AES128-SHA256",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        128,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0x0067,
        "DHE-RSA-AES128-SHA256",
        "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
        128,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0x0040,
        "DHE-DSS-AES128-SHA256",
        "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256",
        128,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0xC072,
        "ECDHE-ECDSA-CAMELLIA128-SHA256",
        "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",
        128,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC076,
        "ECDHE-RSA-CAMELLIA128-SHA256",
        "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
        128,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0x00BE,
        "DHE-RSA-CAMELLIA128-SHA256",
        "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
        128,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0x00BD,
        "DHE-DSS-CAMELLIA128-SHA256",
        "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256",
        128,
        TLS12,
        Kx::Dhe,
        false,
    ),
    s(
        0x006C,
        "ADH-AES128-SHA256",
        "TLS_DH_anon_WITH_AES_128_CBC_SHA256",
        128,
        TLS12,
        Kx::Dhe,
        true,
    ),
    s(
        0x00BF,
        "ADH-CAMELLIA128-SHA256",
        "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256",
        128,
        TLS12,
        Kx::Dhe,
        true,
    ),
    s(
        0xC00A,
        "ECDHE-ECDSA-AES256-SHA",
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        256,
        TLS10,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC014,
        "ECDHE-RSA-AES256-SHA",
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        256,
        TLS10,
        Kx::Ecdhe,
        false,
    ),
    s(
        0x0039,
        "DHE-RSA-AES256-SHA",
        "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
        256,
        SSL3,
        Kx::Dhe,
        false,
    ),
    s(
        0x0038,
        "DHE-DSS-AES256-SHA",
        "TLS_DHE_DSS_WITH_AES_256_CBC_SHA",
        256,
        SSL3,
        Kx::Dhe,
        false,
    ),
    s(
        0x0088,
        "DHE-RSA-CAMELLIA256-SHA",
        "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA",
        256,
        SSL3,
        Kx::Dhe,
        false,
    ),
    s(
        0x0087,
        "DHE-DSS-CAMELLIA256-SHA",
        "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA",
        256,
        SSL3,
        Kx::Dhe,
        false,
    ),
    s(
        0xC019,
        "AECDH-AES256-SHA",
        "TLS_ECDH_anon_WITH_AES_256_CBC_SHA",
        256,
        TLS10,
        Kx::Ecdhe,
        true,
    ),
    s(
        0x003A,
        "ADH-AES256-SHA",
        "TLS_DH_anon_WITH_AES_256_CBC_SHA",
        256,
        SSL3,
        Kx::Dhe,
        true,
    ),
    s(
        0x0089,
        "ADH-CAMELLIA256-SHA",
        "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA",
        256,
        SSL3,
        Kx::Dhe,
        true,
    ),
    s(
        0xC009,
        "ECDHE-ECDSA-AES128-SHA",
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        128,
        TLS10,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC013,
        "ECDHE-RSA-AES128-SHA",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        128,
        TLS10,
        Kx::Ecdhe,
        false,
    ),
    s(
        0x0033,
        "DHE-RSA-AES128-SHA",
        "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
        128,
        SSL3,
        Kx::Dhe,
        false,
    ),
    s(
        0x0032,
        "DHE-DSS-AES128-SHA",
        "TLS_DHE_DSS_WITH_AES_128_CBC_SHA",
        128,
        SSL3,
        Kx::Dhe,
        false,
    ),
    s(
        0x009A,
        "DHE-RSA-SEED-SHA",
        "TLS_DHE_RSA_WITH_SEED_CBC_SHA",
        128,
        SSL3,
        Kx::Dhe,
        false,
    ),
    s(
        0x0099,
        "DHE-DSS-SEED-SHA",
        "TLS_DHE_DSS_WITH_SEED_CBC_SHA",
        128,
        SSL3,
        Kx::Dhe,
        false,
    ),
    s(
        0x0045,
        "DHE-RSA-CAMELLIA128-SHA",
        "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA",
        128,
        SSL3,
        Kx::Dhe,
        false,
    ),
    s(
        0x0044,
        "DHE-DSS-CAMELLIA128-SHA",
        "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA",
        128,
        SSL3,
        Kx::Dhe,
        false,
    ),
    s(
        0xC018,
        "AECDH-AES128-SHA",
        "TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
        128,
        TLS10,
        Kx::Ecdhe,
        true,
    ),
    s(
        0x0034,
        "ADH-AES128-SHA",
        "TLS_DH_anon_WITH_AES_128_CBC_SHA",
        128,
        SSL3,
        Kx::Dhe,
        true,
    ),
    s(
        0x009B,
        "ADH-SEED-SHA",
        "TLS_DH_anon_WITH_SEED_CBC_SHA",
        128,
        SSL3,
        Kx::Dhe,
        true,
    ),
    s(
        0x0046,
        "ADH-CAMELLIA128-SHA",
        "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA",
        128,
        SSL3,
        Kx::Dhe,
        true,
    ),
    s(
        0x00AD,
        "RSA-PSK-AES256-GCM-SHA384",
        "TLS_RSA_PSK_WITH_AES_256_GCM_SHA384",
        256,
        TLS12,
        Kx::RsaPsk,
        false,
    ),
    s(
        0x00AB,
        "DHE-PSK-AES256-GCM-SHA384",
        "TLS_DHE_PSK_WITH_AES_256_GCM_SHA384",
        256,
        TLS12,
        Kx::DhePsk,
        false,
    ),
    s(
        0xCCAE,
        "RSA-PSK-CHACHA20-POLY1305",
        "TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256",
        256,
        TLS12,
        Kx::RsaPsk,
        false,
    ),
    s(
        0xCCAD,
        "DHE-PSK-CHACHA20-POLY1305",
        "TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
        256,
        TLS12,
        Kx::DhePsk,
        false,
    ),
    s(
        0xCCAC,
        "ECDHE-PSK-CHACHA20-POLY1305",
        "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
        256,
        TLS12,
        Kx::EcdhePsk,
        false,
    ),
    s(
        0xC0A7,
        "DHE-PSK-AES256-CCM",
        "TLS_DHE_PSK_WITH_AES_256_CCM",
        256,
        TLS12,
        Kx::DhePsk,
        false,
    ),
    s(
        0xC06F,
        "RSA-PSK-ARIA256-GCM-SHA384",
        "TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384",
        256,
        TLS12,
        Kx::RsaPsk,
        false,
    ),
    s(
        0xC06D,
        "DHE-PSK-ARIA256-GCM-SHA384",
        "TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384",
        256,
        TLS12,
        Kx::DhePsk,
        false,
    ),
    s(
        0x009D,
        "AES256-GCM-SHA384",
        "TLS_RSA_WITH_AES_256_GCM_SHA384",
        256,
        TLS12,
        Kx::Rsa,
        false,
    ),
    s(
        0xC09D,
        "AES256-CCM",
        "TLS_RSA_WITH_AES_256_CCM",
        256,
        TLS12,
        Kx::Rsa,
        false,
    ),
    s(
        0xC051,
        "ARIA256-GCM-SHA384",
        "TLS_RSA_WITH_ARIA_256_GCM_SHA384",
        256,
        TLS12,
        Kx::Rsa,
        false,
    ),
    s(
        0x00A9,
        "PSK-AES256-GCM-SHA384",
        "TLS_PSK_WITH_AES_256_GCM_SHA384",
        256,
        TLS12,
        Kx::Psk,
        false,
    ),
    s(
        0xCCAB,
        "PSK-CHACHA20-POLY1305",
        "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256",
        256,
        TLS12,
        Kx::Psk,
        false,
    ),
    s(
        0xC0A5,
        "PSK-AES256-CCM",
        "TLS_PSK_WITH_AES_256_CCM",
        256,
        TLS12,
        Kx::Psk,
        false,
    ),
    s(
        0xC06B,
        "PSK-ARIA256-GCM-SHA384",
        "TLS_PSK_WITH_ARIA_256_GCM_SHA384",
        256,
        TLS12,
        Kx::Psk,
        false,
    ),
    s(
        0x00AC,
        "RSA-PSK-AES128-GCM-SHA256",
        "TLS_RSA_PSK_WITH_AES_128_GCM_SHA256",
        128,
        TLS12,
        Kx::RsaPsk,
        false,
    ),
    s(
        0x00AA,
        "DHE-PSK-AES128-GCM-SHA256",
        "TLS_DHE_PSK_WITH_AES_128_GCM_SHA256",
        128,
        TLS12,
        Kx::DhePsk,
        false,
    ),
    s(
        0xC0A6,
        "DHE-PSK-AES128-CCM",
        "TLS_DHE_PSK_WITH_AES_128_CCM",
        128,
        TLS12,
        Kx::DhePsk,
        false,
    ),
    s(
        0xC06E,
        "RSA-PSK-ARIA128-GCM-SHA256",
        "TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256",
        128,
        TLS12,
        Kx::RsaPsk,
        false,
    ),
    s(
        0xC06C,
        "DHE-PSK-ARIA128-GCM-SHA256",
        "TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256",
        128,
        TLS12,
        Kx::DhePsk,
        false,
    ),
    s(
        0x009C,
        "AES128-GCM-SHA256",
        "TLS_RSA_WITH_AES_128_GCM_SHA256",
        128,
        TLS12,
        Kx::Rsa,
        false,
    ),
    s(
        0xC09C,
        "AES128-CCM",
        "TLS_RSA_WITH_AES_128_CCM",
        128,
        TLS12,
        Kx::Rsa,
        false,
    ),
    s(
        0xC050,
        "ARIA128-GCM-SHA256",
        "TLS_RSA_WITH_ARIA_128_GCM_SHA256",
        128,
        TLS12,
        Kx::Rsa,
        false,
    ),
    s(
        0x00A8,
        "PSK-AES128-GCM-SHA256",
        "TLS_PSK_WITH_AES_128_GCM_SHA256",
        128,
        TLS12,
        Kx::Psk,
        false,
    ),
    s(
        0xC0A4,
        "PSK-AES128-CCM",
        "TLS_PSK_WITH_AES_128_CCM",
        128,
        TLS12,
        Kx::Psk,
        false,
    ),
    s(
        0xC06A,
        "PSK-ARIA128-GCM-SHA256",
        "TLS_PSK_WITH_ARIA_128_GCM_SHA256",
        128,
        TLS12,
        Kx::Psk,
        false,
    ),
    s(
        0xC0AB,
        "DHE-PSK-AES256-CCM8",
        "TLS_PSK_DHE_WITH_AES_256_CCM_8",
        64,
        TLS12,
        Kx::DhePsk,
        false,
    ),
    s(
        0xC0AA,
        "DHE-PSK-AES128-CCM8",
        "TLS_PSK_DHE_WITH_AES_128_CCM_8",
        64,
        TLS12,
        Kx::DhePsk,
        false,
    ),
    s(
        0xC0A1,
        "AES256-CCM8",
        "TLS_RSA_WITH_AES_256_CCM_8",
        64,
        TLS12,
        Kx::Rsa,
        false,
    ),
    s(
        0xC0A0,
        "AES128-CCM8",
        "TLS_RSA_WITH_AES_128_CCM_8",
        64,
        TLS12,
        Kx::Rsa,
        false,
    ),
    s(
        0xC0A9,
        "PSK-AES256-CCM8",
        "TLS_PSK_WITH_AES_256_CCM_8",
        64,
        TLS12,
        Kx::Psk,
        false,
    ),
    s(
        0xC0A8,
        "PSK-AES128-CCM8",
        "TLS_PSK_WITH_AES_128_CCM_8",
        64,
        TLS12,
        Kx::Psk,
        false,
    ),
    s(
        0x003D,
        "AES256-SHA256",
        "TLS_RSA_WITH_AES_256_CBC_SHA256",
        256,
        TLS12,
        Kx::Rsa,
        false,
    ),
    s(
        0x00C0,
        "CAMELLIA256-SHA256",
        "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256",
        256,
        TLS12,
        Kx::Rsa,
        false,
    ),
    s(
        0x003C,
        "AES128-SHA256",
        "TLS_RSA_WITH_AES_128_CBC_SHA256",
        128,
        TLS12,
        Kx::Rsa,
        false,
    ),
    s(
        0x00BA,
        "CAMELLIA128-SHA256",
        "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256",
        128,
        TLS12,
        Kx::Rsa,
        false,
    ),
    s(
        0xC038,
        "ECDHE-PSK-AES256-CBC-SHA384",
        "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384",
        256,
        TLS10,
        Kx::EcdhePsk,
        false,
    ),
    s(
        0xC036,
        "ECDHE-PSK-AES256-CBC-SHA",
        "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA",
        256,
        TLS10,
        Kx::EcdhePsk,
        false,
    ),
    s(
        0xC022,
        "SRP-DSS-AES-256-CBC-SHA",
        "TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA",
        256,
        SSL3,
        Kx::Srp,
        false,
    ),
    s(
        0xC021,
        "SRP-RSA-AES-256-CBC-SHA",
        "TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA",
        256,
        SSL3,
        Kx::Srp,
        false,
    ),
    s(
        0xC020,
        "SRP-AES-256-CBC-SHA",
        "TLS_SRP_SHA_WITH_AES_256_CBC_SHA",
        256,
        SSL3,
        Kx::Srp,
        false,
    ),
    s(
        0x00B7,
        "RSA-PSK-AES256-CBC-SHA384",
        "TLS_RSA_PSK_WITH_AES_256_CBC_SHA384",
        256,
        TLS10,
        Kx::RsaPsk,
        false,
    ),
    s(
        0x00B3,
        "DHE-PSK-AES256-CBC-SHA384",
        "TLS_DHE_PSK_WITH_AES_256_CBC_SHA384",
        256,
        TLS10,
        Kx::DhePsk,
        false,
    ),
    s(
        0x0095,
        "RSA-PSK-AES256-CBC-SHA",
        "TLS_RSA_PSK_WITH_AES_256_CBC_SHA",
        256,
        SSL3,
        Kx::RsaPsk,
        false,
    ),
    s(
        0x0091,
        "DHE-PSK-AES256-CBC-SHA",
        "TLS_DHE_PSK_WITH_AES_256_CBC_SHA",
        256,
        SSL3,
        Kx::DhePsk,
        false,
    ),
    s(
        0xC09B,
        "ECDHE-PSK-CAMELLIA256-SHA384",
        "TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384",
        256,
        TLS10,
        Kx::EcdhePsk,
        false,
    ),
    s(
        0xC099,
        "RSA-PSK-CAMELLIA256-SHA384",
        "TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384",
        256,
        TLS10,
        Kx::RsaPsk,
        false,
    ),
    s(
        0xC097,
        "DHE-PSK-CAMELLIA256-SHA384",
        "TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384",
        256,
        TLS10,
        Kx::DhePsk,
        false,
    ),
    s(
        0x0035,
        "AES256-SHA",
        "TLS_RSA_WITH_AES_256_CBC_SHA",
        256,
        SSL3,
        Kx::Rsa,
        false,
    ),
    s(
        0x0084,
        "CAMELLIA256-SHA",
        "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
        256,
        SSL3,
        Kx::Rsa,
        false,
    ),
    s(
        0x00AF,
        "PSK-AES256-CBC-SHA384",
        "TLS_PSK_WITH_AES_256_CBC_SHA384",
        256,
        TLS10,
        Kx::Psk,
        false,
    ),
    s(
        0x008D,
        "PSK-AES256-CBC-SHA",
        "TLS_PSK_WITH_AES_256_CBC_SHA",
        256,
        SSL3,
        Kx::Psk,
        false,
    ),
    s(
        0xC095,
        "PSK-CAMELLIA256-SHA384",
        "TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384",
        256,
        TLS10,
        Kx::Psk,
        false,
    ),
    s(
        0xC037,
        "ECDHE-PSK-AES128-CBC-SHA256",
        "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256",
        128,
        TLS10,
        Kx::EcdhePsk,
        false,
    ),
    s(
        0xC035,
        "ECDHE-PSK-AES128-CBC-SHA",
        "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA",
        128,
        TLS10,
        Kx::EcdhePsk,
        false,
    ),
    s(
        0xC01F,
        "SRP-DSS-AES-128-CBC-SHA",
        "TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA",
        128,
        SSL3,
        Kx::Srp,
        false,
    ),
    s(
        0xC01E,
        "SRP-RSA-AES-128-CBC-SHA",
        "TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA",
        128,
        SSL3,
        Kx::Srp,
        false,
    ),
    s(
        0xC01D,
        "SRP-AES-128-CBC-SHA",
        "TLS_SRP_SHA_WITH_AES_128_CBC_SHA",
        128,
        SSL3,
        Kx::Srp,
        false,
    ),
    s(
        0x00B6,
        "RSA-PSK-AES128-CBC-SHA256",
        "TLS_RSA_PSK_WITH_AES_128_CBC_SHA256",
        128,
        TLS10,
        Kx::RsaPsk,
        false,
    ),
    s(
        0x00B2,
        "DHE-PSK-AES128-CBC-SHA256",
        "TLS_DHE_PSK_WITH_AES_128_CBC_SHA256",
        128,
        TLS10,
        Kx::DhePsk,
        false,
    ),
    s(
        0x0094,
        "RSA-PSK-AES128-CBC-SHA",
        "TLS_RSA_PSK_WITH_AES_128_CBC_SHA",
        128,
        SSL3,
        Kx::RsaPsk,
        false,
    ),
    s(
        0x0090,
        "DHE-PSK-AES128-CBC-SHA",
        "TLS_DHE_PSK_WITH_AES_128_CBC_SHA",
        128,
        SSL3,
        Kx::DhePsk,
        false,
    ),
    s(
        0xC09A,
        "ECDHE-PSK-CAMELLIA128-SHA256",
        "TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256",
        128,
        TLS10,
        Kx::EcdhePsk,
        false,
    ),
    s(
        0xC098,
        "RSA-PSK-CAMELLIA128-SHA256",
        "TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256",
        128,
        TLS10,
        Kx::RsaPsk,
        false,
    ),
    s(
        0xC096,
        "DHE-PSK-CAMELLIA128-SHA256",
        "TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256",
        128,
        TLS10,
        Kx::DhePsk,
        false,
    ),
    s(
        0x002F,
        "AES128-SHA",
        "TLS_RSA_WITH_AES_128_CBC_SHA",
        128,
        SSL3,
        Kx::Rsa,
        false,
    ),
    s(
        0x0096,
        "SEED-SHA",
        "TLS_RSA_WITH_SEED_CBC_SHA",
        128,
        SSL3,
        Kx::Rsa,
        false,
    ),
    s(
        0x0041,
        "CAMELLIA128-SHA",
        "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
        128,
        SSL3,
        Kx::Rsa,
        false,
    ),
    s(
        0x00AE,
        "PSK-AES128-CBC-SHA256",
        "TLS_PSK_WITH_AES_128_CBC_SHA256",
        128,
        TLS10,
        Kx::Psk,
        false,
    ),
    s(
        0x008C,
        "PSK-AES128-CBC-SHA",
        "TLS_PSK_WITH_AES_128_CBC_SHA",
        128,
        SSL3,
        Kx::Psk,
        false,
    ),
    s(
        0xC094,
        "PSK-CAMELLIA128-SHA256",
        "TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256",
        128,
        TLS10,
        Kx::Psk,
        false,
    ),
    s(
        0xC006,
        "ECDHE-ECDSA-NULL-SHA",
        "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
        0,
        TLS10,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC010,
        "ECDHE-RSA-NULL-SHA",
        "TLS_ECDHE_RSA_WITH_NULL_SHA",
        0,
        TLS10,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC015,
        "AECDH-NULL-SHA",
        "TLS_ECDH_anon_WITH_NULL_SHA",
        0,
        TLS10,
        Kx::Ecdhe,
        true,
    ),
    s(
        0x003B,
        "NULL-SHA256",
        "TLS_RSA_WITH_NULL_SHA256",
        0,
        TLS12,
        Kx::Rsa,
        false,
    ),
    s(
        0xC03B,
        "ECDHE-PSK-NULL-SHA384",
        "TLS_ECDHE_PSK_WITH_NULL_SHA384",
        0,
        TLS10,
        Kx::EcdhePsk,
        false,
    ),
    s(
        0xC03A,
        "ECDHE-PSK-NULL-SHA256",
        "TLS_ECDHE_PSK_WITH_NULL_SHA256",
        0,
        TLS10,
        Kx::EcdhePsk,
        false,
    ),
    s(
        0xC039,
        "ECDHE-PSK-NULL-SHA",
        "TLS_ECDHE_PSK_WITH_NULL_SHA",
        0,
        TLS10,
        Kx::EcdhePsk,
        false,
    ),
    s(
        0x00B9,
        "RSA-PSK-NULL-SHA384",
        "TLS_RSA_PSK_WITH_NULL_SHA384",
        0,
        TLS10,
        Kx::RsaPsk,
        false,
    ),
    s(
        0x00B8,
        "RSA-PSK-NULL-SHA256",
        "TLS_RSA_PSK_WITH_NULL_SHA256",
        0,
        TLS10,
        Kx::RsaPsk,
        false,
    ),
    s(
        0x00B5,
        "DHE-PSK-NULL-SHA384",
        "TLS_DHE_PSK_WITH_NULL_SHA384",
        0,
        TLS10,
        Kx::DhePsk,
        false,
    ),
    s(
        0x00B4,
        "DHE-PSK-NULL-SHA256",
        "TLS_DHE_PSK_WITH_NULL_SHA256",
        0,
        TLS10,
        Kx::DhePsk,
        false,
    ),
    s(
        0x002E,
        "RSA-PSK-NULL-SHA",
        "TLS_RSA_PSK_WITH_NULL_SHA",
        0,
        SSL3,
        Kx::RsaPsk,
        false,
    ),
    s(
        0x002D,
        "DHE-PSK-NULL-SHA",
        "TLS_DHE_PSK_WITH_NULL_SHA",
        0,
        SSL3,
        Kx::DhePsk,
        false,
    ),
    s(
        0x0002,
        "NULL-SHA",
        "TLS_RSA_WITH_NULL_SHA",
        0,
        SSL3,
        Kx::Rsa,
        false,
    ),
    s(
        0x0001,
        "NULL-MD5",
        "TLS_RSA_WITH_NULL_MD5",
        0,
        SSL3,
        Kx::Rsa,
        false,
    ),
    s(
        0x00B1,
        "PSK-NULL-SHA384",
        "TLS_PSK_WITH_NULL_SHA384",
        0,
        TLS10,
        Kx::Psk,
        false,
    ),
    s(
        0x00B0,
        "PSK-NULL-SHA256",
        "TLS_PSK_WITH_NULL_SHA256",
        0,
        TLS10,
        Kx::Psk,
        false,
    ),
    s(
        0x002C,
        "PSK-NULL-SHA",
        "TLS_PSK_WITH_NULL_SHA",
        0,
        SSL3,
        Kx::Psk,
        false,
    ),
    s(
        0x0003,
        "EXP-RC4-MD5",
        "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
        40,
        SSL3,
        Kx::Rsa,
        false,
    ),
    s(
        0x0004,
        "RC4-MD5",
        "TLS_RSA_WITH_RC4_128_MD5",
        128,
        SSL3,
        Kx::Rsa,
        false,
    ),
    s(
        0x0005,
        "RC4-SHA",
        "TLS_RSA_WITH_RC4_128_SHA",
        128,
        SSL3,
        Kx::Rsa,
        false,
    ),
    s(
        0x0006,
        "EXP-RC2-CBC-MD5",
        "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
        40,
        SSL3,
        Kx::Rsa,
        false,
    ),
    s(
        0x0007,
        "IDEA-CBC-SHA",
        "TLS_RSA_WITH_IDEA_CBC_SHA",
        128,
        SSL3,
        Kx::Rsa,
        false,
    ),
    s(
        0x0008,
        "EXP-DES-CBC-SHA",
        "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
        40,
        SSL3,
        Kx::Rsa,
        false,
    ),
    s(
        0x0009,
        "DES-CBC-SHA",
        "TLS_RSA_WITH_DES_CBC_SHA",
        56,
        SSL3,
        Kx::Rsa,
        false,
    ),
    s(
        0x000A,
        "DES-CBC3-SHA",
        "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        112,
        SSL3,
        Kx::Rsa,
        false,
    ),
    s(
        0x000B,
        "EXP-DH-DSS-DES-CBC-SHA",
        "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA",
        40,
        SSL3,
        Kx::Dh,
        false,
    ),
    s(
        0x000C,
        "DH-DSS-DES-CBC-SHA",
        "TLS_DH_DSS_WITH_DES_CBC_SHA",
        56,
        SSL3,
        Kx::Dh,
        false,
    ),
    s(
        0x000D,
        "DH-DSS-DES-CBC3-SHA",
        "TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA",
        112,
        SSL3,
        Kx::Dh,
        false,
    ),
    s(
        0x000E,
        "EXP-DH-RSA-DES-CBC-SHA",
        "TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA",
        40,
        SSL3,
        Kx::Dh,
        false,
    ),
    s(
        0x000F,
        "DH-RSA-DES-CBC-SHA",
        "TLS_DH_RSA_WITH_DES_CBC_SHA",
        56,
        SSL3,
        Kx::Dh,
        false,
    ),
    s(
        0x0010,
        "DH-RSA-DES-CBC3-SHA",
        "TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA",
        112,
        SSL3,
        Kx::Dh,
        false,
    ),
    s(
        0x0011,
        "EXP-EDH-DSS-DES-CBC-SHA",
        "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA",
        40,
        SSL3,
        Kx::Dhe,
        false,
    ),
    s(
        0x0012,
        "EDH-DSS-DES-CBC-SHA",
        "TLS_DHE_DSS_WITH_DES_CBC_SHA",
        56,
        SSL3,
        Kx::Dhe,
        false,
    ),
    s(
        0x0013,
        "EDH-DSS-DES-CBC3-SHA",
        "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA",
        112,
        SSL3,
        Kx::Dhe,
        false,
    ),
    s(
        0x0014,
        "EXP-EDH-RSA-DES-CBC-SHA",
        "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
        40,
        SSL3,
        Kx::Dhe,
        false,
    ),
    s(
        0x0015,
        "EDH-RSA-DES-CBC-SHA",
        "TLS_DHE_RSA_WITH_DES_CBC_SHA",
        56,
        SSL3,
        Kx::Dhe,
        false,
    ),
    s(
        0x0016,
        "EDH-RSA-DES-CBC3-SHA",
        "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
        112,
        SSL3,
        Kx::Dhe,
        false,
    ),
    s(
        0x0017,
        "EXP-ADH-RC4-MD5",
        "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5",
        40,
        SSL3,
        Kx::Dhe,
        true,
    ),
    s(
        0x0018,
        "ADH-RC4-MD5",
        "TLS_DH_anon_WITH_RC4_128_MD5",
        128,
        SSL3,
        Kx::Dhe,
        true,
    ),
    s(
        0x0019,
        "EXP-ADH-DES-CBC-SHA",
        "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA",
        40,
        SSL3,
        Kx::Dhe,
        true,
    ),
    s(
        0x001A,
        "ADH-DES-CBC-SHA",
        "TLS_DH_anon_WITH_DES_CBC_SHA",
        56,
        SSL3,
        Kx::Dhe,
        true,
    ),
    s(
        0x001B,
        "ADH-DES-CBC3-SHA",
        "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
        112,
        SSL3,
        Kx::Dhe,
        true,
    ),
    s(
        0x0030,
        "DH-DSS-AES128-SHA",
        "TLS_DH_DSS_WITH_AES_128_CBC_SHA",
        128,
        SSL3,
        Kx::Dh,
        false,
    ),
    s(
        0x0031,
        "DH-RSA-AES128-SHA",
        "TLS_DH_RSA_WITH_AES_128_CBC_SHA",
        128,
        SSL3,
        Kx::Dh,
        false,
    ),
    s(
        0x0036,
        "DH-DSS-AES256-SHA",
        "TLS_DH_DSS_WITH_AES_256_CBC_SHA",
        256,
        SSL3,
        Kx::Dh,
        false,
    ),
    s(
        0x0037,
        "DH-RSA-AES256-SHA",
        "TLS_DH_RSA_WITH_AES_256_CBC_SHA",
        256,
        SSL3,
        Kx::Dh,
        false,
    ),
    s(
        0x003E,
        "DH-DSS-AES128-SHA256",
        "TLS_DH_DSS_WITH_AES_128_CBC_SHA256",
        128,
        TLS12,
        Kx::Dh,
        false,
    ),
    s(
        0x003F,
        "DH-RSA-AES128-SHA256",
        "TLS_DH_RSA_WITH_AES_128_CBC_SHA256",
        128,
        TLS12,
        Kx::Dh,
        false,
    ),
    s(
        0x0042,
        "DH-DSS-CAMELLIA128-SHA",
        "TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA",
        128,
        SSL3,
        Kx::Dh,
        false,
    ),
    s(
        0x0043,
        "DH-RSA-CAMELLIA128-SHA",
        "TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA",
        128,
        SSL3,
        Kx::Dh,
        false,
    ),
    s(
        0x0062,
        "EXP1024-DES-CBC-SHA",
        "TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA",
        56,
        SSL3,
        Kx::Rsa,
        false,
    ),
    s(
        0x0063,
        "EXP1024-DHE-DSS-DES-CBC-SHA",
        "TLS_DHE_DSS_EXPORT1024_WITH_DES_CBC_SHA",
        56,
        SSL3,
        Kx::Dhe,
        false,
    ),
    s(
        0x0064,
        "EXP1024-RC4-SHA",
        "TLS_RSA_EXPORT1024_WITH_RC4_56_SHA",
        56,
        SSL3,
        Kx::Rsa,
        false,
    ),
    s(
        0x0065,
        "EXP1024-DHE-DSS-RC4-SHA",
        "TLS_DHE_DSS_EXPORT1024_WITH_RC4_56_SHA",
        56,
        SSL3,
        Kx::Dhe,
        false,
    ),
    s(
        0x0066,
        "DHE-DSS-RC4-SHA",
        "TLS_DHE_DSS_WITH_RC4_128_SHA",
        128,
        SSL3,
        Kx::Dhe,
        false,
    ),
    s(
        0x0068,
        "DH-DSS-AES256-SHA256",
        "TLS_DH_DSS_WITH_AES_256_CBC_SHA256",
        256,
        TLS12,
        Kx::Dh,
        false,
    ),
    s(
        0x0069,
        "DH-RSA-AES256-SHA256",
        "TLS_DH_RSA_WITH_AES_256_CBC_SHA256",
        256,
        TLS12,
        Kx::Dh,
        false,
    ),
    s(
        0x0080,
        "GOST94-GOST89-GOST89",
        "TLS_GOSTR341094_WITH_28147_CNT_IMIT",
        256,
        SSL3,
        Kx::Gost,
        false,
    ),
    s(
        0x0081,
        "GOST2001-GOST89-GOST89",
        "TLS_GOSTR341001_WITH_28147_CNT_IMIT",
        256,
        SSL3,
        Kx::Gost,
        false,
    ),
    s(
        0x0082,
        "GOST94-NULL-GOST94",
        "TLS_GOSTR341094_WITH_NULL_GOSTR3411",
        0,
        SSL3,
        Kx::Gost,
        false,
    ),
    s(
        0x0083,
        "GOST2001-NULL-GOST94",
        "TLS_GOSTR341001_WITH_NULL_GOSTR3411",
        0,
        SSL3,
        Kx::Gost,
        false,
    ),
    s(
        0x0085,
        "DH-DSS-CAMELLIA256-SHA",
        "TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA",
        256,
        SSL3,
        Kx::Dh,
        false,
    ),
    s(
        0x0086,
        "DH-RSA-CAMELLIA256-SHA",
        "TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA",
        256,
        SSL3,
        Kx::Dh,
        false,
    ),
    s(
        0x008A,
        "PSK-RC4-SHA",
        "TLS_PSK_WITH_RC4_128_SHA",
        128,
        SSL3,
        Kx::Psk,
        false,
    ),
    s(
        0x008B,
        "PSK-3DES-EDE-CBC-SHA",
        "TLS_PSK_WITH_3DES_EDE_CBC_SHA",
        112,
        SSL3,
        Kx::Psk,
        false,
    ),
    s(
        0x008E,
        "DHE-PSK-RC4-SHA",
        "TLS_DHE_PSK_WITH_RC4_128_SHA",
        128,
        SSL3,
        Kx::DhePsk,
        false,
    ),
    s(
        0x008F,
        "DHE-PSK-3DES-EDE-CBC-SHA",
        "TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA",
        112,
        SSL3,
        Kx::DhePsk,
        false,
    ),
    s(
        0x0092,
        "RSA-PSK-RC4-SHA",
        "TLS_RSA_PSK_WITH_RC4_128_SHA",
        128,
        SSL3,
        Kx::RsaPsk,
        false,
    ),
    s(
        0x0093,
        "RSA-PSK-3DES-EDE-CBC-SHA",
        "TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA",
        112,
        SSL3,
        Kx::RsaPsk,
        false,
    ),
    s(
        0x0097,
        "DH-DSS-SEED-SHA",
        "TLS_DH_DSS_WITH_SEED_CBC_SHA",
        128,
        SSL3,
        Kx::Dh,
        false,
    ),
    s(
        0x0098,
        "DH-RSA-SEED-SHA",
        "TLS_DH_RSA_WITH_SEED_CBC_SHA",
        128,
        SSL3,
        Kx::Dh,
        false,
    ),
    s(
        0x00A0,
        "DH-RSA-AES128-GCM-SHA256",
        "TLS_DH_RSA_WITH_AES_128_GCM_SHA256",
        128,
        TLS12,
        Kx::Dh,
        false,
    ),
    s(
        0x00A1,
        "DH-RSA-AES256-GCM-SHA384",
        "TLS_DH_RSA_WITH_AES_256_GCM_SHA384",
        256,
        TLS12,
        Kx::Dh,
        false,
    ),
    s(
        0x00A4,
        "DH-DSS-AES128-GCM-SHA256",
        "TLS_DH_DSS_WITH_AES_128_GCM_SHA256",
        128,
        TLS12,
        Kx::Dh,
        false,
    ),
    s(
        0x00A5,
        "DH-DSS-AES256-GCM-SHA384",
        "TLS_DH_DSS_WITH_AES_256_GCM_SHA384",
        256,
        TLS12,
        Kx::Dh,
        false,
    ),
    s(
        0xC001,
        "ECDH-ECDSA-NULL-SHA",
        "TLS_ECDH_ECDSA_WITH_NULL_SHA",
        0,
        TLS10,
        Kx::Ecdh,
        false,
    ),
    s(
        0xC002,
        "ECDH-ECDSA-RC4-SHA",
        "TLS_ECDH_ECDSA_WITH_RC4_128_SHA",
        128,
        TLS10,
        Kx::Ecdh,
        false,
    ),
    s(
        0xC003,
        "ECDH-ECDSA-DES-CBC3-SHA",
        "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA",
        112,
        TLS10,
        Kx::Ecdh,
        false,
    ),
    s(
        0xC004,
        "ECDH-ECDSA-AES128-SHA",
        "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA",
        128,
        TLS10,
        Kx::Ecdh,
        false,
    ),
    s(
        0xC005,
        "ECDH-ECDSA-AES256-SHA",
        "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA",
        256,
        TLS10,
        Kx::Ecdh,
        false,
    ),
    s(
        0xC007,
        "ECDHE-ECDSA-RC4-SHA",
        "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
        128,
        TLS10,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC008,
        "ECDHE-ECDSA-DES-CBC3-SHA",
        "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
        112,
        TLS10,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC00B,
        "ECDH-RSA-NULL-SHA",
        "TLS_ECDH_RSA_WITH_NULL_SHA",
        0,
        TLS10,
        Kx::Ecdh,
        false,
    ),
    s(
        0xC00C,
        "ECDH-RSA-RC4-SHA",
        "TLS_ECDH_RSA_WITH_RC4_128_SHA",
        128,
        TLS10,
        Kx::Ecdh,
        false,
    ),
    s(
        0xC00D,
        "ECDH-RSA-DES-CBC3-SHA",
        "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA",
        112,
        TLS10,
        Kx::Ecdh,
        false,
    ),
    s(
        0xC00E,
        "ECDH-RSA-AES128-SHA",
        "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA",
        128,
        TLS10,
        Kx::Ecdh,
        false,
    ),
    s(
        0xC00F,
        "ECDH-RSA-AES256-SHA",
        "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA",
        256,
        TLS10,
        Kx::Ecdh,
        false,
    ),
    s(
        0xC011,
        "ECDHE-RSA-RC4-SHA",
        "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
        128,
        TLS10,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC012,
        "ECDHE-RSA-DES-CBC3-SHA",
        "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
        112,
        TLS10,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xC016,
        "AECDH-RC4-SHA",
        "TLS_ECDH_anon_WITH_RC4_128_SHA",
        128,
        TLS10,
        Kx::Ecdhe,
        true,
    ),
    s(
        0xC017,
        "AECDH-DES-CBC3-SHA",
        "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA",
        112,
        TLS10,
        Kx::Ecdhe,
        true,
    ),
    s(
        0xC01A,
        "SRP-3DES-EDE-CBC-SHA",
        "TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA",
        112,
        SSL3,
        Kx::Srp,
        false,
    ),
    s(
        0xC01B,
        "SRP-RSA-3DES-EDE-CBC-SHA",
        "TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA",
        112,
        SSL3,
        Kx::Srp,
        false,
    ),
    s(
        0xC01C,
        "SRP-DSS-3DES-EDE-CBC-SHA",
        "TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA",
        112,
        SSL3,
        Kx::Srp,
        false,
    ),
    s(
        0xC025,
        "ECDH-ECDSA-AES128-SHA256",
        "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256",
        128,
        TLS12,
        Kx::Ecdh,
        false,
    ),
    s(
        0xC026,
        "ECDH-ECDSA-AES256-SHA384",
        "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384",
        256,
        TLS12,
        Kx::Ecdh,
        false,
    ),
    s(
        0xC029,
        "ECDH-RSA-AES128-SHA256",
        "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256",
        128,
        TLS12,
        Kx::Ecdh,
        false,
    ),
    s(
        0xC02A,
        "ECDH-RSA-AES256-SHA384",
        "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384",
        256,
        TLS12,
        Kx::Ecdh,
        false,
    ),
    s(
        0xC02D,
        "ECDH-ECDSA-AES128-GCM-SHA256",
        "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256",
        128,
        TLS12,
        Kx::Ecdh,
        false,
    ),
    s(
        0xC02E,
        "ECDH-ECDSA-AES256-GCM-SHA384",
        "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
        256,
        TLS12,
        Kx::Ecdh,
        false,
    ),
    s(
        0xC031,
        "ECDH-RSA-AES128-GCM-SHA256",
        "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256",
        128,
        TLS12,
        Kx::Ecdh,
        false,
    ),
    s(
        0xC032,
        "ECDH-RSA-AES256-GCM-SHA384",
        "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384",
        256,
        TLS12,
        Kx::Ecdh,
        false,
    ),
    s(
        0xC033,
        "ECDHE-PSK-RC4-SHA",
        "TLS_ECDHE_PSK_WITH_RC4_128_SHA",
        128,
        TLS10,
        Kx::EcdhePsk,
        false,
    ),
    s(
        0xC034,
        "ECDHE-PSK-3DES-EDE-CBC-SHA",
        "TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA",
        112,
        TLS10,
        Kx::EcdhePsk,
        false,
    ),
    s(
        0xCC13,
        "ECDHE-RSA-CHACHA20-POLY1305-OLD",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_OLD",
        256,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xCC14,
        "ECDHE-ECDSA-CHACHA20-POLY1305-OLD",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256_OLD",
        256,
        TLS12,
        Kx::Ecdhe,
        false,
    ),
    s(
        0xCC15,
        "DHE-RSA-CHACHA20-POLY1305-OLD",
        "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256_OLD",
        256,
        TLS12,
        Kx::Dhe,
        false,
    ),
];

/// The suites a ClientHello for `v` offers, in order.
pub fn for_version(v: Version) -> Vec<&'static Suite> {
    let table = if v == Version::Tls13 {
        TLS13_SUITES
    } else {
        SUITES
    };
    table.iter().filter(|s| s.usable(v)).collect()
}

/// Looks a suite up by its id.
pub fn by_id(id: u16) -> Option<&'static Suite> {
    TLS13_SUITES.iter().chain(SUITES).find(|s| s.id == id)
}

/// An SSLv2 cipher kind (three bytes on the wire).
#[derive(Debug)]
pub struct Ssl2Cipher {
    pub id: u32,
    pub name: &'static str,
    pub bits: u16,
}

pub static SSL2_CIPHERS: &[Ssl2Cipher] = &[
    Ssl2Cipher {
        id: 0x0700C0,
        name: "DES-CBC3-MD5",
        bits: 112,
    },
    Ssl2Cipher {
        id: 0x050080,
        name: "IDEA-CBC-MD5",
        bits: 128,
    },
    Ssl2Cipher {
        id: 0x030080,
        name: "RC2-CBC-MD5",
        bits: 128,
    },
    Ssl2Cipher {
        id: 0x010080,
        name: "RC4-MD5",
        bits: 128,
    },
    Ssl2Cipher {
        id: 0x060040,
        name: "DES-CBC-MD5",
        bits: 56,
    },
    Ssl2Cipher {
        id: 0x040080,
        name: "EXP-RC2-CBC-MD5",
        bits: 40,
    },
    Ssl2Cipher {
        id: 0x020080,
        name: "EXP-RC4-MD5",
        bits: 40,
    },
];

pub fn ssl2_by_id(id: u32) -> Option<&'static Ssl2Cipher> {
    SSL2_CIPHERS.iter().find(|c| c.id == id)
}

/// A named group (curve, finite field group or hybrid post-quantum group).
#[derive(Debug, PartialEq, Eq)]
pub struct Group {
    pub id: u16,
    /// The name sslscan prints.
    pub name: &'static str,
    /// Security strength in bits.
    pub bits: u16,
    /// Usable for ECDHE in TLS 1.0 to 1.2.
    pub tls12: bool,
    /// Usable in TLS 1.3.
    pub tls13: bool,
}

const fn g(id: u16, name: &'static str, bits: u16, tls12: bool, tls13: bool) -> Group {
    Group {
        id,
        name,
        bits,
        tls12,
        tls13,
    }
}

/// All groups, in id order (the order they are listed in).
pub static GROUPS: &[Group] = &[
    g(1, "sect163k1 (K-163)", 80, true, false),
    g(2, "sect163r1", 80, true, false),
    g(3, "sect163r2 (B-163)", 80, true, false),
    g(4, "sect193r1", 96, true, false),
    g(5, "sect193r2", 96, true, false),
    g(6, "sect233k1 (K-233)", 112, true, false),
    g(7, "sect233r1 (B-233)", 112, true, false),
    g(8, "sect239k1", 115, true, false),
    g(9, "sect283k1 (K-283)", 128, true, false),
    g(10, "sect283r1 (B-283)", 128, true, false),
    g(11, "sect409k1 (K-409)", 192, true, false),
    g(12, "sect409r1 (B-409)", 192, true, false),
    g(13, "sect571k1 (K-571)", 256, true, false),
    g(14, "sect571r1 (B-571)", 256, true, false),
    g(15, "secp160k1", 80, true, false),
    g(16, "secp160r1", 80, true, false),
    g(17, "secp160r2", 80, true, false),
    g(18, "secp192k1", 96, true, false),
    g(19, "secp192r1 (NIST P-192)", 96, true, false),
    g(20, "secp224k1", 112, true, false),
    g(21, "secp224r1 (NIST P-224)", 112, true, false),
    g(22, "secp256k1", 128, true, false),
    g(23, "secp256r1 (NIST P-256)", 128, true, true),
    g(24, "secp384r1 (NIST P-384)", 192, true, true),
    g(25, "secp521r1 (NIST P-521)", 260, true, true),
    g(26, "brainpoolP256r1", 128, true, false),
    g(27, "brainpoolP384r1", 192, true, false),
    g(28, "brainpoolP512r1", 256, true, false),
    g(29, "x25519", 128, true, true),
    g(30, "x448", 224, true, true),
    g(31, "brainpoolP256r1tls13", 128, false, true),
    g(32, "brainpoolP384r1tls13", 192, false, true),
    g(33, "brainpoolP512r1tls13", 256, false, true),
    g(256, "ffdhe2048", 112, false, true),
    g(257, "ffdhe3072", 128, false, true),
    g(258, "ffdhe4096", 150, false, true),
    g(259, "ffdhe6144", 175, false, true),
    g(260, "ffdhe8192", 192, false, true),
    g(0x0200, "MLKEM512", 128, false, true),
    g(0x0201, "MLKEM768", 192, false, true),
    g(0x0202, "MLKEM1024", 256, false, true),
    g(0x11EB, "SecP256r1MLKEM768", 192, false, true),
    g(0x11EC, "X25519MLKEM768", 192, false, true),
    g(0x11ED, "SecP384r1MLKEM1024", 256, false, true),
];

pub fn group_by_id(id: u16) -> Option<&'static Group> {
    GROUPS.iter().find(|g| g.id == id)
}

/// The groups a ClientHello offers by default, most preferred first, the
/// way OpenSSL orders them.
pub fn default_groups(v: Version) -> Vec<u16> {
    let mut ids = vec![29, 23, 30, 24, 25];
    if v == Version::Tls13 {
        ids.insert(0, 0x11EC);
        ids.extend([256, 257, 258, 259, 260]);
    } else {
        ids.extend(
            GROUPS
                .iter()
                .filter(|g| g.tls12)
                .map(|g| g.id)
                .filter(|id| !ids.contains(id))
                .collect::<Vec<_>>(),
        );
    }
    ids
}

/// How a curve is named in the cipher details (`Curve P-256 DHE 256`), and
/// the key size printed after it.
pub fn curve_details(id: u16) -> (String, u16) {
    match id {
        23 => ("P-256".into(), 256),
        24 => ("P-384".into(), 384),
        25 => ("P-521".into(), 521),
        29 => ("25519".into(), 253),
        30 => ("448".into(), 448),
        19 => ("P-192".into(), 192),
        21 => ("P-224".into(), 224),
        26 | 31 => ("brainpoolP256r1".into(), 256),
        27 | 32 => ("brainpoolP384r1".into(), 384),
        28 | 33 => ("brainpoolP512r1".into(), 512),
        _ => match group_by_id(id) {
            Some(g) => {
                let name = g.name.split(' ').next().unwrap_or(g.name).to_string();
                let bits = name
                    .trim_start_matches(|c: char| c.is_ascii_alphabetic())
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect::<String>()
                    .parse()
                    .unwrap_or(0);
                (name, bits)
            }
            None => (format!("0x{id:04x}"), 0),
        },
    }
}

/// A TLS signature scheme.
#[derive(Debug, PartialEq, Eq)]
pub struct SigAlg {
    pub id: u16,
    pub name: &'static str,
    pub tls13: bool,
}

const fn sa(id: u16, name: &'static str, tls13: bool) -> SigAlg {
    SigAlg { id, name, tls13 }
}

/// Signature schemes, in id order.
pub static SIGALGS: &[SigAlg] = &[
    sa(0x0201, "rsa_pkcs1_sha1", false),
    sa(0x0202, "dsa_sha1", false),
    sa(0x0203, "ecdsa_sha1", false),
    sa(0x0301, "rsa_pkcs1_sha224", false),
    sa(0x0302, "dsa_sha224", false),
    sa(0x0303, "ecdsa_sha224", false),
    sa(0x0401, "rsa_pkcs1_sha256", false),
    sa(0x0402, "dsa_sha256", false),
    sa(0x0403, "ecdsa_secp256r1_sha256", true),
    sa(0x0501, "rsa_pkcs1_sha384", false),
    sa(0x0502, "dsa_sha384", false),
    sa(0x0503, "ecdsa_secp384r1_sha384", true),
    sa(0x0601, "rsa_pkcs1_sha512", false),
    sa(0x0602, "dsa_sha512", false),
    sa(0x0603, "ecdsa_secp521r1_sha512", true),
    sa(0x0804, "rsa_pss_rsae_sha256", true),
    sa(0x0805, "rsa_pss_rsae_sha384", true),
    sa(0x0806, "rsa_pss_rsae_sha512", true),
    sa(0x0807, "ed25519", true),
    sa(0x0808, "ed448", true),
    sa(0x0809, "rsa_pss_pss_sha256", true),
    sa(0x080A, "rsa_pss_pss_sha384", true),
    sa(0x080B, "rsa_pss_pss_sha512", true),
    sa(0x081A, "ecdsa_brainpoolP256r1tls13_sha256", true),
    sa(0x081B, "ecdsa_brainpoolP384r1tls13_sha384", true),
    sa(0x081C, "ecdsa_brainpoolP512r1tls13_sha512", true),
];

pub fn sigalg_by_id(id: u16) -> Option<&'static SigAlg> {
    SIGALGS.iter().find(|s| s.id == id)
}

/// The signature schemes a ClientHello offers by default, in OpenSSL's
/// order.
pub fn default_sigalgs() -> Vec<u16> {
    vec![
        0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x081A, 0x081B, 0x081C, 0x0809, 0x080A, 0x080B,
        0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0303, 0x0301, 0x0302, 0x0402, 0x0502,
        0x0602, 0x0203, 0x0201, 0x0202,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn ids_and_names_are_unique() {
        let all: Vec<&Suite> = TLS13_SUITES.iter().chain(SUITES).collect();
        let ids: HashSet<u16> = all.iter().map(|s| s.id).collect();
        assert_eq!(ids.len(), all.len());
        let names: HashSet<&str> = all.iter().map(|s| s.name).collect();
        assert_eq!(names.len(), all.len());
        let iana: HashSet<&str> = all.iter().map(|s| s.iana).collect();
        assert_eq!(iana.len(), all.len());
        assert!(all.iter().all(|s| s.iana.starts_with("TLS_")));
        assert!(all.len() > 240);
    }

    #[test]
    fn openssl_and_iana_names() {
        let cases = [
            (
                0xC030,
                "ECDHE-RSA-AES256-GCM-SHA384",
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                256,
            ),
            (
                0x009F,
                "DHE-RSA-AES256-GCM-SHA384",
                "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
                256,
            ),
            (
                0xCCA8,
                "ECDHE-RSA-CHACHA20-POLY1305",
                "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
                256,
            ),
            (0x002F, "AES128-SHA", "TLS_RSA_WITH_AES_128_CBC_SHA", 128),
            (0x000A, "DES-CBC3-SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 112),
            (0x0005, "RC4-SHA", "TLS_RSA_WITH_RC4_128_SHA", 128),
            (0x0003, "EXP-RC4-MD5", "TLS_RSA_EXPORT_WITH_RC4_40_MD5", 40),
            (
                0x00A7,
                "ADH-AES256-GCM-SHA384",
                "TLS_DH_anon_WITH_AES_256_GCM_SHA384",
                256,
            ),
            (0xC0A1, "AES256-CCM8", "TLS_RSA_WITH_AES_256_CCM_8", 64),
            (0x0001, "NULL-MD5", "TLS_RSA_WITH_NULL_MD5", 0),
            (
                0x1301,
                "TLS_AES_128_GCM_SHA256",
                "TLS_AES_128_GCM_SHA256",
                128,
            ),
            (
                0x1305,
                "TLS_AES_128_CCM_8_SHA256",
                "TLS_AES_128_CCM_8_SHA256",
                64,
            ),
        ];
        for (id, name, iana, bits) in cases {
            let s = by_id(id).unwrap();
            assert_eq!((s.name, s.iana, s.bits), (name, iana, bits), "{id:#06x}");
            assert_eq!(s.display_name(false), name);
            assert_eq!(s.display_name(true), iana);
        }
        assert!(by_id(0x00FF).is_none());
    }

    #[test]
    fn suites_per_version() {
        let t13 = for_version(Version::Tls13);
        assert_eq!(
            t13.iter().map(|s| s.id).collect::<Vec<_>>(),
            vec![0x1301, 0x1302, 0x1303, 0x1304, 0x1305]
        );
        let t12 = for_version(Version::Tls12);
        assert_eq!(t12[0].name, "ECDHE-ECDSA-AES256-GCM-SHA384");
        assert!(t12.iter().all(|s| s.min != Version::Tls13));
        let t10 = for_version(Version::Tls10);
        assert!(t10.iter().all(|s| s.min <= Version::Tls10));
        assert!(t10.iter().any(|s| s.name == "ECDHE-RSA-AES128-SHA"));
        assert!(!t10.iter().any(|s| s.name == "AES128-GCM-SHA256"));
        let s3 = for_version(Version::Ssl3);
        assert!(s3.iter().any(|s| s.name == "DES-CBC3-SHA"));
        assert!(!s3.iter().any(|s| s.kx == Kx::Ecdhe));
        assert!(for_version(Version::Ssl2).is_empty());
        assert_eq!(
            by_id(0x002F).unwrap().strength(Version::Tls12),
            Strength::Acceptable
        );
    }

    #[test]
    fn strengths() {
        assert_eq!(strength("NULL-SHA", Version::Tls12), Strength::Null);
        assert_eq!(
            strength("TLS_DH_anon_WITH_AES_128_CBC_SHA", Version::Tls12),
            Strength::Anonymous
        );
        assert_eq!(
            strength("AECDH-AES128-SHA", Version::Tls12),
            Strength::Anonymous
        );
        assert_eq!(strength("EXP-DES-CBC-SHA", Version::Ssl3), Strength::Weak);
        assert_eq!(strength("DES-CBC3-SHA", Version::Tls10), Strength::Medium);
        assert_eq!(
            strength("ECDHE-RSA-AES128-GCM-SHA256", Version::Tls12),
            Strength::Strong
        );
        assert_eq!(
            strength("TLS_AES_128_CCM_SHA256", Version::Tls13),
            Strength::Strong
        );
        assert_eq!(
            strength("AES128-GCM-SHA256", Version::Tls12),
            Strength::Acceptable
        );
        let labels: Vec<&str> = [
            Strength::Null,
            Strength::Anonymous,
            Strength::Weak,
            Strength::Medium,
            Strength::Strong,
            Strength::Acceptable,
        ]
        .iter()
        .map(|s| s.as_str())
        .collect();
        assert_eq!(
            labels,
            [
                "null",
                "anonymous",
                "weak",
                "medium",
                "strong",
                "acceptable"
            ]
        );
    }

    #[test]
    fn ssl2_kinds() {
        assert_eq!(ssl2_by_id(0x0700C0).unwrap().name, "DES-CBC3-MD5");
        assert_eq!(ssl2_by_id(0x020080).unwrap().bits, 40);
        assert!(ssl2_by_id(0x123456).is_none());
    }

    #[test]
    fn groups_and_curves() {
        assert!(GROUPS.windows(2).all(|w| w[0].id < w[1].id));
        assert_eq!(group_by_id(23).unwrap().name, "secp256r1 (NIST P-256)");
        assert_eq!(group_by_id(0x11EC).unwrap().name, "X25519MLKEM768");
        assert!(group_by_id(99).is_none());
        let t13 = default_groups(Version::Tls13);
        assert_eq!(&t13[..3], &[0x11EC, 29, 23]);
        assert!(t13.iter().all(|id| group_by_id(*id).unwrap().tls13));
        let t12 = default_groups(Version::Tls12);
        assert_eq!(&t12[..2], &[29, 23]);
        assert!(t12.iter().all(|id| group_by_id(*id).unwrap().tls12));
        assert_eq!(t12.len(), GROUPS.iter().filter(|g| g.tls12).count());
        assert_eq!(curve_details(23), ("P-256".into(), 256));
        assert_eq!(curve_details(29), ("25519".into(), 253));
        assert_eq!(curve_details(32), ("brainpoolP384r1".into(), 384));
        assert_eq!(curve_details(9), ("sect283k1".into(), 283));
        assert_eq!(curve_details(22), ("secp256k1".into(), 256));
        assert_eq!(curve_details(0xFFFF), ("0xffff".into(), 0));
    }

    #[test]
    fn signature_algorithms() {
        assert!(SIGALGS.windows(2).all(|w| w[0].id < w[1].id));
        assert_eq!(sigalg_by_id(0x0804).unwrap().name, "rsa_pss_rsae_sha256");
        assert!(!sigalg_by_id(0x0401).unwrap().tls13);
        assert!(sigalg_by_id(0x9999).is_none());
        let defaults = default_sigalgs();
        assert_eq!(defaults.len(), SIGALGS.len());
        assert!(defaults.iter().all(|id| sigalg_by_id(*id).is_some()));
    }
}
