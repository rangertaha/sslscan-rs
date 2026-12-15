//! sslscan's text output: the same sections, layout and colours.

use std::io::{self, Write};

use crate::Version;
use crate::cert::{self, CertInfo, Key};
use crate::ciphers::{self, Strength};
use crate::report::{Report, Section};
use crate::scan::{Accepted, Fallback, Renegotiation};
use crate::tls::KxParams;

pub const RESET: &str = "\x1b[0m";
pub const RED: &str = "\x1b[31m";
pub const GREEN: &str = "\x1b[32m";
pub const YELLOW: &str = "\x1b[33m";
pub const PURPLE: &str = "\x1b[35m";
pub const RED_BG: &str = "\x1b[41m";
pub const BLUE_BOLD: &str = "\x1b[1;34m";

/// How the text output looks.
#[derive(Clone, Debug, Default)]
pub struct Style {
    pub colour: bool,
    pub iana: bool,
    pub cipher_ids: bool,
    pub cipher_details: bool,
    pub show_certificate: bool,
    pub show_certificates: bool,
}

impl Style {
    /// `text` in `colour`, or plain without colours.
    fn c(&self, colour: &str, text: &str) -> String {
        if self.colour && !colour.is_empty() {
            format!("{colour}{text}{RESET}")
        } else {
            text.to_string()
        }
    }

    /// The reset sequence sslscan prints after some fields even when they
    /// are not coloured.
    fn reset(&self) -> &'static str {
        if self.colour { RESET } else { "" }
    }

    fn header(&self, w: &mut dyn Write, title: &str) -> io::Result<()> {
        writeln!(w, "  {}", self.c(BLUE_BOLD, title))
    }

    /// The program banner.
    pub fn banner(&self, w: &mut dyn Write) -> io::Result<()> {
        writeln!(w, "Version: {}", self.c(GREEN, env!("CARGO_PKG_VERSION")))?;
        writeln!(w, "sslscan-rs: raw handshakes, rustls {}", RUSTLS_VERSION)?;
        writeln!(w, "{}", self.reset())
    }

    /// Prints one finished section of `r`.
    pub fn section(&self, w: &mut dyn Write, s: Section, r: &Report) -> io::Result<()> {
        match s {
            Section::Connected => {
                if let Some(ip) = r.ip {
                    writeln!(w, "{}", self.c(GREEN, &format!("Connected to {ip}")))?;
                    writeln!(w)?;
                    writeln!(
                        w,
                        "Testing SSL server {} on port {} using SNI name {}",
                        self.c(GREEN, &r.host),
                        self.c(GREEN, &r.port.to_string()),
                        self.c(GREEN, &r.sni)
                    )?;
                    writeln!(w)?;
                }
                Ok(())
            }
            Section::Protocols => {
                self.header(w, "SSL/TLS Protocols:")?;
                for (v, on) in &r.protocols {
                    writeln!(w, "{:<10}{}", v.name(), self.protocol_status(*v, *on))?;
                }
                writeln!(w)
            }
            Section::Fallback => {
                self.header(w, "TLS Fallback SCSV:")?;
                match r.fallback {
                    Some(Fallback::Supported) => {
                        writeln!(w, "Server {} TLS Fallback SCSV", self.c(GREEN, "supports"))?
                    }
                    Some(Fallback::NotSupported) => writeln!(
                        w,
                        "Server {} support TLS Fallback SCSV",
                        self.c(RED, "does not")
                    )?,
                    Some(Fallback::NoTls) | None => writeln!(
                        w,
                        "Server doesn't support TLS - skipping TLS Fallback SCSV check"
                    )?,
                }
                writeln!(w)
            }
            Section::Renegotiation => {
                self.header(w, "TLS renegotiation:")?;
                match r.renegotiation {
                    Some(Renegotiation::Secure) => writeln!(
                        w,
                        "{} session renegotiation supported",
                        self.c(GREEN, "Secure")
                    )?,
                    Some(Renegotiation::Insecure) => writeln!(
                        w,
                        "{} session renegotiation supported",
                        self.c(RED, "Insecure")
                    )?,
                    _ => writeln!(
                        w,
                        "Session renegotiation {}",
                        self.c(GREEN, "not supported")
                    )?,
                }
                writeln!(w)
            }
            Section::Compression => {
                self.header(w, "TLS Compression:")?;
                if r.compression == Some(true) {
                    writeln!(w, "Compression {} (CRIME)", self.c(RED, "enabled"))?;
                } else {
                    writeln!(w, "Compression {}", self.c(GREEN, "disabled"))?;
                }
                writeln!(w)
            }
            Section::Heartbleed => {
                self.header(w, "Heartbleed:")?;
                for (v, vulnerable) in &r.heartbleed {
                    if *vulnerable {
                        writeln!(
                            w,
                            "{} {} to heartbleed",
                            v.name(),
                            self.c(RED, "vulnerable")
                        )?;
                    } else {
                        writeln!(
                            w,
                            "{} {} to heartbleed",
                            v.name(),
                            self.c(GREEN, "not vulnerable")
                        )?;
                    }
                }
                writeln!(w)
            }
            Section::Ciphers => {
                self.header(w, "Supported Server Cipher(s):")?;
                for c in &r.ciphers {
                    writeln!(w, "{}", self.cipher_line(c))?;
                }
                Ok(())
            }
            Section::Groups => {
                if r.groups.is_empty() {
                    return Ok(());
                }
                writeln!(w)?;
                self.header(w, "Server Key Exchange Group(s):")?;
                for (v, g) in &r.groups {
                    let colour = if g.name.starts_with('x') || g.name.contains("MLKEM") {
                        GREEN
                    } else {
                        ""
                    };
                    writeln!(
                        w,
                        "{}  {}  {}{}",
                        v.name(),
                        self.bits(g.bits),
                        self.c(colour, g.name),
                        if colour.is_empty() { self.reset() } else { "" }
                    )?;
                }
                Ok(())
            }
            Section::SignatureAlgorithms => {
                if r.sigalgs.is_empty() {
                    return Ok(());
                }
                writeln!(w)?;
                self.header(w, "Server Signature Algorithm(s):")?;
                for (v, s) in &r.sigalgs {
                    let colour = if s.name.contains("sha1") || s.name.contains("md5") {
                        RED
                    } else if s.name.contains("sha224") {
                        YELLOW
                    } else {
                        ""
                    };
                    writeln!(
                        w,
                        "{}  {}{}",
                        v.name(),
                        self.c(colour, s.name),
                        if colour.is_empty() { self.reset() } else { "" }
                    )?;
                }
                Ok(())
            }
            Section::Certificate => self.certificate(w, r),
        }
    }

    fn protocol_status(&self, v: Version, on: bool) -> String {
        let colour = match (v, on) {
            (Version::Ssl2 | Version::Ssl3, true) => RED,
            (Version::Tls10 | Version::Tls11, true) => YELLOW,
            (Version::Tls12, _) => "",
            (Version::Tls13, true) => GREEN,
            (Version::Tls13, false) => YELLOW,
            (_, false) => GREEN,
        };
        self.c(colour, if on { "enabled" } else { "disabled" })
    }

    /// `128 bits  `, coloured by strength and padded like sslscan.
    fn bits(&self, bits: u16) -> String {
        let colour = if bits == 0 {
            RED_BG
        } else if bits < 56 {
            RED
        } else if bits < 112 {
            YELLOW
        } else {
            GREEN
        };
        let digits = bits.to_string();
        let pad = " ".repeat(3usize.saturating_sub(digits.len()));
        format!("{} bits{pad}", self.c(colour, &digits))
    }

    /// One line of the cipher list.
    pub fn cipher_line(&self, c: &Accepted) -> String {
        let status = if c.preferred {
            format!("{} ", self.c(GREEN, "Preferred"))
        } else {
            "Accepted  ".into()
        };
        let vcol = match c.version {
            Version::Ssl2 | Version::Ssl3 => RED,
            Version::Tls10 | Version::Tls11 => YELLOW,
            Version::Tls12 => "",
            Version::Tls13 => GREEN,
        };
        let mut line = format!(
            "{status}{}  {}",
            self.c(vcol, c.version.name()),
            self.bits(c.bits)
        );
        if self.cipher_ids {
            if c.version == Version::Ssl2 {
                line.push_str(&format!("    0x{:06X} ", c.id));
            } else {
                line.push_str(&format!("    0x{:04X} ", c.id));
            }
        } else {
            line.push_str("  ");
        }
        let name = if self.iana { c.iana } else { c.name };
        let width = if self.iana { 45 } else { 29 };
        let padded = format!("{name:<width$}");
        let colour = match ciphers::strength(name, c.version) {
            Strength::Null => RED_BG,
            Strength::Anonymous => PURPLE,
            Strength::Weak => RED,
            Strength::Medium => YELLOW,
            Strength::Strong => GREEN,
            Strength::Acceptable => "",
        };
        line.push_str(&self.c(colour, &padded));
        if self.cipher_details
            && let Some(kx) = c.kx
        {
            line.push(' ');
            line.push_str(&self.kx_details(kx));
        }
        line
    }

    fn kx_details(&self, kx: KxParams) -> String {
        match kx {
            KxParams::Dh { bits } => {
                let colour = if bits < 1024 {
                    RED
                } else if bits < 2048 {
                    YELLOW
                } else {
                    ""
                };
                format!("DHE {} bits", self.c(colour, &bits.to_string()))
            }
            KxParams::Ec { group } => {
                let (name, bits) = ciphers::curve_details(group);
                let colour = if group == 29 || group == 30 {
                    GREEN
                } else if bits < 160 {
                    RED
                } else {
                    ""
                };
                format!("Curve {} DHE {bits}", self.c(colour, &name))
            }
        }
    }

    fn certificate(&self, w: &mut dyn Write, r: &Report) -> io::Result<()> {
        let now = cert::now();
        writeln!(w)?;
        if self.show_certificate || self.show_certificates {
            let shown = if self.show_certificates {
                r.certs.len()
            } else {
                r.certs.len().min(1)
            };
            for info in &r.certs[..shown] {
                self.full_certificate(w, info, now)?;
                writeln!(w)?;
            }
        }
        self.header(w, "SSL Certificate:")?;
        let Some(info) = r.certs.first() else {
            return writeln!(w, "Unable to retrieve the server certificate");
        };
        // Like sslscan, only the lower case RSA names are rated.
        let s = &info.sig_alg;
        let sig_colour = if s.contains("md5") || s.contains("sha1") || s.contains("md2") {
            RED
        } else if s.contains("sha256") || s.contains("sha384") || s.contains("sha512") {
            GREEN
        } else {
            ""
        };
        writeln!(w, "Signature Algorithm: {}", self.c(sig_colour, s))?;
        match &info.key {
            Key::Rsa { bits, .. } => {
                let colour = match bits {
                    0..2048 => RED,
                    2048 => "",
                    _ => GREEN,
                };
                writeln!(
                    w,
                    "RSA Key Strength:    {}",
                    self.c(colour, &bits.to_string())
                )?;
            }
            Key::Ec { curve, bits } => {
                writeln!(w, "ECC Curve Name:      {curve}")?;
                let colour = if *bits < 112 { RED } else { "" };
                let reset = if colour.is_empty() { self.reset() } else { "" };
                writeln!(
                    w,
                    "ECC Key Strength:    {}{reset}",
                    self.c(colour, &bits.to_string())
                )?;
            }
            Key::Dsa { bits } => {
                let colour = if *bits < 2048 { RED } else { "" };
                writeln!(
                    w,
                    "DSA Key Strength:    {}",
                    self.c(colour, &bits.to_string())
                )?;
            }
            other => writeln!(w, "Key Type:            {}", other.type_name())?,
        }
        writeln!(w)?;
        writeln!(w, "Subject:  {}", info.subject)?;
        if let Some(alt) = &info.altnames {
            writeln!(w, "Altnames: {alt}")?;
        }
        writeln!(
            w,
            "Issuer:   {}",
            self.c(if info.self_signed { RED } else { "" }, &info.issuer)
        )?;
        writeln!(w)?;
        let before = if info.not_yet_valid(now) { RED } else { GREEN };
        let after = if info.expired(now) { RED } else { GREEN };
        writeln!(
            w,
            "Not valid before: {}",
            self.c(before, &cert::openssl_time(info.not_before))
        )?;
        writeln!(
            w,
            "Not valid after:  {}",
            self.c(after, &cert::openssl_time(info.not_after))
        )
    }

    fn full_certificate(&self, w: &mut dyn Write, info: &CertInfo, now: i64) -> io::Result<()> {
        writeln!(w, "  SSL Certificate: ")?;
        writeln!(w, "    Certificate blob:")?;
        writeln!(w, "{}", info.pem)?;
        writeln!(w, "    Version: {}", info.version)?;
        writeln!(w, "    Serial Number: {}", info.serial)?;
        writeln!(w, "    Signature Algorithm: {}", info.sig_alg)?;
        writeln!(w, "    Issuer: {}", info.issuer_line)?;
        writeln!(
            w,
            "    Not valid before: {}",
            cert::openssl_time(info.not_before)
        )?;
        writeln!(
            w,
            "    Not valid after: {}",
            cert::openssl_time(info.not_after)
        )?;
        writeln!(w, "    Subject: {}", info.subject_line)?;
        writeln!(w, "    Public Key Algorithm: {}", info.key_alg)?;
        match &info.key {
            Key::Rsa {
                bits,
                modulus,
                exponent,
            } => {
                writeln!(w, "    RSA Public Key: ({bits} bit)")?;
                writeln!(w, "      RSA Public-Key: ({bits} bit)")?;
                writeln!(w, "      Modulus:")?;
                let mut m = modulus.clone();
                if m.first().is_some_and(|b| b & 0x80 != 0) {
                    m.insert(0, 0);
                }
                let hex: Vec<String> = m.iter().map(|b| format!("{b:02x}")).collect();
                let rows: Vec<&[String]> = hex.chunks(15).collect();
                for (i, row) in rows.iter().enumerate() {
                    let sep = if i + 1 < rows.len() { ":" } else { "" };
                    writeln!(w, "          {}{sep}", row.join(":"))?;
                }
                writeln!(w, "      Exponent: {exponent} (0x{exponent:x})")?;
            }
            Key::Ec { curve, bits } => {
                writeln!(w, "    ECC Public Key: ({bits} bit strength)")?;
                writeln!(w, "      Curve: {curve}")?;
            }
            Key::Dsa { bits } => writeln!(w, "    DSA Public Key: ({bits} bit)")?,
            other => writeln!(w, "    {} Public Key", other.type_name())?,
        }
        if !info.extensions.is_empty() {
            writeln!(w, "    X509v3 Extensions:")?;
            for (name, critical, lines) in &info.extensions {
                writeln!(
                    w,
                    "      {name}: {}",
                    if *critical { "critical" } else { "" }
                )?;
                for l in lines {
                    writeln!(w, "        {l}")?;
                }
            }
        }
        writeln!(w, "  Verify Certificate:")?;
        if info.self_signed {
            writeln!(w, "    self-signed certificate")
        } else if info.expired(now) {
            writeln!(w, "    certificate has expired")
        } else if info.not_yet_valid(now) {
            writeln!(w, "    certificate is not yet valid")
        } else {
            writeln!(w, "    chain not verified")
        }
    }
}

/// The rustls version this was built with, for the banner.
const RUSTLS_VERSION: &str = "0.23";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ciphers::{GROUPS, SIGALGS};

    fn style(colour: bool) -> Style {
        Style {
            colour,
            cipher_details: true,
            ..Default::default()
        }
    }

    fn accepted(version: Version, id: u16, preferred: bool, kx: Option<KxParams>) -> Accepted {
        let s = ciphers::by_id(id).unwrap();
        Accepted {
            version,
            id: id as u32,
            name: s.name,
            iana: s.iana,
            bits: s.bits,
            preferred,
            kx,
        }
    }

    #[test]
    fn cipher_lines_match_sslscan() {
        let plain = style(false);
        let c = accepted(
            Version::Tls12,
            0xC030,
            true,
            Some(KxParams::Ec { group: 29 }),
        );
        assert_eq!(
            plain.cipher_line(&c),
            "Preferred TLSv1.2  256 bits  ECDHE-RSA-AES256-GCM-SHA384   Curve 25519 DHE 253"
        );
        let c = accepted(Version::Tls12, 0x009D, false, None);
        assert_eq!(
            plain.cipher_line(&c),
            "Accepted  TLSv1.2  256 bits  AES256-GCM-SHA384            "
        );
        let c = accepted(Version::Tls12, 0xC0A1, false, None);
        assert_eq!(
            plain.cipher_line(&c),
            "Accepted  TLSv1.2  64 bits   AES256-CCM8                  "
        );
        let c = accepted(
            Version::Tls10,
            0x0039,
            false,
            Some(KxParams::Dh { bits: 1024 }),
        );
        assert_eq!(
            plain.cipher_line(&c),
            "Accepted  TLSv1.0  256 bits  DHE-RSA-AES256-SHA            DHE 1024 bits"
        );

        let colour = style(true);
        let c = accepted(Version::Tls13, 0x1301, true, None);
        assert_eq!(
            colour.cipher_line(&c),
            "\x1b[32mPreferred\x1b[0m \x1b[32mTLSv1.3\x1b[0m  \x1b[32m128\x1b[0m bits  \x1b[32mTLS_AES_128_GCM_SHA256       \x1b[0m"
        );
        let c = accepted(
            Version::Tls12,
            0x00A7,
            false,
            Some(KxParams::Dh { bits: 1024 }),
        );
        assert_eq!(
            colour.cipher_line(&c),
            "Accepted  TLSv1.2  \x1b[32m256\x1b[0m bits  \x1b[35mADH-AES256-GCM-SHA384        \x1b[0m DHE \x1b[33m1024\x1b[0m bits"
        );
        let c = accepted(
            Version::Tls11,
            0xC013,
            false,
            Some(KxParams::Ec { group: 23 }),
        );
        assert_eq!(
            colour.cipher_line(&c),
            "Accepted  \x1b[33mTLSv1.1\x1b[0m  \x1b[32m128\x1b[0m bits  ECDHE-RSA-AES128-SHA          Curve P-256 DHE 256"
        );
    }

    #[test]
    fn cipher_ids_and_iana_names() {
        let s = Style {
            iana: true,
            cipher_ids: true,
            cipher_details: true,
            ..Default::default()
        };
        let c = accepted(
            Version::Tls12,
            0xC030,
            true,
            Some(KxParams::Ec { group: 29 }),
        );
        assert_eq!(
            s.cipher_line(&c),
            "Preferred TLSv1.2  256 bits    0xC030 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384         Curve 25519 DHE 253"
        );
        let no_details = Style::default();
        assert_eq!(
            no_details.cipher_line(&c),
            "Preferred TLSv1.2  256 bits  ECDHE-RSA-AES256-GCM-SHA384  "
        );
        let ssl2 = Accepted {
            version: Version::Ssl2,
            id: 0x0700C0,
            name: "DES-CBC3-MD5",
            iana: "DES-CBC3-MD5",
            bits: 112,
            preferred: false,
            kx: None,
        };
        assert!(s.cipher_line(&ssl2).contains("0x0700C0 DES-CBC3-MD5"));
    }

    #[test]
    fn weak_ciphers_are_coloured() {
        let s = style(true);
        let null = accepted(Version::Tls12, 0x003B, false, None);
        assert!(s.cipher_line(&null).contains("\x1b[41mNULL-SHA256"));
        assert!(s.cipher_line(&null).contains("\x1b[41m0\x1b[0m bits    "));
        let exp = accepted(Version::Ssl3, 0x0003, false, None);
        let line = s.cipher_line(&exp);
        assert!(line.contains("\x1b[31mSSLv3\x1b[0m"));
        assert!(line.contains("\x1b[31mEXP-RC4-MD5"));
        let rc4 = accepted(Version::Tls10, 0x0005, false, None);
        assert!(s.cipher_line(&rc4).contains("\x1b[33mRC4-SHA"));
        assert_eq!(
            s.kx_details(KxParams::Dh { bits: 512 }),
            "DHE \x1b[31m512\x1b[0m bits"
        );
        assert_eq!(
            s.kx_details(KxParams::Ec { group: 30 }),
            "Curve \x1b[32m448\x1b[0m DHE 448"
        );
        assert_eq!(
            s.kx_details(KxParams::Ec { group: 19 }),
            "Curve P-192 DHE 192"
        );
        assert_eq!(
            s.kx_details(KxParams::Ec { group: 1 }),
            "Curve sect163k1 DHE 163"
        );
        assert_eq!(
            s.kx_details(KxParams::Ec { group: 0x9999 }),
            "Curve \x1b[31m0x9999\x1b[0m DHE 0"
        );
    }

    fn report() -> Report {
        Report {
            host: "127.0.0.1".into(),
            port: 4433,
            sni: "127.0.0.1".into(),
            ip: Some("127.0.0.1".parse().unwrap()),
            ..Default::default()
        }
    }

    fn render(s: &Style, sec: Section, r: &Report) -> String {
        let mut out = Vec::new();
        s.section(&mut out, sec, r).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn sections() {
        let mut r = report();
        let s = style(false);
        assert_eq!(
            render(&s, Section::Connected, &r),
            "Connected to 127.0.0.1\n\nTesting SSL server 127.0.0.1 on port 4433 using SNI name 127.0.0.1\n\n"
        );
        r.protocols = vec![
            (Version::Ssl2, false),
            (Version::Tls10, true),
            (Version::Tls13, true),
        ];
        assert_eq!(
            render(&s, Section::Protocols, &r),
            "  SSL/TLS Protocols:\nSSLv2     disabled\nTLSv1.0   enabled\nTLSv1.3   enabled\n\n"
        );
        let c = style(true);
        let out = render(&c, Section::Protocols, &r);
        assert!(out.contains("SSLv2     \x1b[32mdisabled\x1b[0m"));
        assert!(out.contains("TLSv1.0   \x1b[33menabled\x1b[0m"));
        assert!(out.starts_with("  \x1b[1;34mSSL/TLS Protocols:\x1b[0m\n"));

        r.fallback = Some(Fallback::Supported);
        assert_eq!(
            render(&s, Section::Fallback, &r),
            "  TLS Fallback SCSV:\nServer supports TLS Fallback SCSV\n\n"
        );
        r.fallback = Some(Fallback::NotSupported);
        assert!(
            render(&c, Section::Fallback, &r).contains("Server \x1b[31mdoes not\x1b[0m support")
        );
        r.fallback = Some(Fallback::NoTls);
        assert!(render(&s, Section::Fallback, &r).contains("skipping TLS Fallback SCSV check"));

        r.renegotiation = Some(Renegotiation::Secure);
        assert!(
            render(&s, Section::Renegotiation, &r)
                .contains("\nSecure session renegotiation supported\n")
        );
        r.renegotiation = Some(Renegotiation::Insecure);
        assert!(render(&c, Section::Renegotiation, &r).contains("\x1b[31mInsecure\x1b[0m session"));
        r.renegotiation = Some(Renegotiation::NotSupported);
        assert!(
            render(&s, Section::Renegotiation, &r).contains("Session renegotiation not supported")
        );
        assert!(
            render(&c, Section::Renegotiation, &r)
                .contains("Session renegotiation \x1b[32mnot supported\x1b[0m")
        );
        r.groups.clear();
        r.sigalgs.clear();
        assert_eq!(render(&s, Section::Groups, &r), "");
        assert_eq!(render(&s, Section::SignatureAlgorithms, &r), "");

        r.compression = Some(false);
        assert_eq!(
            render(&s, Section::Compression, &r),
            "  TLS Compression:\nCompression disabled\n\n"
        );
        r.compression = Some(true);
        assert!(render(&s, Section::Compression, &r).contains("Compression enabled (CRIME)"));

        r.heartbleed = vec![(Version::Tls13, false), (Version::Tls12, true)];
        assert_eq!(
            render(&s, Section::Heartbleed, &r),
            "  Heartbleed:\nTLSv1.3 not vulnerable to heartbleed\nTLSv1.2 vulnerable to heartbleed\n\n"
        );

        r.groups = vec![
            (Version::Tls13, GROUPS.iter().find(|g| g.id == 23).unwrap()),
            (Version::Tls13, GROUPS.iter().find(|g| g.id == 29).unwrap()),
        ];
        assert_eq!(
            render(&c, Section::Groups, &r),
            "\n  \x1b[1;34mServer Key Exchange Group(s):\x1b[0m\n\
             TLSv1.3  \x1b[32m128\x1b[0m bits  secp256r1 (NIST P-256)\x1b[0m\n\
             TLSv1.3  \x1b[32m128\x1b[0m bits  \x1b[32mx25519\x1b[0m\n"
        );
        r.sigalgs = vec![
            (
                Version::Tls12,
                SIGALGS.iter().find(|g| g.id == 0x0201).unwrap(),
            ),
            (
                Version::Tls12,
                SIGALGS.iter().find(|g| g.id == 0x0301).unwrap(),
            ),
            (
                Version::Tls12,
                SIGALGS.iter().find(|g| g.id == 0x0804).unwrap(),
            ),
        ];
        assert_eq!(
            render(&c, Section::SignatureAlgorithms, &r),
            "\n  \x1b[1;34mServer Signature Algorithm(s):\x1b[0m\n\
             TLSv1.2  \x1b[31mrsa_pkcs1_sha1\x1b[0m\n\
             TLSv1.2  \x1b[33mrsa_pkcs1_sha224\x1b[0m\n\
             TLSv1.2  rsa_pss_rsae_sha256\x1b[0m\n"
        );
        r.ciphers = vec![accepted(Version::Tls13, 0x1301, true, None)];
        assert_eq!(
            render(&s, Section::Ciphers, &r),
            "  Supported Server Cipher(s):\nPreferred TLSv1.3  128 bits  TLS_AES_128_GCM_SHA256       \n"
        );
        assert_eq!(
            render(&s, Section::Certificate, &r),
            "\n  SSL Certificate:\nUnable to retrieve the server certificate\n"
        );
    }

    #[test]
    fn banner() {
        let mut out = Vec::new();
        style(false).banner(&mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with(&format!("Version: {}\n", env!("CARGO_PKG_VERSION"))));
        assert!(text.ends_with("\n\n"));
    }

    fn cert_info(key: Key, self_signed: bool, not_before: i64, not_after: i64) -> CertInfo {
        CertInfo {
            pem: "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----".into(),
            version: 2,
            serial: "01".into(),
            sig_alg: "sha256WithRSAEncryption".into(),
            key_alg: "rsaEncryption".into(),
            key,
            subject: "localhost".into(),
            issuer: "Test CA".into(),
            subject_line: "/CN=localhost".into(),
            issuer_line: "/CN=Test CA".into(),
            altnames: Some("DNS:localhost".into()),
            self_signed,
            not_before,
            not_after,
            extensions: vec![(
                "X509v3 Basic Constraints".into(),
                true,
                vec!["CA:FALSE".into()],
            )],
        }
    }

    #[test]
    fn certificate_summary() {
        let mut r = report();
        let now = cert::now();
        r.certs = vec![cert_info(
            Key::Rsa {
                bits: 2048,
                modulus: vec![0xC0; 256],
                exponent: 65537,
            },
            false,
            1_609_459_200,
            now + 86_400 * 365,
        )];
        let s = style(false);
        let out = render(&s, Section::Certificate, &r);
        assert!(out.starts_with(
            "\n  SSL Certificate:\nSignature Algorithm: sha256WithRSAEncryption\nRSA Key Strength:    2048\n\n\
             Subject:  localhost\nAltnames: DNS:localhost\nIssuer:   Test CA\n\n\
             Not valid before: Jan  1 00:00:00 2021 GMT\nNot valid after:  "
        ));
        let c = style(true);
        let out = render(&c, Section::Certificate, &r);
        assert!(out.contains("Signature Algorithm: \x1b[32msha256WithRSAEncryption\x1b[0m"));
        assert!(out.contains("Not valid before: \x1b[32mJan  1"));

        r.certs = vec![cert_info(
            Key::Rsa {
                bits: 1024,
                modulus: vec![1; 128],
                exponent: 3,
            },
            true,
            now + 100,
            0,
        )];
        r.certs[0].sig_alg = "sha1WithRSAEncryption".into();
        let out = render(&c, Section::Certificate, &r);
        assert!(out.contains("Signature Algorithm: \x1b[31msha1WithRSAEncryption"));
        assert!(out.contains("RSA Key Strength:    \x1b[31m1024\x1b[0m"));
        assert!(out.contains("Issuer:   \x1b[31mTest CA\x1b[0m"));
        assert!(out.contains("Not valid before: \x1b[31m"));
        assert!(out.contains("Not valid after:  \x1b[31mJan  1 00:00:00 1970 GMT"));

        r.certs = vec![cert_info(
            Key::Ec {
                curve: "prime256v1".into(),
                bits: 128,
            },
            false,
            0,
            now + 1000,
        )];
        let out = render(&s, Section::Certificate, &r);
        assert!(out.contains("ECC Curve Name:      prime256v1\nECC Key Strength:    128\n"));
        r.certs[0].sig_alg = "ecdsa-with-SHA256".into();
        let out = render(&c, Section::Certificate, &r);
        assert!(out.contains("Signature Algorithm: ecdsa-with-SHA256\n"));
        assert!(out.contains("ECC Key Strength:    128\x1b[0m\n"));
        r.certs[0].key = Key::Rsa {
            bits: 3072,
            modulus: vec![],
            exponent: 3,
        };
        assert!(
            render(&c, Section::Certificate, &r)
                .contains("RSA Key Strength:    \x1b[32m3072\x1b[0m")
        );
        r.certs[0].key = Key::Dsa { bits: 1024 };
        assert!(render(&s, Section::Certificate, &r).contains("DSA Key Strength:    1024"));
        r.certs[0].key = Key::Ed25519;
        assert!(render(&s, Section::Certificate, &r).contains("Key Type:            ED25519"));
    }

    #[test]
    fn full_certificate() {
        let mut r = report();
        let now = cert::now();
        r.certs = vec![
            cert_info(
                Key::Rsa {
                    bits: 2048,
                    modulus: vec![0xC0; 16],
                    exponent: 65537,
                },
                true,
                0,
                now + 1000,
            ),
            cert_info(
                Key::Ec {
                    curve: "secp384r1".into(),
                    bits: 192,
                },
                false,
                0,
                1,
            ),
        ];
        let s = Style {
            show_certificate: true,
            ..Default::default()
        };
        let out = render(&s, Section::Certificate, &r);
        assert!(out.starts_with(
            "\n  SSL Certificate: \n    Certificate blob:\n-----BEGIN CERTIFICATE-----\n"
        ));
        assert!(out.contains("    Subject: /CN=localhost\n"));
        assert!(out.contains("      Modulus:\n          00:c0:c0:c0:c0:c0:c0:c0:c0:c0:c0:c0:c0:c0:c0:\n          c0:c0\n"));
        assert!(out.contains("      Exponent: 65537 (0x10001)\n"));
        assert!(out.contains("      X509v3 Basic Constraints: critical\n        CA:FALSE\n"));
        assert!(out.contains(
            "  Verify Certificate:\n    self-signed certificate\n\n  SSL Certificate:\n"
        ));
        assert!(!out.contains("secp384r1"));
        let s = Style {
            show_certificates: true,
            ..Default::default()
        };
        let out = render(&s, Section::Certificate, &r);
        assert!(out.contains("    ECC Public Key: (192 bit strength)\n      Curve: secp384r1\n"));
        assert!(out.contains("    certificate has expired\n"));
        r.certs[1].not_after = now + 1000;
        r.certs[1].not_before = now + 500;
        assert!(
            render(&s, Section::Certificate, &r).contains("    certificate is not yet valid\n")
        );
        r.certs[1].not_before = 0;
        r.certs[1].key = Key::Dsa { bits: 2048 };
        let out = render(&s, Section::Certificate, &r);
        assert!(out.contains("    chain not verified\n"));
        assert!(out.contains("    DSA Public Key: (2048 bit)\n"));
        r.certs[1].key = Key::Ed448;
        assert!(render(&s, Section::Certificate, &r).contains("    ED448 Public Key\n"));
    }
}
