//! sslscan's XML output (`--xml=FILE`), and the JSON output this port
//! adds (`--json=FILE`).

use serde_json::{Value, json};

use crate::cert::{self, CertInfo, Key};
use crate::ciphers;
use crate::report::Report;
use crate::scan::{Accepted, Fallback, Renegotiation};
use crate::tls::KxParams;

/// Escapes text for an XML attribute.
fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Text for a CDATA section (which cannot contain `]]>`).
fn cdata(s: &str) -> String {
    format!("<![CDATA[{}]]>", s.replace("]]>", "]]]]><![CDATA[>"))
}

pub fn header() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<document title=\"SSLScan Results\" version=\"{}\" web=\"https://github.com/rangertaha/sslscan-rs\">\n",
        env!("CARGO_PKG_VERSION")
    )
}

pub fn footer() -> &'static str {
    "</document>\n"
}

fn id_string(c: &Accepted) -> String {
    if c.version == crate::Version::Ssl2 {
        format!("0x{:06X}", c.id)
    } else {
        format!("0x{:04X}", c.id)
    }
}

/// One `<ssltest>` element.
pub fn target(r: &Report, iana: bool) -> String {
    let mut x = String::new();
    if let Some(err) = &r.error {
        x.push_str(&format!(
            " <ssltest host=\"{}\" port=\"{}\">\n  <error>{}</error>\n </ssltest>\n",
            esc(&r.host),
            r.port,
            esc(err)
        ));
        return x;
    }
    x.push_str(&format!(
        " <ssltest host=\"{}\" sniname=\"{}\" port=\"{}\">\n",
        esc(&r.host),
        esc(&r.sni),
        r.port
    ));
    for (v, on) in &r.protocols {
        let (typ, ver) = v.xml_type();
        x.push_str(&format!(
            "  <protocol type=\"{typ}\" version=\"{ver}\" enabled=\"{}\" />\n",
            u8::from(*on)
        ));
    }
    match r.fallback {
        Some(Fallback::Supported) => x.push_str("  <fallback supported=\"1\" />\n"),
        Some(Fallback::NotSupported) => x.push_str("  <fallback supported=\"0\" />\n"),
        _ => {}
    }
    match r.renegotiation {
        Some(Renegotiation::Secure) => {
            x.push_str("  <renegotiation supported=\"1\" secure=\"1\" />\n")
        }
        Some(Renegotiation::Insecure) => {
            x.push_str("  <renegotiation supported=\"1\" secure=\"0\" />\n")
        }
        Some(Renegotiation::NotSupported) => {
            x.push_str("  <renegotiation supported=\"0\" secure=\"0\" />\n")
        }
        None => {}
    }
    if let Some(c) = r.compression {
        x.push_str(&format!(
            "  <compression supported=\"{}\" />\n",
            u8::from(c)
        ));
    }
    for (v, vulnerable) in &r.heartbleed {
        x.push_str(&format!(
            "  <heartbleed sslversion=\"{}\" vulnerable=\"{}\" />\n",
            v.name(),
            u8::from(*vulnerable)
        ));
    }
    for c in &r.ciphers {
        let name = if iana { c.iana } else { c.name };
        x.push_str(&format!(
            "  <cipher status=\"{}\" sslversion=\"{}\" bits=\"{}\" cipher=\"{}\" id=\"{}\" strength=\"{}\"",
            if c.preferred { "preferred" } else { "accepted" },
            c.version.name(),
            c.bits,
            esc(name),
            id_string(c),
            ciphers::strength(name, c.version).as_str()
        ));
        match c.kx {
            Some(KxParams::Dh { bits }) => x.push_str(&format!(" dhebits=\"{bits}\"")),
            Some(KxParams::Ec { group }) => {
                let (curve, bits) = ciphers::curve_details(group);
                x.push_str(&format!(" curve=\"{}\" ecdhebits=\"{bits}\"", esc(&curve)));
            }
            None => {}
        }
        x.push_str(" />\n");
    }
    for (v, g) in &r.groups {
        x.push_str(&format!(
            "  <group sslversion=\"{}\" bits=\"{}\" name=\"{}\" id=\"0x{:04x}\" />\n",
            v.name(),
            g.bits,
            esc(g.name),
            g.id
        ));
    }
    for (v, s) in &r.sigalgs {
        x.push_str(&format!(
            "  <connection-signature-algorithm sslversion=\"{}\" name=\"{}\" id=\"0x{:04x}\" />\n",
            v.name(),
            esc(s.name),
            s.id
        ));
    }
    if r.cert_checked
        && let Some(c) = r.certs.first()
    {
        x.push_str(" <certificates>\n");
        x.push_str(&certificate(c, cert::now()));
        x.push_str(" </certificates>\n");
    }
    x.push_str(" </ssltest>\n");
    x
}

fn certificate(c: &CertInfo, now: i64) -> String {
    let mut x = String::from("  <certificate type=\"short\">\n");
    x.push_str(&format!(
        "   <signature-algorithm>{}</signature-algorithm>\n",
        esc(&c.sig_alg)
    ));
    let weak = c.key.weak();
    match &c.key {
        Key::Rsa { bits, .. } | Key::Dsa { bits } => x.push_str(&format!(
            "   <pk error=\"{weak}\" type=\"{}\" bits=\"{bits}\" />\n",
            c.key.type_name()
        )),
        Key::Ec { curve, bits } => x.push_str(&format!(
            "   <pk error=\"{weak}\" type=\"EC\" curve_name=\"{}\" bits=\"{bits}\" />\n",
            esc(curve)
        )),
        other => x.push_str(&format!(
            "   <pk error=\"false\" type=\"{}\" />\n",
            esc(other.type_name())
        )),
    }
    x.push_str(&format!("   <subject>{}</subject>\n", cdata(&c.subject)));
    if let Some(alt) = &c.altnames {
        x.push_str(&format!("   <altnames>{}</altnames>\n", cdata(alt)));
    }
    x.push_str(&format!("   <issuer>{}</issuer>\n", cdata(&c.issuer)));
    x.push_str(&format!(
        "   <self-signed>{}</self-signed>\n",
        c.self_signed
    ));
    x.push_str(&format!(
        "   <not-valid-before>{}</not-valid-before>\n",
        cert::openssl_time(c.not_before)
    ));
    x.push_str(&format!(
        "   <not-yet-valid>{}</not-yet-valid>\n",
        c.not_yet_valid(now)
    ));
    x.push_str(&format!(
        "   <not-valid-after>{}</not-valid-after>\n",
        cert::openssl_time(c.not_after)
    ));
    x.push_str(&format!("   <expired>{}</expired>\n", c.expired(now)));
    x.push_str("  </certificate>\n");
    x
}

/// One target as JSON.
pub fn json_target(r: &Report) -> Value {
    let now = cert::now();
    let mut t = json!({
        "host": r.host,
        "port": r.port,
        "sni": r.sni,
    });
    if let Some(p) = r.starttls {
        t["starttls"] = json!(p.name().to_ascii_lowercase());
    }
    if let Some(err) = &r.error {
        t["error"] = json!(err);
        return t;
    }
    t["ip"] = json!(r.ip.map(|i| i.to_string()));
    t["protocols"] = r
        .protocols
        .iter()
        .map(|(v, on)| json!({"version": v.name(), "enabled": on}))
        .collect();
    if let Some(f) = r.fallback {
        t["fallback_scsv"] = match f {
            Fallback::Supported => json!(true),
            Fallback::NotSupported => json!(false),
            Fallback::NoTls => Value::Null,
        };
    }
    if let Some(reneg) = r.renegotiation {
        t["renegotiation"] = json!({
            "supported": reneg != Renegotiation::NotSupported,
            "secure": reneg == Renegotiation::Secure,
        });
    }
    if let Some(c) = r.compression {
        t["compression"] = json!(c);
    }
    if !r.heartbleed.is_empty() {
        t["heartbleed"] = r
            .heartbleed
            .iter()
            .map(|(v, vuln)| json!({"version": v.name(), "vulnerable": vuln}))
            .collect();
    }
    t["ciphers"] = r
        .ciphers
        .iter()
        .map(|c| {
            let mut o = json!({
                "status": if c.preferred { "preferred" } else { "accepted" },
                "version": c.version.name(),
                "bits": c.bits,
                "name": c.name,
                "iana": c.iana,
                "id": id_string(c),
                "strength": ciphers::strength(c.name, c.version).as_str(),
            });
            match c.kx {
                Some(KxParams::Dh { bits }) => o["dhe_bits"] = json!(bits),
                Some(KxParams::Ec { group }) => {
                    let (curve, bits) = ciphers::curve_details(group);
                    o["curve"] = json!(curve);
                    o["ecdhe_bits"] = json!(bits);
                }
                None => {}
            }
            o
        })
        .collect();
    t["groups"] = r
        .groups
        .iter()
        .map(|(v, g)| json!({"version": v.name(), "bits": g.bits, "name": g.name, "id": format!("0x{:04x}", g.id)}))
        .collect();
    t["signature_algorithms"] = r
        .sigalgs
        .iter()
        .map(|(v, s)| json!({"version": v.name(), "name": s.name, "id": format!("0x{:04x}", s.id)}))
        .collect();
    if r.cert_checked {
        t["certificates"] = r
            .certs
            .iter()
            .map(|c| {
                let mut key = json!({"type": c.key.type_name(), "weak": c.key.weak()});
                match &c.key {
                    Key::Rsa { bits, .. } | Key::Dsa { bits } => key["bits"] = json!(bits),
                    Key::Ec { curve, bits } => {
                        key["curve"] = json!(curve);
                        key["bits"] = json!(bits);
                    }
                    _ => {}
                }
                json!({
                    "subject": c.subject,
                    "subject_dn": c.subject_line,
                    "issuer": c.issuer,
                    "issuer_dn": c.issuer_line,
                    "altnames": c.altnames,
                    "serial": c.serial,
                    "signature_algorithm": c.sig_alg,
                    "key": key,
                    "self_signed": c.self_signed,
                    "not_valid_before": cert::openssl_time(c.not_before),
                    "not_valid_after": cert::openssl_time(c.not_after),
                    "not_yet_valid": c.not_yet_valid(now),
                    "expired": c.expired(now),
                    "pem": c.pem,
                })
            })
            .collect();
    }
    t
}

/// The JSON document for all targets.
pub fn json_document(reports: &[Report]) -> String {
    let doc = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "targets": reports.iter().map(json_target).collect::<Vec<_>>(),
    });
    let mut s = serde_json::to_string_pretty(&doc).unwrap_or_default();
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Version;
    use crate::ciphers::{GROUPS, SIGALGS};

    fn sample() -> Report {
        let s = ciphers::by_id(0xC030).unwrap();
        let d = ciphers::by_id(0x009F).unwrap();
        Report {
            host: "a&b".into(),
            port: 443,
            sni: "a&b".into(),
            ip: Some("127.0.0.1".parse().unwrap()),
            protocols: vec![(Version::Ssl2, false), (Version::Tls12, true)],
            fallback: Some(Fallback::Supported),
            renegotiation: Some(Renegotiation::Secure),
            compression: Some(false),
            heartbleed: vec![(Version::Tls12, false)],
            ciphers: vec![
                Accepted {
                    version: Version::Tls12,
                    id: s.id as u32,
                    name: s.name,
                    iana: s.iana,
                    bits: s.bits,
                    preferred: true,
                    kx: Some(KxParams::Ec { group: 29 }),
                },
                Accepted {
                    version: Version::Tls12,
                    id: d.id as u32,
                    name: d.name,
                    iana: d.iana,
                    bits: d.bits,
                    preferred: false,
                    kx: Some(KxParams::Dh { bits: 2048 }),
                },
            ],
            groups: vec![(Version::Tls13, GROUPS.iter().find(|g| g.id == 23).unwrap())],
            sigalgs: vec![(
                Version::Tls13,
                SIGALGS.iter().find(|g| g.id == 0x0804).unwrap(),
            )],
            certs: vec![CertInfo {
                pem: String::new(),
                version: 2,
                serial: "01".into(),
                sig_alg: "sha256WithRSAEncryption".into(),
                key_alg: "rsaEncryption".into(),
                key: Key::Rsa {
                    bits: 2048,
                    modulus: vec![],
                    exponent: 3,
                },
                subject: "localhost".into(),
                issuer: "localhost".into(),
                subject_line: "/CN=localhost".into(),
                issuer_line: "/CN=localhost".into(),
                altnames: Some("DNS:localhost".into()),
                self_signed: true,
                not_before: 0,
                not_after: 1,
                extensions: vec![],
            }],
            cert_checked: true,
            ..Default::default()
        }
    }

    #[test]
    fn xml_like_sslscan() {
        let x = target(&sample(), false);
        let want = [
            " <ssltest host=\"a&amp;b\" sniname=\"a&amp;b\" port=\"443\">",
            "  <protocol type=\"ssl\" version=\"2\" enabled=\"0\" />",
            "  <protocol type=\"tls\" version=\"1.2\" enabled=\"1\" />",
            "  <fallback supported=\"1\" />",
            "  <renegotiation supported=\"1\" secure=\"1\" />",
            "  <compression supported=\"0\" />",
            "  <heartbleed sslversion=\"TLSv1.2\" vulnerable=\"0\" />",
            "  <cipher status=\"preferred\" sslversion=\"TLSv1.2\" bits=\"256\" cipher=\"ECDHE-RSA-AES256-GCM-SHA384\" id=\"0xC030\" strength=\"strong\" curve=\"25519\" ecdhebits=\"253\" />",
            "  <cipher status=\"accepted\" sslversion=\"TLSv1.2\" bits=\"256\" cipher=\"DHE-RSA-AES256-GCM-SHA384\" id=\"0x009F\" strength=\"strong\" dhebits=\"2048\" />",
            "  <group sslversion=\"TLSv1.3\" bits=\"128\" name=\"secp256r1 (NIST P-256)\" id=\"0x0017\" />",
            "  <connection-signature-algorithm sslversion=\"TLSv1.3\" name=\"rsa_pss_rsae_sha256\" id=\"0x0804\" />",
            " <certificates>",
            "  <certificate type=\"short\">",
            "   <signature-algorithm>sha256WithRSAEncryption</signature-algorithm>",
            "   <pk error=\"false\" type=\"RSA\" bits=\"2048\" />",
            "   <subject><![CDATA[localhost]]></subject>",
            "   <altnames><![CDATA[DNS:localhost]]></altnames>",
            "   <issuer><![CDATA[localhost]]></issuer>",
            "   <self-signed>true</self-signed>",
            "   <not-valid-before>Jan  1 00:00:00 1970 GMT</not-valid-before>",
            "   <not-yet-valid>false</not-yet-valid>",
            "   <not-valid-after>Jan  1 00:00:01 1970 GMT</not-valid-after>",
            "   <expired>true</expired>",
            "  </certificate>",
            " </certificates>",
            " </ssltest>",
        ];
        assert_eq!(x.lines().collect::<Vec<_>>(), want);
        assert!(
            target(&sample(), true).contains("cipher=\"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384\"")
        );
        assert!(header().starts_with(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<document title=\"SSLScan Results\""
        ));
        assert_eq!(footer(), "</document>\n");
    }

    #[test]
    fn xml_variants() {
        let mut r = sample();
        r.fallback = Some(Fallback::NotSupported);
        r.renegotiation = Some(Renegotiation::Insecure);
        r.certs[0].key = Key::Ec {
            curve: "prime256v1".into(),
            bits: 128,
        };
        let x = target(&r, false);
        assert!(x.contains("<fallback supported=\"0\" />"));
        assert!(x.contains("<renegotiation supported=\"1\" secure=\"0\" />"));
        assert!(
            x.contains("<pk error=\"false\" type=\"EC\" curve_name=\"prime256v1\" bits=\"128\" />")
        );
        r.renegotiation = Some(Renegotiation::NotSupported);
        r.certs[0].key = Key::Ed25519;
        r.certs[0].altnames = None;
        let x = target(&r, false);
        assert!(x.contains("<renegotiation supported=\"0\" secure=\"0\" />"));
        assert!(x.contains("<pk error=\"false\" type=\"ED25519\" />"));
        assert!(!x.contains("altnames"));
        r.error = Some("refused <x>".into());
        assert_eq!(
            target(&r, false),
            " <ssltest host=\"a&amp;b\" port=\"443\">\n  <error>refused &lt;x&gt;</error>\n </ssltest>\n"
        );
        assert_eq!(esc("'\""), "&apos;&quot;");
        assert_eq!(cdata("a]]>b"), "<![CDATA[a]]]]><![CDATA[>b]]>");
        let ssl2 = Accepted {
            version: Version::Ssl2,
            id: 0x0700C0,
            name: "DES-CBC3-MD5",
            iana: "DES-CBC3-MD5",
            bits: 112,
            preferred: true,
            kx: None,
        };
        assert_eq!(id_string(&ssl2), "0x0700C0");
    }

    #[test]
    fn json_document_fields() {
        let mut r = sample();
        r.starttls = Some(crate::net::StartTls::Smtp);
        let doc: Value = serde_json::from_str(&json_document(&[r])).unwrap();
        let t = &doc["targets"][0];
        assert_eq!(t["host"], "a&b");
        assert_eq!(t["starttls"], "smtp");
        assert_eq!(t["ip"], "127.0.0.1");
        assert_eq!(t["protocols"][1]["version"], "TLSv1.2");
        assert_eq!(t["protocols"][1]["enabled"], true);
        assert_eq!(t["fallback_scsv"], true);
        assert_eq!(t["renegotiation"]["secure"], true);
        assert_eq!(t["compression"], false);
        assert_eq!(t["heartbleed"][0]["vulnerable"], false);
        assert_eq!(
            t["ciphers"][0]["iana"],
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        );
        assert_eq!(t["ciphers"][0]["curve"], "25519");
        assert_eq!(t["ciphers"][1]["dhe_bits"], 2048);
        assert_eq!(t["groups"][0]["id"], "0x0017");
        assert_eq!(t["signature_algorithms"][0]["name"], "rsa_pss_rsae_sha256");
        assert_eq!(t["certificates"][0]["key"]["bits"], 2048);
        assert_eq!(t["certificates"][0]["expired"], true);

        let mut r = sample();
        r.fallback = Some(Fallback::NoTls);
        r.certs[0].key = Key::Ec {
            curve: "secp384r1".into(),
            bits: 192,
        };
        let t = json_target(&r);
        assert_eq!(t["fallback_scsv"], Value::Null);
        assert_eq!(t["certificates"][0]["key"]["curve"], "secp384r1");
        r.certs[0].key = Key::Ed448;
        assert!(
            json_target(&r)["certificates"][0]["key"]
                .get("bits")
                .is_none()
        );
        r.error = Some("no route".into());
        let t = json_target(&r);
        assert_eq!(t["error"], "no route");
        assert!(t.get("ciphers").is_none());
    }
}
