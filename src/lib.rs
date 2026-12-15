//! sslscan-rs: a Rust rewrite of sslscan.
//!
//! TLS libraries refuse old protocol versions and weak cipher suites, so
//! the scanner writes its own ClientHello messages ([`tls`]) and reads
//! the server's answer up to ServerHelloDone. Each check ([`scan`]) is one
//! or more such exchanges on a new connection ([`net`]); the results are
//! collected in a [`report::Report`] and printed as sslscan prints them
//! ([`output`]), or as XML or JSON ([`xml`]).

pub mod cert;
pub mod ciphers;
pub mod cli;
pub mod net;
pub mod output;
pub mod report;
pub mod scan;
pub mod tls;
pub mod xml;

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::time::Duration;

use clap::Parser;

use net::{Endpoint, Family, StartTls};
use report::{Report, Section};
use scan::Scanner;

/// An SSL or TLS protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Version {
    Ssl2,
    Ssl3,
    Tls10,
    Tls11,
    Tls12,
    Tls13,
}

impl Version {
    /// All versions, oldest first.
    pub const ALL: [Version; 6] = [
        Version::Ssl2,
        Version::Ssl3,
        Version::Tls10,
        Version::Tls11,
        Version::Tls12,
        Version::Tls13,
    ];

    /// The version number on the wire.
    pub fn wire(self) -> u16 {
        match self {
            Version::Ssl2 => 0x0002,
            Version::Ssl3 => 0x0300,
            Version::Tls10 => 0x0301,
            Version::Tls11 => 0x0302,
            Version::Tls12 => 0x0303,
            Version::Tls13 => 0x0304,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Version::Ssl2 => "SSLv2",
            Version::Ssl3 => "SSLv3",
            Version::Tls10 => "TLSv1.0",
            Version::Tls11 => "TLSv1.1",
            Version::Tls12 => "TLSv1.2",
            Version::Tls13 => "TLSv1.3",
        }
    }

    /// The type and version attributes of sslscan's `<protocol>` element.
    pub fn xml_type(self) -> (&'static str, &'static str) {
        match self {
            Version::Ssl2 => ("ssl", "2"),
            Version::Ssl3 => ("ssl", "3"),
            Version::Tls10 => ("tls", "1.0"),
            Version::Tls11 => ("tls", "1.1"),
            Version::Tls12 => ("tls", "1.2"),
            Version::Tls13 => ("tls", "1.3"),
        }
    }

    /// The next older version.
    pub fn below(self) -> Option<Version> {
        let i = Version::ALL.iter().position(|v| *v == self)?;
        i.checked_sub(1).map(|j| Version::ALL[j])
    }
}

/// What to check and how.
#[derive(Clone, Debug)]
pub struct Options {
    /// The versions to test.
    pub versions: Vec<Version>,
    pub sni: Option<String>,
    pub family: Family,
    pub starttls: Option<StartTls>,
    pub timeout: Duration,
    pub connect_timeout: Duration,
    pub sleep: Duration,
    pub ciphers: bool,
    pub fallback: bool,
    pub renegotiation: bool,
    pub compression: bool,
    pub heartbleed: bool,
    pub groups: bool,
    pub sigalgs: bool,
    pub certificate: bool,
    pub verbose: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            versions: Version::ALL.to_vec(),
            sni: None,
            family: Family::Any,
            starttls: None,
            timeout: Duration::from_secs(3),
            connect_timeout: Duration::from_secs(75),
            sleep: Duration::ZERO,
            ciphers: true,
            fallback: true,
            renegotiation: true,
            compression: true,
            heartbleed: true,
            groups: true,
            sigalgs: false,
            certificate: true,
            verbose: false,
        }
    }
}

impl From<&cli::Args> for Options {
    fn from(a: &cli::Args) -> Self {
        let picks = [
            (a.ssl2, Version::Ssl2),
            (a.ssl3, Version::Ssl3),
            (a.tls10 || a.tlsall, Version::Tls10),
            (a.tls11 || a.tlsall, Version::Tls11),
            (a.tls12 || a.tlsall, Version::Tls12),
            (a.tls13 || a.tlsall, Version::Tls13),
        ];
        let mut versions: Vec<Version> = picks
            .iter()
            .filter(|(on, _)| *on)
            .map(|(_, v)| *v)
            .collect();
        if versions.is_empty() {
            versions = Version::ALL.to_vec();
        }
        let starttls = if a.starttls_smtp {
            Some(StartTls::Smtp)
        } else if a.starttls_imap {
            Some(StartTls::Imap)
        } else if a.starttls_pop3 {
            Some(StartTls::Pop3)
        } else if a.starttls_ftp {
            Some(StartTls::Ftp)
        } else {
            None
        };
        Options {
            versions,
            sni: a.sni_name.clone(),
            family: match (a.ipv4, a.ipv6) {
                (true, false) => Family::V4,
                (false, true) => Family::V6,
                _ => Family::Any,
            },
            starttls,
            timeout: Duration::from_secs(a.timeout.max(1)),
            connect_timeout: Duration::from_secs(a.connect_timeout.max(1)),
            sleep: Duration::from_millis(a.sleep),
            ciphers: !a.no_ciphersuites,
            fallback: !a.no_fallback,
            renegotiation: !a.no_renegotiation,
            compression: !a.no_compression,
            heartbleed: !a.no_heartbleed,
            groups: !a.no_groups,
            sigalgs: a.show_sigs,
            certificate: !a.no_check_certificate,
            verbose: a.verbose,
        }
    }
}

/// Removes the " (os error N)" Rust adds to system errors.
fn error_text(e: &io::Error) -> String {
    let s = e.to_string();
    match s.find(" (os error") {
        Some(i) => s[..i].to_string(),
        None => s,
    }
}

/// Scans one target (`host`, `host:port`, `[v6]:port`) and calls `emit`
/// after each section is done. Problems that stop the scan are returned
/// in [`Report::error`].
pub fn scan_target(spec: &str, opts: &Options, emit: &mut dyn FnMut(Section, &Report)) -> Report {
    let default_port = opts.starttls.map(|p| p.default_port()).unwrap_or(443);
    let mut r = Report {
        starttls: opts.starttls,
        ..Default::default()
    };
    let (host, port) = match net::split_host_port(spec.trim(), default_port) {
        Ok(hp) => hp,
        Err(e) => {
            r.host = spec.to_string();
            r.error = Some(e);
            return r;
        }
    };
    r.host = host.clone();
    r.port = port;
    r.sni = opts.sni.clone().unwrap_or_else(|| host.clone());
    let addrs = match net::resolve(&host, port, opts.family) {
        Ok(a) if !a.is_empty() => a,
        _ => {
            r.error = Some(format!("Could not resolve hostname {host}."));
            return r;
        }
    };
    let mut ep = None;
    let mut last = String::new();
    for addr in addrs {
        let candidate = Endpoint {
            addr,
            connect_timeout: opts.connect_timeout,
            timeout: opts.timeout,
            sleep: Duration::ZERO,
            starttls: opts.starttls,
        };
        match candidate.connect() {
            Ok(_) => {
                ep = Some(candidate);
                break;
            }
            Err(e) => {
                let stage = if e.kind() == io::ErrorKind::Other {
                    "starttls"
                } else {
                    "connect"
                };
                last = format!(
                    "Could not open a connection to host {host} ({}) on port {port} ({stage}: {}).",
                    addr.ip(),
                    error_text(&e)
                );
            }
        }
    }
    let Some(mut ep) = ep else {
        r.error = Some(last);
        return r;
    };
    r.ip = Some(ep.addr.ip());
    ep.sleep = opts.sleep;
    emit(Section::Connected, &r);
    let s = Scanner::new(ep, r.sni.clone());
    let note = |what: &str| {
        if opts.verbose {
            eprintln!("Checking {what}");
        }
    };

    for v in Version::ALL {
        if opts.versions.contains(&v) {
            note(v.name());
            r.protocols.push((v, s.version_enabled(v)));
        }
    }
    emit(Section::Protocols, &r);
    let mut enabled = r.enabled();
    enabled.sort_by(|a, b| b.cmp(a));

    if opts.fallback {
        note("TLS Fallback SCSV");
        // The check needs every version the server has, also those not
        // selected for testing.
        let mut all = enabled.clone();
        for v in [
            Version::Ssl3,
            Version::Tls10,
            Version::Tls11,
            Version::Tls12,
            Version::Tls13,
        ] {
            if !r.protocols.iter().any(|(p, _)| *p == v) && s.version_enabled(v) {
                all.push(v);
            }
        }
        r.fallback = Some(s.fallback(&all));
        emit(Section::Fallback, &r);
    }
    if opts.renegotiation {
        note("renegotiation");
        r.renegotiation = Some(s.renegotiation());
        emit(Section::Renegotiation, &r);
    }
    if opts.compression {
        note("compression");
        r.compression = Some(s.compression());
        emit(Section::Compression, &r);
    }
    if opts.heartbleed {
        for v in enabled.iter().filter(|v| **v >= Version::Tls10) {
            note(&format!("Heartbleed over {}", v.name()));
            r.heartbleed.push((*v, s.heartbleed(*v)));
        }
        emit(Section::Heartbleed, &r);
    }
    if opts.ciphers {
        for v in &enabled {
            note(&format!("{} cipher suites", v.name()));
            r.ciphers.extend(s.ciphers(*v));
        }
        emit(Section::Ciphers, &r);
    }
    let older = enabled
        .iter()
        .copied()
        .find(|v| *v >= Version::Tls10 && *v <= Version::Tls12);
    if opts.groups {
        if enabled.contains(&Version::Tls13) {
            note("TLSv1.3 groups");
            r.groups.extend(
                s.groups(Version::Tls13)
                    .into_iter()
                    .map(|g| (Version::Tls13, g)),
            );
        }
        if let Some(v) = older {
            note(&format!("{} curves", v.name()));
            r.groups.extend(s.groups(v).into_iter().map(|g| (v, g)));
        }
        emit(Section::Groups, &r);
    }
    if opts.sigalgs {
        for v in [Version::Tls13, Version::Tls12] {
            if enabled.contains(&v) {
                note(&format!("{} signature algorithms", v.name()));
                r.sigalgs.extend(s.sigalgs(v).into_iter().map(|a| (v, a)));
            }
        }
        emit(Section::SignatureAlgorithms, &r);
    }
    if opts.certificate {
        note("certificate");
        r.cert_checked = true;
        r.certs = s
            .certificates()
            .iter()
            .filter_map(|der| cert::parse(der).ok())
            .collect();
        emit(Section::Certificate, &r);
    }
    r
}

fn read_targets(path: &str) -> io::Result<Vec<String>> {
    Ok(std::fs::read_to_string(path)?
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect())
}

fn man_page() -> io::Result<Vec<u8>> {
    let man = clap_mangen::Man::new(cli::command());
    let mut page = Vec::new();
    man.render_title(&mut page)?;
    man.render_name_section(&mut page)?;
    man.render_synopsis_section(&mut page)?;
    man.render_description_section(&mut page)?;
    man.render_options_section(&mut page)?;
    for (title, text) in [("EXIT STATUS", cli::EXIT_STATUS), ("CAUTION", cli::CAUTION)] {
        page.extend_from_slice(
            format!(".SH {title}\n.PP\n{}\n", text.replace('-', "\\-")).as_bytes(),
        );
    }
    page.extend_from_slice(b".SH SEE ALSO\n.PP\nsslscan(1), openssl\\-s_client(1)\n");
    man.render_version_section(&mut page)?;
    Ok(page)
}

/// Opens an output file, or None for standard output (`-`).
fn open_output(path: &Option<String>) -> io::Result<Option<File>> {
    match path.as_deref() {
        None | Some("-") => Ok(None),
        Some(p) => File::create(p).map(Some),
    }
}

/// Runs the command line `args` (with the program name first), writing
/// to `out` and `err`. Returns the exit status.
pub fn run_with(args: Vec<OsString>, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let a = match cli::Args::try_parse_from(args) {
        Ok(a) => a,
        Err(e) => {
            let text = e.render().ansi().to_string();
            return if e.use_stderr() {
                let _ = write!(err, "{text}");
                2
            } else {
                let _ = write!(out, "{text}");
                0
            };
        }
    };
    if a.man {
        return match man_page() {
            Ok(p) => i32::from(out.write_all(&p).is_err()),
            Err(_) => 1,
        };
    }
    if let Some(shell) = a.completions {
        let mut script = Vec::new();
        clap_complete::generate(shell, &mut cli::command(), "sslscan-rs", &mut script);
        return i32::from(out.write_all(&script).is_err());
    }
    let colour = !a.no_colour && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty());
    let red = |s: &str| {
        if colour {
            format!("{}{s}{}", output::RED, output::RESET)
        } else {
            s.to_string()
        }
    };
    let mut targets = a.hosts.clone();
    if let Some(path) = &a.targets_file {
        match read_targets(path) {
            Ok(t) => targets.extend(t),
            Err(_) => {
                let _ = writeln!(
                    err,
                    "{}",
                    red(&format!("ERROR: Could not open targets file {path}."))
                );
                return 1;
            }
        }
    }
    if targets.is_empty() {
        let _ = write!(out, "{}", cli::command().render_help());
        return 0;
    }
    let mut xml_file = match open_output(&a.xml) {
        Ok(f) => f,
        Err(_) => {
            let path = a.xml.as_deref().unwrap_or_default();
            let _ = writeln!(
                err,
                "{}",
                red(&format!("ERROR: Could not open XML output file {path}."))
            );
            return 1;
        }
    };
    let mut json_file = match open_output(&a.json) {
        Ok(f) => f,
        Err(_) => {
            let path = a.json.as_deref().unwrap_or_default();
            let _ = writeln!(
                err,
                "{}",
                red(&format!("ERROR: Could not open JSON output file {path}."))
            );
            return 1;
        }
    };
    let text = a.xml.as_deref() != Some("-") && a.json.as_deref() != Some("-");
    let style = output::Style {
        colour,
        iana: a.iana_names,
        cipher_ids: a.show_cipher_ids,
        cipher_details: !a.no_cipher_details,
        show_certificate: a.show_certificate,
        show_certificates: a.show_certificates,
    };
    let opts = Options::from(&a);
    if text {
        let _ = style.banner(out);
    }
    let mut reports = Vec::new();
    for t in &targets {
        let r = scan_target(t, &opts, &mut |sec, r| {
            if text {
                let _ = style.section(out, sec, r);
                let _ = out.flush();
            }
        });
        if let Some(e) = &r.error {
            let _ = writeln!(err, "{}", red(&format!("ERROR: {e}")));
        }
        reports.push(r);
    }
    if a.xml.is_some() {
        let mut doc = xml::header();
        for r in &reports {
            doc.push_str(&xml::target(r, a.iana_names));
        }
        doc.push_str(xml::footer());
        let w: &mut dyn Write = match xml_file.as_mut() {
            Some(f) => f,
            None => out,
        };
        let _ = w.write_all(doc.as_bytes());
    }
    if a.json.is_some() {
        let doc = xml::json_document(&reports);
        let w: &mut dyn Write = match json_file.as_mut() {
            Some(f) => f,
            None => out,
        };
        let _ = w.write_all(doc.as_bytes());
    }
    0
}

/// Runs the program with the process arguments.
pub fn run() -> i32 {
    let stdout = io::stdout();
    let stderr = io::stderr();
    run_with(
        std::env::args_os().collect(),
        &mut stdout.lock(),
        &mut stderr.lock(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        std::iter::once("sslscan-rs")
            .chain(list.iter().copied())
            .map(OsString::from)
            .collect()
    }

    fn run_args(list: &[&str]) -> (i32, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_with(args(list), &mut out, &mut err);
        (
            code,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        )
    }

    #[test]
    fn versions() {
        assert_eq!(Version::Tls13.below(), Some(Version::Tls12));
        assert_eq!(Version::Ssl2.below(), None);
        assert_eq!(Version::Tls11.wire(), 0x0302);
        assert_eq!(Version::Ssl3.xml_type(), ("ssl", "3"));
        assert_eq!(Version::Tls13.xml_type(), ("tls", "1.3"));
        assert!(Version::Tls10 > Version::Ssl3);
        let names: Vec<_> = Version::ALL.iter().map(|v| v.name()).collect();
        assert_eq!(
            names,
            ["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
        );
        assert_eq!(Version::Ssl2.wire(), 2);
        assert_eq!(Version::Ssl2.xml_type(), ("ssl", "2"));
        assert_eq!(Version::Tls10.xml_type().1, "1.0");
        assert_eq!(Version::Tls11.xml_type().1, "1.1");
        assert_eq!(Version::Tls12.xml_type().1, "1.2");
    }

    #[test]
    fn options_from_args() {
        let a = cli::Args::try_parse_from(args(&[
            "--tls12",
            "--ssl3",
            "--no-groups",
            "--starttls-imap",
            "-6",
            "x",
        ]))
        .unwrap();
        let o = Options::from(&a);
        assert_eq!(o.versions, vec![Version::Ssl3, Version::Tls12]);
        assert!(!o.groups && o.ciphers);
        assert_eq!(o.starttls, Some(StartTls::Imap));
        assert_eq!(o.family, Family::V6);
        let a =
            cli::Args::try_parse_from(args(&["--tlsall", "--starttls-pop3", "-4", "x"])).unwrap();
        let o = Options::from(&a);
        assert_eq!(o.versions, &Version::ALL[2..]);
        assert_eq!(o.starttls, Some(StartTls::Pop3));
        assert_eq!(o.family, Family::V4);
        let a =
            cli::Args::try_parse_from(args(&["--starttls-ftp", "--starttls-smtp", "x"])).unwrap();
        assert_eq!(Options::from(&a).starttls, Some(StartTls::Smtp));
        let a = cli::Args::try_parse_from(args(&["--starttls-ftp", "x"])).unwrap();
        assert_eq!(Options::from(&a).starttls, Some(StartTls::Ftp));
        let o = Options::from(&cli::Args::try_parse_from(args(&["x"])).unwrap());
        assert_eq!(o.versions, Version::ALL);
        assert_eq!(o.timeout, Options::default().timeout);
    }

    #[test]
    fn help_version_man_completions() {
        let (code, out, _) = run_args(&[]);
        assert_eq!(code, 0);
        assert!(out.contains("Usage: sslscan-rs"));
        let (code, out, _) = run_args(&["--version"]);
        assert_eq!(code, 0);
        assert!(out.contains(env!("CARGO_PKG_VERSION")));
        let (code, out, _) = run_args(&["--man"]);
        assert_eq!(code, 0);
        assert!(out.contains(".SH EXIT STATUS"));
        assert!(out.contains("\\-\\-starttls\\-smtp"));
        let (code, out, _) = run_args(&["--completions", "bash"]);
        assert_eq!(code, 0);
        assert!(out.contains("sslscan-rs"));
        let (code, _, err) = run_args(&["--bogus"]);
        assert_eq!(code, 2);
        assert!(err.contains("--bogus"));
    }

    #[test]
    fn errors() {
        let (code, _, err) = run_args(&["--no-colour", "--targets=/nonexistent/targets.txt"]);
        assert_eq!(code, 1);
        assert_eq!(
            err,
            "ERROR: Could not open targets file /nonexistent/targets.txt.\n"
        );
        let (code, _, err) = run_args(&["--xml=/nonexistent/x.xml", "127.0.0.1:1"]);
        assert_eq!(code, 1);
        assert!(err.contains("ERROR: Could not open XML output file /nonexistent/x.xml."));
        let (code, _, err) = run_args(&["--json=/nonexistent/x.json", "127.0.0.1:1"]);
        assert_eq!(code, 1);
        assert!(err.contains("Could not open JSON output file"));
        let (code, out, err) = run_args(&[
            "--no-colour",
            "host:notaport",
            "nonexistent.invalid",
            "[::1",
        ]);
        assert_eq!(code, 0);
        assert!(out.starts_with("Version: "));
        assert!(err.contains("ERROR: invalid port in \"host:notaport\""));
        assert!(err.contains("ERROR: Could not resolve hostname nonexistent.invalid."));
        assert!(err.contains("ERROR: missing ] in"));
        let (_, _, err) = run_args(&["-6", "127.0.0.1"]);
        assert!(err.contains("\x1b[31mERROR: Could not resolve hostname 127.0.0.1.\x1b[0m"));
    }

    #[test]
    fn error_texts() {
        let e = io::Error::from_raw_os_error(111);
        assert!(!error_text(&e).contains("os error"));
        assert_eq!(error_text(&io::Error::other("plain")), "plain");
    }

    #[test]
    fn targets_file() {
        let dir = std::env::temp_dir().join(format!("sslscan-rs-unit-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("targets.txt");
        std::fs::write(&path, "# comment\n\n host1:443 \nhost2\n").unwrap();
        assert_eq!(
            read_targets(path.to_str().unwrap()).unwrap(),
            vec!["host1:443", "host2"]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
