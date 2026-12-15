//! The command line, with sslscan's option names.

use clap::{CommandFactory, Parser};

pub const ABOUT: &str =
    "Check which SSL/TLS versions, cipher suites and key exchange groups a server accepts.";

pub const LONG_ABOUT: &str = "\
Connects to a TLS server and sends its own ClientHello messages to find out which \
SSL and TLS versions, cipher suites (in the server's order of preference), key \
exchange groups and signature algorithms the server accepts. Checks TLS Fallback \
SCSV, secure renegotiation, TLS compression and Heartbleed, and shows the server \
certificate. The output follows sslscan. Use it on servers you run or are allowed \
to test.";

pub const EXIT_STATUS: &str = "\
Exit status: 0 when the scans ran, also when a target could not be reached (the \
error is printed, as sslscan does); 1 when the targets file or an output file \
cannot be opened; 2 for command line errors.";

pub const CAUTION: &str = "\
Every check opens a new connection: a full scan makes several hundred connections \
to the server. Use --sleep to slow down, and only scan servers you run or are \
allowed to test.";

#[derive(Parser, Debug, Default)]
#[command(
    name = "sslscan-rs",
    version,
    about = ABOUT,
    long_about = LONG_ABOUT,
    after_help = "Example:\n  sslscan-rs 127.0.0.1\n  sslscan-rs [::1]:8443\n  sslscan-rs --starttls-smtp mail.example.org"
)]
pub struct Args {
    /// Hosts to scan: host, host:port, [IPv6] or [IPv6]:port (port 443 by default)
    #[arg(value_name = "HOST[:PORT]")]
    pub hosts: Vec<String>,

    /// A file with one host[:port] per line
    #[arg(long = "targets", value_name = "FILE")]
    pub targets_file: Option<String>,
    /// Host name for SNI (default: the host)
    #[arg(long, value_name = "NAME")]
    pub sni_name: Option<String>,
    /// Only use IPv4
    #[arg(short = '4', long)]
    pub ipv4: bool,
    /// Only use IPv6
    #[arg(short = '6', long)]
    pub ipv6: bool,

    /// Show full certificate information
    #[arg(long)]
    pub show_certificate: bool,
    /// Show full information for every certificate in the chain
    #[arg(long)]
    pub show_certificates: bool,
    /// Do not check the certificate
    #[arg(long)]
    pub no_check_certificate: bool,

    /// Only check SSLv2
    #[arg(long)]
    pub ssl2: bool,
    /// Only check SSLv3
    #[arg(long)]
    pub ssl3: bool,
    /// Only check TLSv1.0
    #[arg(long)]
    pub tls10: bool,
    /// Only check TLSv1.1
    #[arg(long)]
    pub tls11: bool,
    /// Only check TLSv1.2
    #[arg(long)]
    pub tls12: bool,
    /// Only check TLSv1.3
    #[arg(long)]
    pub tls13: bool,
    /// Only check TLS (all versions)
    #[arg(long)]
    pub tlsall: bool,
    /// Show cipher ids
    #[arg(long)]
    pub show_cipher_ids: bool,
    /// Use IANA/RFC cipher names rather than OpenSSL ones
    #[arg(long)]
    pub iana_names: bool,

    /// Do not show EC curve names and DHE key lengths
    #[arg(long)]
    pub no_cipher_details: bool,
    /// Do not check for supported cipher suites
    #[arg(long)]
    pub no_ciphersuites: bool,
    /// Do not check for TLS compression (CRIME)
    #[arg(long)]
    pub no_compression: bool,
    /// Do not check for TLS Fallback SCSV
    #[arg(long)]
    pub no_fallback: bool,
    /// Do not enumerate key exchange groups
    #[arg(long)]
    pub no_groups: bool,
    /// Do not check for OpenSSL Heartbleed (CVE-2014-0160)
    #[arg(long)]
    pub no_heartbleed: bool,
    /// Do not check for TLS renegotiation
    #[arg(long)]
    pub no_renegotiation: bool,
    /// Enumerate signature algorithms
    #[arg(long)]
    pub show_sigs: bool,

    /// STARTTLS setup for FTP
    #[arg(long)]
    pub starttls_ftp: bool,
    /// STARTTLS setup for IMAP
    #[arg(long)]
    pub starttls_imap: bool,
    /// STARTTLS setup for POP3
    #[arg(long)]
    pub starttls_pop3: bool,
    /// STARTTLS setup for SMTP
    #[arg(long)]
    pub starttls_smtp: bool,

    /// Disable coloured output
    #[arg(long = "no-colour", visible_alias = "no-color")]
    pub no_colour: bool,
    /// Pause between connections, in milliseconds
    #[arg(long, value_name = "MSEC", default_value_t = 0)]
    pub sleep: u64,
    /// Socket read and write timeout, in seconds
    #[arg(long, value_name = "SEC", default_value_t = 3)]
    pub timeout: u64,
    /// Connect timeout, in seconds
    #[arg(long, value_name = "SEC", default_value_t = 75)]
    pub connect_timeout: u64,
    /// Print each check to standard error as it runs
    #[arg(long)]
    pub verbose: bool,
    /// Write sslscan's XML to FILE (- for standard output)
    #[arg(long, value_name = "FILE")]
    pub xml: Option<String>,
    /// Write JSON to FILE (- for standard output)
    #[arg(long, value_name = "FILE")]
    pub json: Option<String>,

    /// Print the man page
    #[arg(long, hide = true)]
    pub man: bool,
    /// Print shell completions (bash, zsh, fish, elvish, powershell)
    #[arg(long, hide = true, value_name = "SHELL")]
    pub completions: Option<clap_complete::Shell>,
}

/// The command description used by -h, the man page and completions.
pub fn command() -> clap::Command {
    Args::command()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_is_valid() {
        command().debug_assert();
    }

    #[test]
    fn sslscan_options_parse() {
        let a = Args::try_parse_from([
            "sslscan-rs",
            "--no-colour",
            "--sni-name=example.org",
            "--tls12",
            "--timeout=5",
            "--sleep=10",
            "--xml=-",
            "-4",
            "127.0.0.1:8443",
        ])
        .unwrap();
        assert!(a.no_colour && a.tls12 && a.ipv4);
        assert_eq!(a.sni_name.as_deref(), Some("example.org"));
        assert_eq!((a.timeout, a.sleep, a.connect_timeout), (5, 10, 75));
        assert_eq!(a.xml.as_deref(), Some("-"));
        assert_eq!(a.hosts, vec!["127.0.0.1:8443".to_string()]);
        let a = Args::try_parse_from(["sslscan-rs", "--no-color", "--targets", "t.txt"]).unwrap();
        assert!(a.no_colour);
        assert_eq!(a.targets_file.as_deref(), Some("t.txt"));
        assert!(Args::try_parse_from(["sslscan-rs", "--timeout=x"]).is_err());
    }
}
