//! The results of scanning one target, filled in section by section.

use std::net::IpAddr;

use crate::Version;
use crate::cert::CertInfo;
use crate::ciphers::{Group, SigAlg};
use crate::net::StartTls;
use crate::scan::{Accepted, Fallback, Renegotiation};

/// The parts of the output, in the order they are printed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Connected,
    Protocols,
    Fallback,
    Renegotiation,
    Compression,
    Heartbleed,
    Ciphers,
    Groups,
    SignatureAlgorithms,
    Certificate,
}

/// Everything found about one target.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub host: String,
    pub port: u16,
    pub sni: String,
    pub starttls: Option<StartTls>,
    /// The address connected to.
    pub ip: Option<IpAddr>,
    /// Why the target could not be scanned.
    pub error: Option<String>,
    /// The versions tested and whether each is enabled.
    pub protocols: Vec<(Version, bool)>,
    pub fallback: Option<Fallback>,
    pub renegotiation: Option<Renegotiation>,
    pub compression: Option<bool>,
    pub heartbleed: Vec<(Version, bool)>,
    pub ciphers: Vec<Accepted>,
    pub groups: Vec<(Version, &'static Group)>,
    pub sigalgs: Vec<(Version, &'static SigAlg)>,
    /// The certificate chain, leaf first, when it was checked.
    pub certs: Vec<CertInfo>,
    pub cert_checked: bool,
}

impl Report {
    /// The enabled versions among those tested.
    pub fn enabled(&self) -> Vec<Version> {
        self.protocols
            .iter()
            .filter(|(_, on)| *on)
            .map(|(v, _)| *v)
            .collect()
    }
}
