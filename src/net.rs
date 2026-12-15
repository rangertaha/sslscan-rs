//! Host names, connections with timeouts, the pause between connections
//! and the STARTTLS exchanges that come before the TLS handshake.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// A plain text protocol that upgrades to TLS with a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartTls {
    Ftp,
    Imap,
    Pop3,
    Smtp,
}

impl StartTls {
    /// The port used when the target does not give one.
    pub fn default_port(self) -> u16 {
        match self {
            StartTls::Ftp => 21,
            StartTls::Imap => 143,
            StartTls::Pop3 => 110,
            StartTls::Smtp => 25,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            StartTls::Ftp => "FTP",
            StartTls::Imap => "IMAP",
            StartTls::Pop3 => "POP3",
            StartTls::Smtp => "SMTP",
        }
    }
}

/// Splits `host`, `host:port`, `[v6]`, `[v6]:port` or a bare IPv6
/// address into host and port.
pub fn split_host_port(s: &str, default_port: u16) -> Result<(String, u16), String> {
    let bad = || format!("invalid port in {s:?}");
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| format!("missing ] in {s:?}"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| bad())?,
            None if after.is_empty() => default_port,
            None => return Err(bad()),
        };
        return Ok((host.to_string(), port));
    }
    match s.matches(':').count() {
        0 => Ok((s.to_string(), default_port)),
        1 => {
            let (h, p) = s.split_once(':').unwrap_or((s, ""));
            Ok((h.to_string(), p.parse().map_err(|_| bad())?))
        }
        _ => Ok((s.to_string(), default_port)),
    }
}

/// Which address families to use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Family {
    #[default]
    Any,
    V4,
    V6,
}

/// Resolves `host`, keeping the addresses of the wanted family.
pub fn resolve(host: &str, port: u16, family: Family) -> io::Result<Vec<SocketAddr>> {
    let addrs: Vec<SocketAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => (host, port).to_socket_addrs()?.collect(),
    };
    Ok(addrs
        .into_iter()
        .filter(|a| match family {
            Family::Any => true,
            Family::V4 => a.is_ipv4(),
            Family::V6 => a.is_ipv6(),
        })
        .collect())
}

/// Connection settings shared by every probe of one target.
#[derive(Clone, Debug)]
pub struct Endpoint {
    pub addr: SocketAddr,
    pub connect_timeout: Duration,
    pub timeout: Duration,
    /// Pause before every connection but the first.
    pub sleep: Duration,
    pub starttls: Option<StartTls>,
}

impl Endpoint {
    /// Opens a connection, runs the STARTTLS exchange if one is set, and
    /// returns a socket ready for a ClientHello.
    pub fn connect(&self) -> io::Result<TcpStream> {
        if !self.sleep.is_zero() {
            std::thread::sleep(self.sleep);
        }
        let s = TcpStream::connect_timeout(&self.addr, self.connect_timeout)?;
        s.set_read_timeout(Some(self.timeout))?;
        s.set_write_timeout(Some(self.timeout))?;
        s.set_nodelay(true)?;
        if let Some(proto) = self.starttls {
            starttls(&s, proto)?;
        }
        Ok(s)
    }
}

/// Reads one line (up to LF) a byte at a time, so nothing after it is
/// consumed.
fn read_line<R: Read>(r: &mut R) -> io::Result<String> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    loop {
        match r.read(&mut b)? {
            0 if line.is_empty() => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed",
                ));
            }
            0 => break,
            _ => {
                line.push(b[0]);
                if b[0] == b'\n' || line.len() > 4096 {
                    break;
                }
            }
        }
    }
    Ok(String::from_utf8_lossy(&line).trim_end().to_string())
}

/// Reads a reply with a three digit code (SMTP, FTP), following
/// continuation lines (`250-...`), and returns the last line.
fn read_reply<R: Read>(r: &mut R) -> io::Result<String> {
    loop {
        let line = read_line(r)?;
        let b = line.as_bytes();
        if b.len() < 4 || b[3] != b'-' {
            return Ok(line);
        }
    }
}

fn refused(proto: StartTls, line: &str) -> io::Error {
    io::Error::other(format!("{} STARTTLS refused: {line}", proto.name()))
}

fn expect_code(proto: StartTls, line: &str, code: &str) -> io::Result<()> {
    if line.starts_with(code) {
        Ok(())
    } else {
        Err(refused(proto, line))
    }
}

/// Runs the plain text exchange that switches `s` to TLS.
pub fn starttls<S: Read + Write>(mut s: S, proto: StartTls) -> io::Result<()> {
    match proto {
        StartTls::Smtp => {
            expect_code(proto, &read_reply(&mut s)?, "220")?;
            s.write_all(b"EHLO sslscan-rs.local\r\n")?;
            expect_code(proto, &read_reply(&mut s)?, "250")?;
            s.write_all(b"STARTTLS\r\n")?;
            expect_code(proto, &read_reply(&mut s)?, "220")
        }
        StartTls::Ftp => {
            expect_code(proto, &read_reply(&mut s)?, "220")?;
            s.write_all(b"AUTH TLS\r\n")?;
            expect_code(proto, &read_reply(&mut s)?, "234")
        }
        StartTls::Pop3 => {
            expect_code(proto, &read_line(&mut s)?, "+OK")?;
            s.write_all(b"STLS\r\n")?;
            expect_code(proto, &read_line(&mut s)?, "+OK")
        }
        StartTls::Imap => {
            expect_code(proto, &read_line(&mut s)?, "* OK")?;
            s.write_all(b"a STARTTLS\r\n")?;
            loop {
                let line = read_line(&mut s)?;
                if let Some(rest) = line.strip_prefix("a ") {
                    return if rest.starts_with("OK") {
                        Ok(())
                    } else {
                        Err(refused(proto, &line))
                    };
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_and_port() {
        assert_eq!(
            split_host_port("example.org", 443),
            Ok(("example.org".into(), 443))
        );
        assert_eq!(
            split_host_port("example.org:8443", 443),
            Ok(("example.org".into(), 8443))
        );
        assert_eq!(split_host_port("[::1]:8443", 443), Ok(("::1".into(), 8443)));
        assert_eq!(split_host_port("[::1]", 25), Ok(("::1".into(), 25)));
        assert_eq!(split_host_port("::1", 443), Ok(("::1".into(), 443)));
        assert!(split_host_port("host:abc", 443).is_err());
        assert!(split_host_port("[::1", 443).is_err());
        assert!(split_host_port("[::1]x", 443).is_err());
        assert!(split_host_port("[::1]:99999", 443).is_err());
    }

    #[test]
    fn resolves_literals_by_family() {
        assert_eq!(resolve("127.0.0.1", 1, Family::Any).unwrap().len(), 1);
        assert!(resolve("127.0.0.1", 1, Family::V6).unwrap().is_empty());
        assert_eq!(resolve("::1", 1, Family::V6).unwrap().len(), 1);
        assert!(resolve("::1", 1, Family::V4).unwrap().is_empty());
    }

    /// A fake server side: replies are read in order, and what the client
    /// writes is collected.
    struct Script {
        input: io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Script {
        fn new(replies: &str) -> Self {
            Script {
                input: io::Cursor::new(replies.as_bytes().to_vec()),
                output: Vec::new(),
            }
        }
    }

    impl Read for Script {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for Script {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn run(proto: StartTls, replies: &str) -> (io::Result<()>, String) {
        let mut s = Script::new(replies);
        let r = starttls(&mut s, proto);
        (r, String::from_utf8(s.output).unwrap())
    }

    #[test]
    fn smtp() {
        let (r, sent) = run(
            StartTls::Smtp,
            "220-mail.test ESMTP\r\n220 ready\r\n250-mail.test\r\n250-STARTTLS\r\n250 OK\r\n220 go ahead\r\n",
        );
        r.unwrap();
        assert_eq!(sent, "EHLO sslscan-rs.local\r\nSTARTTLS\r\n");
        let (r, _) = run(
            StartTls::Smtp,
            "220 hi\r\n250 OK\r\n454 TLS not available\r\n",
        );
        assert!(r.unwrap_err().to_string().contains("454 TLS not available"));
        let (r, _) = run(StartTls::Smtp, "");
        assert!(r.is_err());
    }

    #[test]
    fn ftp_pop3_imap() {
        let (r, sent) = run(StartTls::Ftp, "220 FTP ready\r\n234 AUTH TLS OK\r\n");
        r.unwrap();
        assert_eq!(sent, "AUTH TLS\r\n");
        let (r, _) = run(StartTls::Ftp, "220 FTP\r\n500 no\r\n");
        assert!(r.is_err());

        let (r, sent) = run(StartTls::Pop3, "+OK POP3 ready\r\n+OK begin TLS\r\n");
        r.unwrap();
        assert_eq!(sent, "STLS\r\n");
        let (r, _) = run(StartTls::Pop3, "-ERR\r\n");
        assert!(r.is_err());

        let (r, sent) = run(
            StartTls::Imap,
            "* OK IMAP ready\r\n* CAPABILITY IMAP4rev1\r\na OK begin TLS\r\n",
        );
        r.unwrap();
        assert_eq!(sent, "a STARTTLS\r\n");
        let (r, _) = run(StartTls::Imap, "* OK\r\na BAD no\r\n");
        assert!(r.is_err());
    }

    #[test]
    fn names_and_ports() {
        assert_eq!(StartTls::Smtp.default_port(), 25);
        assert_eq!(StartTls::Imap.default_port(), 143);
        assert_eq!(StartTls::Pop3.default_port(), 110);
        assert_eq!(StartTls::Ftp.default_port(), 21);
        assert_eq!(StartTls::Pop3.name(), "POP3");
    }
}
