// TLS 1.3 on a connection, for `https://` addresses, with tls-rattle. The server's
// certificate is always checked, against the roots of a file given by option or else the
// system's: there is no way to turn that off.

use crate::clock::now;
use http::{Address, Tls};
use std::fs::File;
use std::io::{Error, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::Duration;
use tls::{ClientConfig, Entropy, Identity, Roots, ServerConfig, ServerName, Session, Suite};

/// Where systems keep their roots, as Go's crypto/x509 and others look for them. The
/// first that exists is read, unless `SSL_CERT_FILE` names another file.
const SYSTEM_ROOTS: [&str; 6] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// The longest PEM file that is read.
const MOST_FILE: u64 = 1 << 24;

/// The files of TLS for one kind of server, as options give them: roots instead of the
/// system's, and a certificate of our own with its key.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Files {
    pub roots: Option<String>,
    pub identity: Option<(String, String)>,
}

impl Files {
    /// The address, with these files if it is `https://`.
    pub fn apply(&self, address: Address) -> Address {
        let identity = self
            .identity
            .as_ref()
            .map(|(c, k)| (c.as_str(), k.as_str()));
        address
            .with_roots(self.roots.as_deref())
            .with_identity(identity)
    }
}

/// The files of TLS that options gave.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Options {
    /// Of the beacon nodes
    pub nodes: Files,
    /// Of remote signers
    pub signer: Files,
    /// The key manager's certificate and its key, for TLS
    pub api: Option<(String, String)>,
}

/// Reads the files of an address now, so that a missing one is found at the start.
pub fn check(address: &Address) -> Result<(), String> {
    match &address.tls {
        Some(tls) => trust(tls).map(|_| ()),
        None => Ok(()),
    }
}

/// What a connection checks the server with, and shows it.
pub struct Trust {
    config: ClientConfig,
    name: ServerName,
}

fn read_file(path: &str) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|error| format!("{path}: {error}"))?;
    let mut bytes = Vec::new();
    file.take(MOST_FILE)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("{path}: {error}"))?;
    Ok(bytes)
}

/// The roots of PEM files, given as one path or several with commas between them. A file
/// without any root that can be used is refused.
pub fn roots_of(paths: &str) -> Result<Roots, String> {
    let mut all = Roots::new();
    for path in paths.split(',') {
        let path = path.trim();
        let text = read_file(path)?;
        match Roots::from_pem(&text) {
            Ok((roots, _)) if !roots.is_empty() => all.anchors.extend(roots.anchors),
            Ok(_) => return Err(format!("{path} has no roots that can be used")),
            Err(error) => return Err(format!("{path}: {error:?}")),
        }
    }
    Ok(all)
}

/// The system's roots.
pub fn system_roots() -> Result<Roots, String> {
    if let Ok(path) = std::env::var("SSL_CERT_FILE")
        && !path.is_empty()
    {
        return roots_of(&path);
    }
    for path in SYSTEM_ROOTS {
        if std::path::Path::new(path).exists() {
            return roots_of(path);
        }
    }
    Err("the system has no roots: name a file of them, or set SSL_CERT_FILE".to_string())
}

/// A certificate of our own and its key, from PEM files.
pub fn identity_of(cert: &str, key: &str) -> Result<Identity, String> {
    let chain = tls_x509::pem_certificates(&read_file(cert)?)
        .map_err(|error| format!("{cert}: {error:?}"))?;
    if chain.is_empty() {
        return Err(format!("{cert} has no certificate"));
    }
    let key = tls_x509::pem_private_key(&read_file(key)?)
        .map_err(|error| format!("{key}: {error:?}, and only P-256 and Ed25519 keys work"))?;
    Ok(Identity { chain, key })
}

/// Reads the files that `tls` names.
pub fn trust(tls: &Tls) -> Result<Trust, String> {
    let roots = match &tls.roots {
        Some(path) => roots_of(path)?,
        None => system_roots()?,
    };
    let Some(name) = ServerName::parse(&tls.name) else {
        return Err(format!("{} isn't a name for TLS", tls.name));
    };
    let mut config = ClientConfig::web(roots);
    config.suites = suites();
    if let Some((cert, key)) = &tls.identity {
        config.identity = Some(identity_of(cert, key)?);
    }
    Ok(Trust { config, name })
}

/// The suites in our order: ChaCha20-Poly1305 first, since tls-rattle seals and opens with it
/// about 75 times as fast as with AES-GCM.
fn suites() -> Vec<Suite> {
    vec![Suite::ChaCha20Poly1305, Suite::Aes128Gcm, Suite::Aes256Gcm]
}

/// What a new session needs of chance.
fn entropy() -> Result<Entropy, String> {
    Ok(Entropy {
        random: random()?,
        share: random()?,
        signing: random()?,
    })
}

/// A server of TLS with the certificate in the file `cert` and its key in `key`.
pub fn server_config(cert: &str, key: &str) -> Result<ServerConfig, String> {
    Ok(ServerConfig {
        suites: suites(),
        alpn: vec![b"http/1.1".to_vec()],
        identity: identity_of(cert, key)?,
        client_auth: None,
        quic: None,
    })
}

fn random() -> Result<[u8; 32], String> {
    let mut bytes = [0; 32];
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|error| format!("/dev/urandom: {error}"))?;
    Ok(bytes)
}

/// The name of an alert that a server may send about a certificate or the protocol.
fn alert_name(alert: u8) -> &'static str {
    match alert {
        40 => " (handshake_failure)",
        42 => " (bad_certificate)",
        43 => " (unsupported_certificate)",
        44 => " (certificate_revoked)",
        45 => " (certificate_expired)",
        46 => " (certificate_unknown)",
        48 => " (unknown_ca)",
        70 => " (protocol_version)",
        112 => " (unrecognized_name)",
        116 => " (certificate_required)",
        120 => " (no_application_protocol)",
        _ => "",
    }
}

/// Words for an error of TLS.
fn describe(error: &tls::Error) -> String {
    match error {
        tls::Error::Local { reason, .. } => format!("TLS: {reason}"),
        tls::Error::Certificate(error) => format!("TLS: the certificate: {error:?}"),
        tls::Error::Peer(alert) => format!(
            "TLS: the server sent alert {}{}",
            alert.0,
            alert_name(alert.0)
        ),
        tls::Error::Closed => "TLS: the connection is closed".to_string(),
    }
}

/// A connection, with TLS or without.
pub enum Stream {
    Plain(TcpStream),
    Secure(Box<Secure>),
}

pub struct Secure {
    tcp: TcpStream,
    session: Session,
    /// What came and wasn't read yet.
    plain: Vec<u8>,
}

impl Secure {
    /// Sends what the session has.
    fn flush(&mut self) -> Result<(), Error> {
        let out = self.session.take_output();
        if out.is_empty() {
            return Ok(());
        }
        self.tcp.write_all(&out)
    }

    /// Reads once from the socket into the session. False if the socket ended.
    fn fill(&mut self) -> Result<bool, Error> {
        let mut buffer = vec![0; 1 << 16];
        let count = self.tcp.read(&mut buffer)?;
        if count == 0 {
            return Ok(false);
        }
        let result = self.session.receive(buffer.get(..count).unwrap_or(&[]));
        // An alert, or a reply to a KeyUpdate
        let flushed = self.flush();
        if let Err(error) = result {
            return Err(Error::other(describe(&error)));
        }
        flushed?;
        Ok(true)
    }
}

impl Stream {
    /// Makes the handshake on a new connection, which waits at most `wait` for each piece.
    pub fn secure(tcp: TcpStream, trust: &Trust, wait: Duration) -> Result<Stream, String> {
        let entropy = entropy()?;
        let session = Session::client(&trust.config, &trust.name, &entropy, now() / 1000);
        let mut secure = Secure {
            tcp,
            session,
            plain: Vec::new(),
        };
        let _ = secure.tcp.set_read_timeout(Some(wait));
        let _ = secure.tcp.set_write_timeout(Some(wait));
        // The handshake is a few messages each way; the bound only keeps a server that
        // sends nothing useful from holding us.
        for _ in 0..64 {
            secure.flush().map_err(|error| error.to_string())?;
            if secure.session.is_ready() {
                return Ok(Stream::Secure(Box::new(secure)));
            }
            match secure.fill() {
                Ok(true) => {}
                Ok(false) => return Err("TLS: the server closed during the handshake".to_string()),
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(error.to_string()),
            }
        }
        Err("TLS: the handshake doesn't end".to_string())
    }

    /// Makes the handshake as a server, by the time `end` (milliseconds).
    pub fn accept(tcp: TcpStream, config: &ServerConfig, end: u64) -> Result<Stream, String> {
        let session = Session::server(config, &entropy()?, now() / 1000);
        let mut secure = Secure {
            tcp,
            session,
            plain: Vec::new(),
        };
        for _ in 0..64 {
            let left = end.saturating_sub(now());
            if left == 0 {
                return Err("TLS: the client takes too long".to_string());
            }
            let _ = secure
                .tcp
                .set_read_timeout(Some(Duration::from_millis(left)));
            let _ = secure
                .tcp
                .set_write_timeout(Some(Duration::from_millis(left)));
            secure.flush().map_err(|error| error.to_string())?;
            if secure.session.is_ready() {
                return Ok(Stream::Secure(Box::new(secure)));
            }
            match secure.fill() {
                Ok(true) => {}
                Ok(false) => return Err("TLS: the client closed during the handshake".to_string()),
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(error.to_string()),
            }
        }
        Err("TLS: the handshake doesn't end".to_string())
    }

    /// Says that nothing more comes: close_notify, with TLS.
    pub fn finish(&mut self) {
        if let Stream::Secure(secure) = self {
            secure.session.close();
            let _ = secure.flush();
        }
    }

    fn tcp(&self) -> &TcpStream {
        match self {
            Stream::Plain(tcp) => tcp,
            Stream::Secure(secure) => &secure.tcp,
        }
    }

    pub fn set_read_timeout(&self, wait: Option<Duration>) -> Result<(), Error> {
        self.tcp().set_read_timeout(wait)
    }

    pub fn set_write_timeout(&self, wait: Option<Duration>) -> Result<(), Error> {
        self.tcp().set_write_timeout(wait)
    }

    pub fn write_all(&mut self, bytes: &[u8]) -> Result<(), Error> {
        match self {
            Stream::Plain(tcp) => tcp.write_all(bytes),
            Stream::Secure(secure) => {
                if let Err(error) = secure.session.write(bytes) {
                    return Err(Error::other(describe(&error)));
                }
                secure.flush()
            }
        }
    }

    /// Reads what came, as `TcpStream::read` does: 0 at the end. With TLS, the end is the
    /// server's close_notify; a connection that ends without it was cut, which is an error.
    pub fn read(&mut self, buffer: &mut [u8]) -> Result<usize, Error> {
        let secure = match self {
            Stream::Plain(tcp) => return tcp.read(buffer),
            Stream::Secure(secure) => secure,
        };
        loop {
            if secure.plain.is_empty() {
                secure.plain = secure.session.read();
            }
            if !secure.plain.is_empty() {
                let count = buffer.len().min(secure.plain.len());
                let rest = secure.plain.split_off(count);
                let taken = std::mem::replace(&mut secure.plain, rest);
                if let Some(place) = buffer.get_mut(..count) {
                    place.copy_from_slice(&taken);
                }
                return Ok(count);
            }
            if secure.session.is_closed() {
                return Ok(0);
            }
            if !secure.fill()? {
                return Err(Error::new(
                    ErrorKind::UnexpectedEof,
                    "TLS: the server ended the connection without close_notify",
                ));
            }
        }
    }
}
