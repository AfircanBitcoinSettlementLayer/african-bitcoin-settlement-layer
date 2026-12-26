//! One HTTP exchange with an ABSL service, in the clear or over TLS.
//!
//! A service is named `host:port` for plain HTTP, which a service accepts
//! only on its own machine, or `https://host:port` for TLS. Over TLS the
//! service's certificate must chain to a certificate in the file named by
//! `ABSL_TLS_CA_FILE` (PEM), when that is set, or else to the usual public
//! roots. An operator who runs its own certificate names it there, so its
//! users trust that one certificate and nothing else.

use std::{
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    sync::Arc,
    time::Duration,
};

/// The address part of a service name, and whether it is reached over TLS.
#[must_use]
pub fn service_address(service: &str) -> (&str, bool) {
    match service.strip_prefix("https://") {
        Some(rest) => (rest.trim_end_matches('/'), true),
        None => (service.strip_prefix("http://").unwrap_or(service), false),
    }
}

fn roots(ca_file: Option<&std::path::Path>) -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    let named = ca_file
        .map(|path| path.display().to_string())
        .or_else(|| std::env::var("ABSL_TLS_CA_FILE").ok());
    match named {
        Some(path) => {
            let pem = std::fs::read(&path).map_err(|error| format!("cannot read {path}: {error}"))?;
            for certificate in rustls_pemfile::certs(&mut pem.as_slice()) {
                let certificate =
                    certificate.map_err(|error| format!("{path} is not a PEM certificate: {error}"))?;
                roots
                    .add(certificate)
                    .map_err(|error| format!("{path}: {error}"))?;
            }
            if roots.is_empty() {
                return Err(format!("{path} holds no certificate"));
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    Ok(roots)
}

/// Send `request` (a whole HTTP/1.1 request with `Connection: close`) to
/// `service` and return the whole answer.
///
/// # Errors
/// When the service cannot be reached, its certificate is not trusted, or
/// the exchange fails.
pub fn exchange(service: &str, request: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    exchange_trusting(service, request, timeout, None)
}

/// [`exchange`], trusting the certificates in `ca_file` instead of
/// `ABSL_TLS_CA_FILE`.
///
/// # Errors
/// As [`exchange`].
pub fn exchange_trusting(
    service: &str,
    request: &[u8],
    timeout: Duration,
    ca_file: Option<&std::path::Path>,
) -> Result<Vec<u8>, String> {
    let (address, tls) = service_address(service);
    let socket = address
        .to_socket_addrs()
        .ok()
        .and_then(|mut addresses| addresses.next())
        .ok_or_else(|| format!("`{service}` is not a host:port address"))?;
    let mut stream = TcpStream::connect_timeout(&socket, Duration::from_secs(5))
        .map_err(|error| format!("cannot reach the service at {service}: {error}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|error| error.to_string())?;
    let mut answer = Vec::new();
    if tls {
        let host = address
            .rsplit_once(':')
            .map_or(address, |(host, _)| host)
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let name = rustls::pki_types::ServerName::try_from(host)
            .map_err(|_| format!("`{service}` has no usable host name"))?;
        // ring builds everywhere without a C toolchain beyond the usual; its
        // provider is marked deprecated only for lacking post-quantum key
        // exchange.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| error.to_string())?
            .with_root_certificates(roots(ca_file)?)
            .with_no_client_auth();
        let connection = rustls::ClientConnection::new(Arc::new(config), name)
            .map_err(|error| error.to_string())?;
        let mut tls_stream = rustls::StreamOwned::new(connection, stream);
        tls_stream
            .write_all(request)
            .map_err(|error| format!("cannot send to the service over TLS: {error}"))?;
        // A service may close without a TLS close_notify; what came is kept.
        match tls_stream.read_to_end(&mut answer) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof && !answer.is_empty() => {}
            Err(error) => return Err(format!("no answer from the service over TLS: {error}")),
        }
    } else {
        stream
            .write_all(request)
            .map_err(|error| format!("cannot send to the service: {error}"))?;
        stream
            .read_to_end(&mut answer)
            .map_err(|error| format!("no answer from the service: {error}"))?;
    }
    Ok(answer)
}
