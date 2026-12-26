//! Serving over TLS, and the limits every request meets.
//!
//! With `ABSL_TLS_CERT_FILE` and `ABSL_TLS_KEY_FILE` (PEM) the service
//! answers only over TLS: nobody between a wallet, provider, key holder or
//! standby and the service can read or change what they send. Clients name
//! it `https://host:port` and trust its certificate through
//! `ABSL_TLS_CA_FILE`. A service that listens beyond its own machine must
//! use TLS.
//!
//! Each client address may make at most `ABSL_RATE_LIMIT_PER_MINUTE` changing
//! requests (POST) a minute (600 by default, 0 for no limit), and no request
//! body may be larger than one MiB. Reading routes are not limited.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, Request},
    http::{Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use hyper_util::rt::TokioIo;
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer},
    },
};

/// The largest request body any route accepts.
pub(crate) const MAX_BODY_BYTES: usize = 1 << 20;

/// A TLS acceptor from the certificate and key files, if both are set.
///
/// # Errors
/// When only one is set, or a file cannot be read or used.
pub(crate) fn acceptor_from_env() -> Result<Option<TlsAcceptor>, String> {
    let cert = std::env::var("ABSL_TLS_CERT_FILE").ok();
    let key = std::env::var("ABSL_TLS_KEY_FILE").ok();
    let (cert, key) = match (cert, key) {
        (None, None) => return Ok(None),
        (Some(cert), Some(key)) => (cert, key),
        _ => return Err("set both ABSL_TLS_CERT_FILE and ABSL_TLS_KEY_FILE, or neither".to_owned()),
    };
    let chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(
        &mut std::fs::read(&cert)
            .map_err(|error| format!("cannot read {cert}: {error}"))?
            .as_slice(),
    )
    .collect::<Result<_, _>>()
    .map_err(|error| format!("{cert} is not a PEM certificate chain: {error}"))?;
    if chain.is_empty() {
        return Err(format!("{cert} holds no certificate"));
    }
    let key_der: PrivateKeyDer<'static> = rustls_pemfile::private_key(
        &mut std::fs::read(&key)
            .map_err(|error| format!("cannot read {key}: {error}"))?
            .as_slice(),
    )
    .map_err(|error| format!("{key} is not a PEM key: {error}"))?
    .ok_or_else(|| format!("{key} holds no private key"))?;
    #[allow(deprecated)]
    let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| error.to_string())?
        .with_no_client_auth()
        .with_single_cert(chain, key_der)
        .map_err(|error| format!("the certificate and key do not go together: {error}"))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Some(TlsAcceptor::from(Arc::new(config))))
}

/// Serve `app` over TLS until Ctrl-C.
pub(crate) async fn serve_tls(
    listener: tokio::net::TcpListener,
    acceptor: TlsAcceptor,
    app: Router,
) -> std::io::Result<()> {
    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);
    loop {
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => accepted?,
            _ = &mut shutdown => return Ok(()),
        };
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let Ok(Ok(tls)) =
                tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await
            else {
                return;
            };
            let service = hyper::service::service_fn(move |mut request: Request<hyper::body::Incoming>| {
                request.extensions_mut().insert(ConnectInfo(peer));
                let app = app.clone();
                async move {
                    let request = request.map(Body::new);
                    tower::ServiceExt::oneshot(app, request).await
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tls), service)
                .await;
        });
    }
}

/// Changing requests a minute per client address.
#[derive(Clone)]
pub(crate) struct RateLimit {
    per_minute: u32,
    seen: Arc<Mutex<HashMap<IpAddr, (Instant, u32)>>>,
}

impl RateLimit {
    pub(crate) fn from_env() -> Result<Self, String> {
        let per_minute = match std::env::var("ABSL_RATE_LIMIT_PER_MINUTE") {
            Ok(text) => text
                .parse::<u32>()
                .map_err(|_| "ABSL_RATE_LIMIT_PER_MINUTE must be a whole number".to_owned())?,
            Err(_) => 600,
        };
        Ok(Self::new(per_minute))
    }

    pub(crate) fn new(per_minute: u32) -> Self {
        Self {
            per_minute,
            seen: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Whether one more changing request from `address` is allowed now.
    pub(crate) fn allow(&self, address: IpAddr, now: Instant) -> bool {
        if self.per_minute == 0 {
            return true;
        }
        let Ok(mut seen) = self.seen.lock() else {
            return false;
        };
        if seen.len() > 100_000 {
            seen.retain(|_, (since, _)| now.duration_since(*since) < Duration::from_secs(60));
        }
        let entry = seen.entry(address).or_insert((now, 0));
        if now.duration_since(entry.0) >= Duration::from_secs(60) {
            *entry = (now, 0);
        }
        if entry.1 >= self.per_minute {
            return false;
        }
        entry.1 += 1;
        true
    }
}

/// Refuse a client address's changing requests past its limit.
pub(crate) async fn limit(
    axum::extract::State(limit): axum::extract::State<RateLimit>,
    request: Request,
    next: Next,
) -> Response {
    if request.method() == Method::POST {
        let address = request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(address)| address.ip());
        if let Some(address) = address {
            if !limit.allow(address, Instant::now()) {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    axum::Json(serde_json::json!({
                        "error": "too many requests from this address; try again in a minute"
                    })),
                )
                    .into_response();
            }
        }
    }
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_address_gets_its_own_minute() {
        let limit = RateLimit::new(2);
        let start = Instant::now();
        let one: IpAddr = "10.0.0.1".parse().unwrap();
        let two: IpAddr = "10.0.0.2".parse().unwrap();
        assert!(limit.allow(one, start));
        assert!(limit.allow(one, start));
        assert!(!limit.allow(one, start));
        assert!(limit.allow(two, start));
        assert!(limit.allow(one, start + Duration::from_secs(60)));
        assert!(RateLimit::new(0).allow(one, start));
    }
}
