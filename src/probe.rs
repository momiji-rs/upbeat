//! Async HTTP(S) and TCP probe execution with TLS inspection and diagnostics.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use chrono::Utc;
use reqwest::redirect::Policy;
use reqwest::tls::TlsInfo;
use tokio::net::TcpStream;
use x509_parser::parse_x509_certificate;

use crate::error::Result;
use crate::model::{ErrorClass, HttpMethod, MonitorTarget, ProbeResult, ProbeStatus};

const MAX_READ_BODY_BYTES: usize = 64 * 1024;
const MAX_SNIPPET_BYTES: usize = 1024;
const MAX_CAPTURE_HEADERS: usize = 16;
const MAX_HEADER_VALUE_BYTES: usize = 256;

/// Stateless probe runner for HTTP(S) and TCP targets.
#[derive(Debug, Clone)]
pub struct Prober {
    client_follow: reqwest::Client,
    client_no_redirect: reqwest::Client,
}

impl Prober {
    /// Builds a new [`Prober`] with idle connection pooling disabled so each check
    /// verifies live reachability rather than reusing stale keep-alive sockets.
    pub fn new() -> Result<Self> {
        let user_agent = concat!("upbeat/", env!("CARGO_PKG_VERSION"));
        let client_follow = reqwest::Client::builder()
            .pool_max_idle_per_host(0)
            .tls_info(true)
            .user_agent(user_agent)
            .build()?;
        let client_no_redirect = reqwest::Client::builder()
            .pool_max_idle_per_host(0)
            .tls_info(true)
            .redirect(Policy::none())
            .user_agent(user_agent)
            .build()?;
        Ok(Self {
            client_follow,
            client_no_redirect,
        })
    }

    /// Executes a single probe against `target` in region `"local"` without latency degradation threshold.
    pub async fn check(
        &self,
        monitor_id: &str,
        target: &MonitorTarget,
        timeout: Duration,
    ) -> ProbeResult {
        self.check_with_region(monitor_id, "local", target, timeout, None)
            .await
    }

    /// Executes a single probe against `target` with explicit `region` and `degraded_latency_ms`.
    pub async fn check_with_region(
        &self,
        monitor_id: &str,
        region: &str,
        target: &MonitorTarget,
        timeout: Duration,
        degraded_latency_ms: Option<u64>,
    ) -> ProbeResult {
        let started = Instant::now();
        match target {
            MonitorTarget::Http {
                url,
                method,
                headers,
                body,
                expected_status_min,
                expected_status_max,
                follow_redirects,
                body_contains,
                body_not_contains,
                ..
            } => {
                self.check_http(HttpProbeParams {
                    monitor_id,
                    region,
                    url,
                    method: *method,
                    headers,
                    body: body.as_deref(),
                    expected_status_min: *expected_status_min,
                    expected_status_max: *expected_status_max,
                    follow_redirects: *follow_redirects,
                    body_contains: body_contains.as_deref(),
                    body_not_contains: body_not_contains.as_deref(),
                    timeout,
                    degraded_latency_ms,
                    started,
                })
                .await
            }
            MonitorTarget::Tcp { host, port } => {
                check_tcp(
                    monitor_id,
                    region,
                    host,
                    *port,
                    timeout,
                    degraded_latency_ms,
                    started,
                )
                .await
            }
            MonitorTarget::Push { .. } => ProbeResult {
                monitor_id: monitor_id.to_owned(),
                region: "push".to_owned(),
                status: ProbeStatus::Up,
                latency_ms: 0,
                http_status: None,
                error_class: None,
                error: None,
                response_headers: None,
                response_body_snippet: None,
                tls_expires_in_days: None,
                checked_at: Utc::now(),
            },
        }
    }

    async fn check_http(&self, params: HttpProbeParams<'_>) -> ProbeResult {
        let client = if params.follow_redirects {
            &self.client_follow
        } else {
            &self.client_no_redirect
        };

        let mut req = client
            .request(params.method.as_reqwest(), params.url)
            .timeout(params.timeout);

        for (name, value) in params.headers {
            req = req.header(name.as_str(), value.as_str());
        }
        if let Some(payload) = params.body {
            req = req.body(payload.to_owned());
        }

        match req.send().await {
            Ok(mut resp) => {
                let code = resp.status().as_u16();
                let tls_expires_in_days = resp
                    .extensions()
                    .get::<TlsInfo>()
                    .and_then(TlsInfo::peer_certificate)
                    .and_then(extract_cert_days_remaining);
                let captured_headers = capture_headers(resp.headers());

                let status_ok =
                    code >= params.expected_status_min && code <= params.expected_status_max;
                let need_body = !status_ok
                    || params.body_contains.is_some()
                    || params.body_not_contains.is_some();

                let body_text = if need_body {
                    match read_capped_body(&mut resp, MAX_READ_BODY_BYTES).await {
                        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                        Err(err) => {
                            return ProbeResult {
                                monitor_id: params.monitor_id.to_owned(),
                                region: params.region.to_owned(),
                                status: ProbeStatus::Down,
                                latency_ms: elapsed_ms(params.started),
                                http_status: Some(code),
                                error_class: Some(classify_reqwest_error(&err)),
                                error: Some(err.to_string()),
                                response_headers: Some(captured_headers),
                                response_body_snippet: None,
                                tls_expires_in_days,
                                checked_at: Utc::now(),
                            };
                        }
                    }
                } else {
                    String::new()
                };

                let latency_ms = elapsed_ms(params.started);

                if !status_ok {
                    return ProbeResult {
                        monitor_id: params.monitor_id.to_owned(),
                        region: params.region.to_owned(),
                        status: ProbeStatus::Down,
                        latency_ms,
                        http_status: Some(code),
                        error_class: Some(ErrorClass::HttpStatus),
                        error: Some(format!(
                            "unexpected HTTP status {code} (expected {}..={})",
                            params.expected_status_min, params.expected_status_max
                        )),
                        response_headers: Some(captured_headers),
                        response_body_snippet: non_empty_snippet(&body_text),
                        tls_expires_in_days,
                        checked_at: Utc::now(),
                    };
                }

                if let Some(needle) = params.body_contains
                    && !body_text.contains(needle)
                {
                    return ProbeResult {
                        monitor_id: params.monitor_id.to_owned(),
                        region: params.region.to_owned(),
                        status: ProbeStatus::Down,
                        latency_ms,
                        http_status: Some(code),
                        error_class: Some(ErrorClass::BodyAssertion),
                        error: Some(format!("response body did not contain `{needle}`")),
                        response_headers: Some(captured_headers),
                        response_body_snippet: non_empty_snippet(&body_text),
                        tls_expires_in_days,
                        checked_at: Utc::now(),
                    };
                }

                if let Some(forbidden) = params.body_not_contains
                    && body_text.contains(forbidden)
                {
                    return ProbeResult {
                        monitor_id: params.monitor_id.to_owned(),
                        region: params.region.to_owned(),
                        status: ProbeStatus::Down,
                        latency_ms,
                        http_status: Some(code),
                        error_class: Some(ErrorClass::BodyAssertion),
                        error: Some(format!(
                            "response body contained forbidden substring `{forbidden}`"
                        )),
                        response_headers: Some(captured_headers),
                        response_body_snippet: non_empty_snippet(&body_text),
                        tls_expires_in_days,
                        checked_at: Utc::now(),
                    };
                }

                let status = classify_latency_status(latency_ms, params.degraded_latency_ms);
                ProbeResult {
                    monitor_id: params.monitor_id.to_owned(),
                    region: params.region.to_owned(),
                    status,
                    latency_ms,
                    http_status: Some(code),
                    error_class: None,
                    error: None,
                    response_headers: None,
                    response_body_snippet: None,
                    tls_expires_in_days,
                    checked_at: Utc::now(),
                }
            }
            Err(err) => ProbeResult {
                monitor_id: params.monitor_id.to_owned(),
                region: params.region.to_owned(),
                status: ProbeStatus::Down,
                latency_ms: elapsed_ms(params.started),
                http_status: None,
                error_class: Some(classify_reqwest_error(&err)),
                error: Some(err.to_string()),
                response_headers: None,
                response_body_snippet: None,
                tls_expires_in_days: None,
                checked_at: Utc::now(),
            },
        }
    }
}

struct HttpProbeParams<'a> {
    monitor_id: &'a str,
    region: &'a str,
    url: &'a str,
    method: HttpMethod,
    headers: &'a BTreeMap<String, String>,
    body: Option<&'a str>,
    expected_status_min: u16,
    expected_status_max: u16,
    follow_redirects: bool,
    body_contains: Option<&'a str>,
    body_not_contains: Option<&'a str>,
    timeout: Duration,
    degraded_latency_ms: Option<u64>,
    started: Instant,
}

async fn check_tcp(
    monitor_id: &str,
    region: &str,
    host: &str,
    port: u16,
    timeout: Duration,
    degraded_latency_ms: Option<u64>,
    started: Instant,
) -> ProbeResult {
    match tokio::time::timeout(timeout, TcpStream::connect((host, port))).await {
        Ok(Ok(_stream)) => {
            let latency_ms = elapsed_ms(started);
            ProbeResult {
                monitor_id: monitor_id.to_owned(),
                region: region.to_owned(),
                status: classify_latency_status(latency_ms, degraded_latency_ms),
                latency_ms,
                http_status: None,
                error_class: None,
                error: None,
                response_headers: None,
                response_body_snippet: None,
                tls_expires_in_days: None,
                checked_at: Utc::now(),
            }
        }
        Ok(Err(err)) => ProbeResult {
            monitor_id: monitor_id.to_owned(),
            region: region.to_owned(),
            status: ProbeStatus::Down,
            latency_ms: elapsed_ms(started),
            http_status: None,
            error_class: Some(ErrorClass::Connect),
            error: Some(err.to_string()),
            response_headers: None,
            response_body_snippet: None,
            tls_expires_in_days: None,
            checked_at: Utc::now(),
        },
        Err(_) => ProbeResult {
            monitor_id: monitor_id.to_owned(),
            region: region.to_owned(),
            status: ProbeStatus::Down,
            latency_ms: elapsed_ms(started),
            http_status: None,
            error_class: Some(ErrorClass::Timeout),
            error: Some("TCP connection timed out".to_owned()),
            response_headers: None,
            response_body_snippet: None,
            tls_expires_in_days: None,
            checked_at: Utc::now(),
        },
    }
}

async fn read_capped_body(
    resp: &mut reqwest::Response,
    cap: usize,
) -> std::result::Result<Vec<u8>, reqwest::Error> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        let remaining = cap.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        buf.extend_from_slice(&chunk[..take]);
        if buf.len() >= cap {
            break;
        }
    }
    Ok(buf)
}

fn capture_headers(headers: &reqwest::header::HeaderMap) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (name, val) in headers.iter().take(MAX_CAPTURE_HEADERS) {
        let value = val
            .to_str()
            .map(|s| truncate_utf8(s, MAX_HEADER_VALUE_BYTES))
            .unwrap_or_else(|_| "<binary>".to_owned());
        map.insert(name.as_str().to_owned(), value);
    }
    map
}

fn non_empty_snippet(text: &str) -> Option<String> {
    if text.is_empty() {
        None
    } else {
        Some(truncate_utf8(text, MAX_SNIPPET_BYTES))
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn extract_cert_days_remaining(der: &[u8]) -> Option<i64> {
    let (_, cert) = parse_x509_certificate(der).ok()?;
    let expires_ts = cert.validity().not_after.timestamp();
    let now_ts = Utc::now().timestamp();
    Some((expires_ts - now_ts).div_euclid(86_400))
}

fn classify_latency_status(latency_ms: u64, degraded_latency_ms: Option<u64>) -> ProbeStatus {
    if let Some(limit) = degraded_latency_ms
        && latency_ms > limit
    {
        ProbeStatus::Degraded
    } else {
        ProbeStatus::Up
    }
}

fn classify_reqwest_error(err: &reqwest::Error) -> ErrorClass {
    if err.is_timeout() {
        return ErrorClass::Timeout;
    }
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("dns") || msg.contains("resolve") || msg.contains("lookup") {
        return ErrorClass::Dns;
    }
    if msg.contains("tls")
        || msg.contains("cert")
        || msg.contains("ssl")
        || msg.contains("handshake")
    {
        return ErrorClass::Tls;
    }
    if err.is_connect() {
        return ErrorClass::Connect;
    }
    ErrorClass::Other
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_utf8_respects_char_boundaries() {
        assert_eq!(truncate_utf8("hello", 10), "hello");
        assert_eq!(truncate_utf8("hello", 3), "hel");
        // '中' is 3 bytes in UTF-8; cutting at byte 4 must step back to byte 3
        let text = "a中b";
        assert_eq!(truncate_utf8(text, 4), "a中");
        assert_eq!(truncate_utf8(text, 2), "a");
        assert_eq!(truncate_utf8(text, 0), "");
    }

    #[test]
    fn non_empty_snippet_handles_empty_and_truncates() {
        assert_eq!(non_empty_snippet(""), None);
        assert_eq!(non_empty_snippet("ok"), Some("ok".to_owned()));
        let long = "x".repeat(MAX_SNIPPET_BYTES + 20);
        let snippet = non_empty_snippet(&long).unwrap();
        assert_eq!(snippet.len(), MAX_SNIPPET_BYTES);
    }

    #[test]
    fn extract_cert_days_remaining_rejects_invalid_der() {
        assert_eq!(extract_cert_days_remaining(b"not-a-der-cert"), None);
    }

    #[test]
    fn classify_latency_status_checks_threshold() {
        assert_eq!(classify_latency_status(100, None), ProbeStatus::Up);
        assert_eq!(classify_latency_status(100, Some(100)), ProbeStatus::Up);
        assert_eq!(
            classify_latency_status(101, Some(100)),
            ProbeStatus::Degraded
        );
    }
}
