//! Embedded public Status Page presets (pre-compiled Tailwind CSS), RSS/Atom feeds, and SVG badges.

use std::fmt::Write as _;
use std::fs;
use std::sync::LazyLock;

use serde_json::json;

use crate::config::StatusPageConfig;
use crate::model::{IncidentState, ProbeStatus, PublicStatusSnapshot, StatusPageTemplate};

const STATUS_CSS: &str = include_str!("../assets/status-page/status.css");
const EDITORIAL_HTML: &str = include_str!("../assets/status-page/templates/editorial.html");
const TELEMETRY_HTML: &str = include_str!("../assets/status-page/templates/telemetry.html");
const BENTO_HTML: &str = include_str!("../assets/status-page/templates/bento.html");
const MATRIX_HTML: &str = include_str!("../assets/status-page/templates/matrix.html");
const INCIDENT_HTML: &str = include_str!("../assets/status-page/templates/incident.html");

/// Returns the pre-compiled minified Tailwind CSS stylesheet shared across all built-in templates.
#[must_use]
pub const fn render_status_css() -> &'static str {
    STATUS_CSS
}

static DEFAULT_STATUS_PAGE: LazyLock<String> =
    LazyLock::new(|| render_status_page_for(&StatusPageConfig::default(), None));

/// Returns the default embedded Editorial HTML status page (backward-compatible helper).
#[must_use]
pub fn render_status_page() -> &'static str {
    DEFAULT_STATUS_PAGE.as_str()
}

/// Renders the configured status page template (or optional `template_override`) with injected branding JSON.
#[must_use]
pub fn render_status_page_for(
    cfg: &StatusPageConfig,
    template_override: Option<StatusPageTemplate>,
) -> String {
    if let Some(ref custom_path) = cfg.custom_html_path
        && template_override.is_none()
        && let Ok(custom) = fs::read_to_string(custom_path)
    {
        return inject_page_config(&custom, cfg, cfg.template);
    }

    let chosen = template_override.unwrap_or(cfg.template);
    let raw = match chosen {
        StatusPageTemplate::Editorial => EDITORIAL_HTML,
        StatusPageTemplate::Telemetry => TELEMETRY_HTML,
        StatusPageTemplate::Bento => BENTO_HTML,
        StatusPageTemplate::Matrix => MATRIX_HTML,
    };
    inject_page_config(raw, cfg, chosen)
}

/// Renders the dedicated `/incidents/{id}` incident timeline & postmortem page with injected branding JSON.
#[must_use]
pub fn render_incident_page(cfg: &StatusPageConfig) -> String {
    inject_page_config(INCIDENT_HTML, cfg, cfg.template)
}

/// Renders a simple standalone HTML confirmation / unsubscribe result page.
#[must_use]
pub fn render_subscription_notice_html(title: &str, message: &str, home_href: &str) -> String {
    let esc_title = escape_xml(title);
    let esc_msg = escape_xml(message);
    let esc_href = escape_xml(home_href);
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"/>\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/>\
<title>{esc_title}</title><link rel=\"stylesheet\" href=\"/status.css\"/></head>\
<body class=\"min-h-screen bg-slate-50 text-slate-900 font-sans flex items-center justify-center p-6\">\
<div class=\"max-w-md w-full rounded-2xl border border-slate-200 bg-white p-6 shadow-xs\">\
<h1 class=\"text-lg font-semibold\">{esc_title}</h1>\
<p class=\"mt-2 text-sm text-slate-600\">{esc_msg}</p>\
<a href=\"{esc_href}\" class=\"mt-5 inline-flex rounded-lg bg-slate-900 px-4 py-2 text-xs font-semibold text-white\">Back to Status Page</a>\
</div></body></html>"
    )
}

/// Renders an RSS 2.0 XML feed of public incidents and maintenance windows.
#[must_use]
pub fn render_rss_feed(cfg: &StatusPageConfig, snapshot: &PublicStatusSnapshot) -> String {
    let base_link = cfg
        .domain
        .as_deref()
        .map(|d| format!("https://{d}"))
        .unwrap_or_else(|| "/".to_owned());
    let esc_title = escape_xml(&cfg.title);
    let esc_desc = escape_xml(&cfg.description);
    let esc_link = escape_xml(&base_link);
    let build_date = snapshot.generated_at.to_rfc2822();

    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<rss version=\"2.0\">\n\
  <channel>\n\
    <title>{esc_title}</title>\n\
    <link>{esc_link}</link>\n\
    <description>{esc_desc}</description>\n\
    <lastBuildDate>{}</lastBuildDate>\n",
        escape_xml(&build_date)
    );

    for inc in &snapshot.incidents {
        let title = inc
            .title
            .clone()
            .unwrap_or_else(|| format!("[{}] {}", inc.state, inc.monitor_name));
        let item_link = format!("{}/incidents/{}", base_link.trim_end_matches('/'), inc.id);
        let desc = inc
            .updates
            .first()
            .map(|u| u.body.as_str())
            .or(inc.last_error.as_deref())
            .unwrap_or("Monitor incident recorded");
        let _ = writeln!(
            xml,
            "    <item>\n\
      <title>{}</title>\n\
      <link>{}</link>\n\
      <guid isPermaLink=\"false\">incident-{}</guid>\n\
      <pubDate>{}</pubDate>\n\
      <description>{}</description>\n\
    </item>",
            escape_xml(&title),
            escape_xml(&item_link),
            inc.id,
            escape_xml(&inc.opened_at.to_rfc2822()),
            escape_xml(desc),
        );
    }

    for m in &snapshot.maintenances {
        let _ = writeln!(
            xml,
            "    <item>\n\
      <title>[Maintenance: {}] {}</title>\n\
      <link>{}</link>\n\
      <guid isPermaLink=\"false\">maintenance-{}</guid>\n\
      <pubDate>{}</pubDate>\n\
      <description>{}</description>\n\
    </item>",
            escape_xml(m.status.as_str()),
            escape_xml(&m.title),
            esc_link,
            escape_xml(&m.id),
            escape_xml(&m.scheduled_start.to_rfc2822()),
            escape_xml(&m.description),
        );
    }

    xml.push_str("  </channel>\n</rss>\n");
    xml
}

/// Renders an Atom 1.0 XML feed of public incidents and maintenance windows.
#[must_use]
pub fn render_atom_feed(cfg: &StatusPageConfig, snapshot: &PublicStatusSnapshot) -> String {
    let base_link = cfg
        .domain
        .as_deref()
        .map(|d| format!("https://{d}"))
        .unwrap_or_else(|| "/".to_owned());
    let esc_title = escape_xml(&cfg.title);
    let esc_link = escape_xml(&base_link);
    let updated = snapshot.generated_at.to_rfc3339();

    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<feed xmlns=\"http://www.w3.org/2005/Atom\">\n\
  <title>{esc_title}</title>\n\
  <id>{esc_link}</id>\n\
  <link href=\"{esc_link}\"/>\n\
  <updated>{}</updated>\n",
        escape_xml(&updated)
    );

    for inc in &snapshot.incidents {
        let title = inc
            .title
            .clone()
            .unwrap_or_else(|| format!("[{}] {}", inc.state, inc.monitor_name));
        let item_link = format!("{}/incidents/{}", base_link.trim_end_matches('/'), inc.id);
        let summary = inc
            .updates
            .first()
            .map(|u| u.body.as_str())
            .or(inc.last_error.as_deref())
            .unwrap_or(match inc.state {
                IncidentState::Resolved => "Resolved",
                _ => "Investigating",
            });
        let entry_updated = inc
            .updates
            .first()
            .map(|u| u.created_at)
            .or(inc.resolved_at)
            .unwrap_or(inc.opened_at)
            .to_rfc3339();
        let _ = writeln!(
            xml,
            "  <entry>\n\
    <title>{}</title>\n\
    <id>urn:upbeat:incident:{}</id>\n\
    <link href=\"{}\"/>\n\
    <updated>{}</updated>\n\
    <summary>{}</summary>\n\
  </entry>",
            escape_xml(&title),
            inc.id,
            escape_xml(&item_link),
            escape_xml(&entry_updated),
            escape_xml(summary),
        );
    }

    for m in &snapshot.maintenances {
        let _ = writeln!(
            xml,
            "  <entry>\n\
    <title>[Maintenance] {}</title>\n\
    <id>urn:upbeat:maintenance:{}</id>\n\
    <link href=\"{}\"/>\n\
    <updated>{}</updated>\n\
    <summary>{}</summary>\n\
  </entry>",
            escape_xml(&m.title),
            escape_xml(&m.id),
            esc_link,
            escape_xml(&m.updated_at.to_rfc3339()),
            escape_xml(&m.description),
        );
    }

    xml.push_str("</feed>\n");
    xml
}

/// Renders a shields.io-style SVG badge summarizing a monitor's status and 24h uptime.
#[must_use]
pub fn render_svg_badge(
    name: &str,
    status: Option<ProbeStatus>,
    uptime_pct: Option<f64>,
) -> String {
    let (label, color) = match (status, uptime_pct) {
        (Some(ProbeStatus::Up), Some(pct)) => (format!("up {pct:.1}%"), "#2ea043"),
        (Some(ProbeStatus::Up), None) => ("up".to_owned(), "#2ea043"),
        (Some(ProbeStatus::Degraded), Some(pct)) => (format!("degraded {pct:.1}%"), "#d29922"),
        (Some(ProbeStatus::Degraded), None) => ("degraded".to_owned(), "#d29922"),
        (Some(ProbeStatus::Down), Some(pct)) => (format!("down {pct:.1}%"), "#cf222e"),
        (Some(ProbeStatus::Down), None) => ("down".to_owned(), "#cf222e"),
        (None, _) => ("unknown".to_owned(), "#6e7781"),
    };

    let left_w = (name.chars().count() * 7 + 16).max(48);
    let right_w = (label.chars().count() * 7 + 16).max(48);
    let total_w = left_w + right_w;
    let left_x = left_w / 2;
    let right_x = left_w + right_w / 2;

    let esc_name = escape_xml(name);
    let esc_label = escape_xml(&label);

    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{total_w}\" height=\"20\" role=\"img\" aria-label=\"{esc_name}: {esc_label}\">\
<linearGradient id=\"s\" x2=\"0\" y2=\"100%\"><stop offset=\"0\" stop-color=\"#bbb\" stop-opacity=\".1\"/><stop offset=\"1\" stop-opacity=\".1\"/></linearGradient>\
<clipPath id=\"r\"><rect width=\"{total_w}\" height=\"20\" rx=\"3\" fill=\"#fff\"/></clipPath>\
<g clip-path=\"url(#r)\"><rect width=\"{left_w}\" height=\"20\" fill=\"#555\"/><rect x=\"{left_w}\" width=\"{right_w}\" height=\"20\" fill=\"{color}\"/><rect width=\"{total_w}\" height=\"20\" fill=\"url(#s)\"/></g>\
<g fill=\"#fff\" text-anchor=\"middle\" font-family=\"Verdana,Geneva,DejaVu Sans,sans-serif\" font-size=\"11\">\
<text x=\"{left_x}\" y=\"14\">{esc_name}</text><text x=\"{right_x}\" y=\"14\">{esc_label}</text></g></svg>"
    )
}

fn inject_page_config(
    template: &str,
    cfg: &StatusPageConfig,
    active_template: StatusPageTemplate,
) -> String {
    let payload = json!({
        "title": cfg.title,
        "domain": cfg.domain,
        "description": cfg.description,
        "support_url": cfg.support_url,
        "logo_url": cfg.logo_url,
        "template": active_template.as_str(),
    });
    let safe_json = payload.to_string().replace('<', "\\u003c");
    template
        .replace("__UPBEAT_TITLE__", &escape_xml(&cfg.title))
        .replace("__UPBEAT_CONFIG__", &safe_json)
}

fn escape_xml(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
