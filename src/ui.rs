//! Embedded Status Page HTML and shields.io-style SVG uptime badges.

use crate::model::ProbeStatus;

const STATUS_PAGE_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>upbeat Status</title>
  <style>
    :root {
      --bg: #0d1117;
      --card: #161b22;
      --border: #30363d;
      --text: #e6edf3;
      --muted: #8b949e;
      --up: #2ea043;
      --degraded: #d29922;
      --down: #cf222e;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    main { max-width: 920px; margin: 2rem auto; padding: 0 1rem; }
    header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 1.5rem; gap: 1rem; flex-wrap: wrap; }
    h1 { margin: 0; font-size: 1.5rem; }
    .banner {
      padding: 0.9rem 1.2rem;
      border-radius: 8px;
      background: var(--card);
      border: 1px solid var(--border);
      margin-bottom: 1.5rem;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 1rem; }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1rem;
    }
    .row { display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; }
    .pill {
      font-size: 0.75rem;
      font-weight: 600;
      padding: 0.15rem 0.55rem;
      border-radius: 999px;
      text-transform: uppercase;
    }
    .up { background: rgba(46,160,67,0.2); color: #3fb950; }
    .degraded { background: rgba(210,153,34,0.2); color: #e3b341; }
    .down { background: rgba(207,34,46,0.2); color: #f85149; }
    .unknown { background: rgba(139,148,158,0.2); color: var(--muted); }
    .meta { color: var(--muted); font-size: 0.85rem; margin-top: 0.5rem; }
    h2 { font-size: 1.1rem; margin: 2rem 0 0.75rem; }
    .incident { background: var(--card); border: 1px solid var(--border); border-left: 4px solid var(--down); border-radius: 6px; padding: 0.75rem 1rem; margin-bottom: 0.6rem; }
  </style>
</head>
<body>
  <main>
    <header>
      <h1>upbeat Status</h1>
      <span id="updated" class="meta">Loading...</span>
    </header>
    <section class="banner">
      <strong id="overall">Checking services...</strong>
      <span id="counts" class="meta"></span>
    </section>
    <section id="monitors" class="grid"></section>
    <h2>Active Incidents</h2>
    <section id="incidents"><p class="meta">None</p></section>
  </main>
  <script>
    async function refresh() {
      const token = sessionStorage.getItem("upbeat_token");
      const headers = token ? { Authorization: "Bearer " + token } : {};
      try {
        const [ovRes, incRes] = await Promise.all([
          fetch("/api/v1/overview?window_hours=24", { headers }),
          fetch("/api/v1/incidents", { headers }),
        ]);
        if (ovRes.status === 401) {
          document.getElementById("overall").textContent = "API authentication enabled (set sessionStorage.upbeat_token for private view)";
          return;
        }
        const ov = await ovRes.json();
        const incs = await incRes.json();
        document.getElementById("updated").textContent = "Updated " + new Date().toLocaleTimeString();
        document.getElementById("overall").textContent = ov.open_incidents === 0
          ? "All Systems Operational"
          : ov.open_incidents + " Active Incident(s)";
        document.getElementById("counts").textContent = ov.monitor_count + " monitor(s)";

        const monEl = document.getElementById("monitors");
        monEl.innerHTML = ov.monitors.map(m => {
          const st = m.latest_status || "unknown";
          const pct = m.uptime_pct != null ? m.uptime_pct.toFixed(2) + "%" : "n/a";
          const lat = m.latest_latency_ms != null ? m.latest_latency_ms + "ms" : "-";
          return `<div class="card">
            <div class="row"><strong>${escapeHtml(m.name)}</strong><span class="pill ${st}">${st}</span></div>
            <div class="meta">24h uptime: ${pct} &middot; latency: ${lat}</div>
          </div>`;
        }).join("");

        const incEl = document.getElementById("incidents");
        incEl.innerHTML = incs.length === 0
          ? '<p class="meta">No active incidents</p>'
          : incs.map(i => `<div class="incident"><strong>#${i.id} ${escapeHtml(i.monitor_id)}</strong> (${i.state}) &mdash; ${escapeHtml(i.last_error || "check failed")}</div>`).join("");
      } catch (e) {
        document.getElementById("overall").textContent = "Unable to reach upbeat API";
      }
    }
    function escapeHtml(s) {
      return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }
    refresh();
    try {
      const es = new EventSource("/api/v1/events/stream");
      es.onmessage = () => refresh();
      es.addEventListener("check_passed", refresh);
      es.addEventListener("check_failed", refresh);
      es.addEventListener("incident_opened", refresh);
      es.addEventListener("incident_resolved", refresh);
    } catch (_) {}
  </script>
</body>
</html>
"#;

/// Returns the embedded single-file HTML/CSS/JS status page.
#[must_use]
pub const fn render_status_page() -> &'static str {
    STATUS_PAGE_HTML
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

fn escape_xml(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
