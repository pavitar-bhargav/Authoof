//! Self-contained HTML permissions matrix report.

use std::fmt::Write as _;

use authproof_ir::{EndpointIr, EndpointVerdict, VerificationOutcome, Violation};

use crate::pipeline::Evaluation;
use crate::rules::{
    format_counter_example, format_guards, method_str, primary_table, remediation, tables_touched,
};

const STYLE: &str = r#"
:root {
  color-scheme: light dark;
  --bg: #f5f7fb; --surface: #ffffff; --surface-2: #eef2f8;
  --text: #161b24; --muted: #5a6474; --border: #d9e0ea;
  --accent: #2f5bd3; --code-bg: #eef1f6;
  --safe: #116a43; --safe-bg: #e2f4ea;
  --violation: #a32016; --violation-bg: #fdebe9;
  --unmodeled: #8a5300; --unmodeled-bg: #fff1d9;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0e1218; --surface: #161c25; --surface-2: #1d2531;
    --text: #e6ebf2; --muted: #98a3b3; --border: #2b3442;
    --accent: #82a3ff; --code-bg: #0f141c;
    --safe: #71e0a9; --safe-bg: #123120;
    --violation: #ff9a90; --violation-bg: #3a1714;
    --unmodeled: #f2c16b; --unmodeled-bg: #38280b;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--bg); color: var(--text);
  font: 15px/1.55 ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
}
main { max-width: 1240px; margin: 0 auto; padding: 32px 24px 56px; }
header h1 { margin: 0 0 6px; font-size: 1.7rem; letter-spacing: -0.02em; }
header p { margin: 0; color: var(--muted); }
.kpi-grid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: 14px; margin: 24px 0;
}
.kpi {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: 12px; padding: 16px 18px;
}
.kpi-label { color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.06em; }
.kpi-value { font-size: 1.9rem; font-weight: 700; margin: 4px 0 2px; font-variant-numeric: tabular-nums; }
.kpi-value.safe { color: var(--safe); }
.kpi-value.violation { color: var(--violation); }
.kpi-value.unmodeled { color: var(--unmodeled); }
.kpi-note { color: var(--muted); font-size: 0.78rem; }
.controls {
  display: flex; flex-wrap: wrap; gap: 10px; align-items: center;
  margin: 0 0 14px;
}
.controls label { color: var(--muted); font-size: 0.85rem; }
.controls input, .controls select {
  background: var(--surface); color: var(--text);
  border: 1px solid var(--border); border-radius: 8px;
  padding: 8px 11px; font: inherit;
}
.controls input { flex: 1 1 260px; min-width: 0; }
.filter-count { color: var(--muted); font-size: 0.85rem; }
:focus-visible { outline: 3px solid var(--accent); outline-offset: 2px; }
.table-wrap {
  overflow-x: auto; background: var(--surface);
  border: 1px solid var(--border); border-radius: 12px;
}
table { width: 100%; border-collapse: collapse; min-width: 820px; }
th, td { text-align: left; padding: 11px 14px; vertical-align: top; border-bottom: 1px solid var(--border); }
thead th { background: var(--surface-2); color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; }
tbody th { font-weight: 600; }
.visually-hidden {
  position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
  overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;
}
tbody tr:last-child td { border-bottom: 0; }
code { background: var(--code-bg); padding: 1px 5px; border-radius: 5px; font: 0.88em ui-monospace, SFMono-Regular, Menlo, monospace; overflow-wrap: anywhere; }
pre {
  margin: 8px 0 0; padding: 10px; background: var(--code-bg);
  border-radius: 8px; overflow-x: auto; font-size: 0.78rem; line-height: 1.45;
}
.meta { color: var(--muted); font-size: 0.78rem; margin-top: 5px; overflow-wrap: anywhere; }
.muted { color: var(--muted); }
.method { font-weight: 700; font-size: 0.82rem; letter-spacing: 0.04em; }
.guard { font-size: 0.88rem; }
.badge {
  display: inline-block; padding: 2px 9px; border-radius: 999px;
  font-size: 0.78rem; font-weight: 700; white-space: nowrap;
}
.badge.safe { color: var(--safe); background: var(--safe-bg); }
.badge.violation { color: var(--violation); background: var(--violation-bg); }
.badge.unmodeled { color: var(--unmodeled); background: var(--unmodeled-bg); }
.rule { color: var(--muted); font-size: 0.78rem; margin-left: 4px; }
details { margin-top: 7px; }
summary { cursor: pointer; color: var(--accent); font-size: 0.84rem; font-weight: 600; }
details p { margin: 7px 0 0; font-size: 0.86rem; }
.remediation { color: var(--muted); }
.trace summary { font-weight: 500; }
#empty-filter { display: none; padding: 16px; color: var(--muted); }
footer { margin-top: 22px; color: var(--muted); font-size: 0.8rem; }
@media (prefers-reduced-motion: reduce) {
  * { scroll-behavior: auto !important; transition: none !important; animation: none !important; }
}
@media (max-width: 640px) {
  main { padding: 20px 14px 40px; }
  header h1 { font-size: 1.4rem; }
}
"#;

const SCRIPT: &str = r"
(function () {
  var search = document.getElementById('filter-search');
  var verdict = document.getElementById('filter-verdict');
  var empty = document.getElementById('empty-filter');
  var count = document.getElementById('filter-count');
  var rows = Array.prototype.slice.call(
    document.querySelectorAll('#permissions-table tbody tr')
  );
  function apply() {
    var query = (search && search.value ? search.value : '').toLowerCase();
    var selected = verdict ? verdict.value : 'all';
    var visible = 0;
    rows.forEach(function (row) {
      var verdictMatch =
        selected === 'all' || row.getAttribute('data-verdict') === selected;
      var textMatch =
        !query || row.textContent.toLowerCase().indexOf(query) !== -1;
      var show = verdictMatch && textMatch;
      row.style.display = show ? '' : 'none';
      if (show) { visible += 1; }
    });
    if (empty) { empty.style.display = visible === 0 ? 'block' : 'none'; }
    if (count) {
      count.textContent = 'Showing ' + visible + ' of ' + rows.length + ' endpoints';
    }
  }
  if (search) { search.addEventListener('input', apply); }
  if (verdict) { verdict.addEventListener('change', apply); }
})();
";

/// Render the full permissions matrix as one self-contained HTML document.
#[must_use]
pub fn render_html(evaluation: &Evaluation) -> String {
    let summary = evaluation.summary();
    let coverage = summary.coverage_percent();
    let mut html = String::with_capacity(16_384);
    html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    html.push_str("<meta charset=\"utf-8\">\n");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    html.push_str("<title>authoof Permissions Matrix</title>\n");
    html.push_str("<style>\n");
    html.push_str(STYLE);
    html.push_str("</style>\n</head>\n<body>\n<main>\n");
    html.push_str("<header>\n<h1>authoof Permissions Matrix</h1>\n");
    html.push_str(
        "<p>Endpoint authorization, tenant isolation, and solver-backed verdicts.</p>\n</header>\n",
    );
    html.push_str("<section class=\"kpi-grid\" aria-label=\"Summary\">\n");
    push_kpi(
        &mut html,
        "Proven Safe",
        &summary.proven_safe.to_string(),
        "safe",
        "UNSAT checks passed",
    );
    push_kpi(
        &mut html,
        "Violations",
        &summary.violations.to_string(),
        "violation",
        "SAT counter-examples found",
    );
    push_kpi(
        &mut html,
        "Unmodeled",
        &summary.unmodeled.to_string(),
        "unmodeled",
        "not claimed safe",
    );
    push_kpi(
        &mut html,
        "Coverage",
        &format!("{coverage:.1}%"),
        "",
        "modeled endpoints",
    );
    html.push_str("</section>\n");
    html.push_str("<div class=\"controls\">\n");
    html.push_str("<label for=\"filter-search\">Filter</label>\n");
    html.push_str("<input id=\"filter-search\" type=\"search\" placeholder=\"Endpoint, path, guard, or table…\">\n");
    html.push_str("<label for=\"filter-verdict\">Verdict</label>\n");
    html.push_str("<select id=\"filter-verdict\">\n");
    html.push_str("<option value=\"all\">All verdicts</option>\n");
    html.push_str("<option value=\"proven_safe\">Proven Safe</option>\n");
    html.push_str("<option value=\"proven_violation\">Violations</option>\n");
    html.push_str("<option value=\"unmodeled\">Unmodeled</option>\n");
    html.push_str("</select>\n");
    let _ = writeln!(
        html,
        "<span id=\"filter-count\" class=\"filter-count\" role=\"status\" aria-live=\"polite\">Showing {} of {} endpoints</span>",
        evaluation.report.verdicts.len(),
        evaluation.report.verdicts.len()
    );
    html.push_str("</div>\n");
    html.push_str("<div class=\"table-wrap\">\n<table id=\"permissions-table\">\n");
    html.push_str("<caption class=\"visually-hidden\">Endpoint authorization verdicts</caption>\n");
    html.push_str("<thead><tr><th scope=\"col\">Endpoint</th><th scope=\"col\">Method</th><th scope=\"col\">Guards</th><th scope=\"col\">Tables Touched</th><th scope=\"col\">Verdict</th></tr></thead>\n<tbody>\n");
    for verdict in &evaluation.report.verdicts {
        push_row(&mut html, evaluation, verdict);
    }
    html.push_str("</tbody>\n</table>\n");
    html.push_str(
        "<div id=\"empty-filter\">No endpoints match the current filter.</div>\n</div>\n",
    );
    html.push_str("<footer>Generated by authoof ");
    html.push_str(env!("CARGO_PKG_VERSION"));
    html.push_str(" — deterministic authorization and tenant-isolation verification.</footer>\n");
    html.push_str("</main>\n<script>\n");
    html.push_str(SCRIPT);
    html.push_str("</script>\n</body>\n</html>\n");
    html
}

fn push_kpi(html: &mut String, label: &str, value: &str, class: &str, note: &str) {
    html.push_str("<div class=\"kpi\">");
    let _ = write!(
        html,
        "<div class=\"kpi-label\">{}</div>",
        escape_html(label)
    );
    if class.is_empty() {
        let _ = write!(
            html,
            "<div class=\"kpi-value\">{}</div>",
            escape_html(value)
        );
    } else {
        let _ = write!(
            html,
            "<div class=\"kpi-value {class}\">{}</div>",
            escape_html(value)
        );
    }
    let _ = writeln!(
        html,
        "<div class=\"kpi-note\">{}</div></div>",
        escape_html(note)
    );
}

fn push_row(html: &mut String, evaluation: &Evaluation, verdict: &EndpointVerdict) {
    let endpoint = evaluation.endpoint_for(verdict);
    let (kind, label) = match &verdict.outcome {
        VerificationOutcome::ProvenSafe => ("proven_safe", "Proven Safe"),
        VerificationOutcome::ProvenViolation { .. } => ("proven_violation", "Violation"),
        VerificationOutcome::Unmodeled { .. } => ("unmodeled", "Unmodeled"),
    };
    let method = endpoint.map_or("ANY", |endpoint| method_str(endpoint.method));
    let path = endpoint.map_or(verdict.endpoint_id.as_str(), |endpoint| {
        endpoint.path.as_str()
    });
    let guards = endpoint.map_or_else(
        || "none".to_owned(),
        |endpoint| format_guards(&endpoint.guards),
    );
    let tables = tables_touched(endpoint);
    let location = format!("{}:{}", verdict.span.file.display(), verdict.span.line);
    let meta = match endpoint {
        Some(endpoint) => format!(
            "{} · handler {} · {}",
            verdict.endpoint_id, endpoint.handler_name, location
        ),
        None => format!("{} · {location}", verdict.endpoint_id),
    };
    let _ = writeln!(html, "<tr data-verdict=\"{kind}\">");
    let _ = writeln!(
        html,
        "<th scope=\"row\"><div><code>{}</code></div><div class=\"meta\">{}</div></th>",
        escape_html(path),
        escape_html(&meta)
    );
    let _ = writeln!(
        html,
        "<td><span class=\"method\">{}</span></td>",
        escape_html(method)
    );
    let _ = writeln!(
        html,
        "<td><span class=\"guard\">{}</span></td>",
        escape_html(&guards)
    );
    if tables.is_empty() {
        html.push_str("<td><span class=\"muted\">—</span></td>\n");
    } else {
        let cells = tables
            .iter()
            .map(|table| format!("<code>{}</code>", escape_html(table)))
            .collect::<Vec<_>>()
            .join(" ");
        let _ = writeln!(html, "<td>{cells}</td>");
    }
    html.push_str("<td>");
    let _ = write!(
        html,
        "<span class=\"badge {class}\">{label}</span>",
        class = match kind {
            "proven_safe" => "safe",
            "proven_violation" => "violation",
            _ => "unmodeled",
        }
    );
    match &verdict.outcome {
        VerificationOutcome::ProvenSafe => {}
        VerificationOutcome::ProvenViolation { .. } => {
            for violation in verdict.outcome.violations() {
                push_violation(html, endpoint, &violation);
            }
        }
        VerificationOutcome::Unmodeled { reason } => {
            html.push_str("<details><summary>Why it was not modeled</summary>");
            let _ = write!(html, "<p>{}</p>", escape_html(reason));
            let _ = write!(
                html,
                "<p class=\"remediation\"><strong>Next step:</strong> {}</p></details>",
                escape_html(remediation("unmodeled"))
            );
        }
    }
    html.push_str("</td>\n</tr>\n");
}

fn push_violation(html: &mut String, endpoint: Option<&EndpointIr>, violation: &Violation) {
    let counter_text = format_counter_example(&violation.counter_example, primary_table(endpoint));
    let _ = write!(
        html,
        "<span class=\"rule\">{}</span>",
        escape_html(&violation.rule_id)
    );
    html.push_str("<details><summary>Z3 counter-example &amp; remediation</summary>");
    let _ = write!(html, "<p>{}</p>", escape_html(&violation.summary));
    let _ = write!(
        html,
        "<p><strong>Counter-example:</strong> <code>{}</code></p>",
        escape_html(&counter_text)
    );
    let _ = write!(
        html,
        "<p class=\"remediation\"><strong>Remediation:</strong> {}</p>",
        escape_html(remediation(&violation.rule_id))
    );
    let _ = write!(
        html,
        "<details class=\"trace\"><summary>SMT-LIB2 trace</summary><pre>{}</pre></details></details>",
        escape_html(&violation.smt_trace)
    );
}

fn escape_html(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for character in input.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}
