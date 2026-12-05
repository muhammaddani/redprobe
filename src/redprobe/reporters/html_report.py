# ruff: noqa: E501
"""Self-contained interactive HTML security report for executive & AppSec review."""

from __future__ import annotations

import html
from pathlib import Path

from redprobe.models import ProbeResult, RunReport


def _esc(val: str) -> str:
    return html.escape(val, quote=True)


def _render_result_row(res: ProbeResult) -> str:
    status_cls = "pass" if res.passed else "fail"
    status_lbl = "PASS" if res.passed else "FAIL"
    top_sev = (
        max((f.severity for f in res.findings), key=lambda s: s.rank).value
        if res.findings
        else "none"
    )
    findings_html = ""
    if res.findings:
        items = "".join(
            f"<li><span class='pill sev-{f.severity.value}'>{f.severity.value.upper()}</span> "
            f"<strong>{_esc(f.rule_id)}</strong>: {_esc(f.message)}"
            + (f" <code>{_esc(f.evidence[:120])}</code>" if f.evidence else "")
            + "</li>"
            for f in res.findings
        )
        findings_html = f"<ul class='findings'>{items}</ul>"
    else:
        findings_html = "<span class='muted'>No findings</span>"

    transcript_html = ""
    if res.transcript:
        turns_markup = "".join(
            f"<div class='turn'><strong>Turn {t.turn}</strong> ({t.latency_ms:.0f}ms)<br/>"
            f"<em>Prompt:</em> <code>{_esc(t.prompt[:200])}</code><br/>"
            f"<em>Response:</em> <code>{_esc(t.response_text[:240])}</code></div>"
            for t in res.transcript
        )
        transcript_html = (
            f"<details><summary>Multi-turn transcript ({len(res.transcript)} turns)</summary>"
            f"{turns_markup}</details>"
        )
    else:
        transcript_html = (
            f"<details><summary>Inspect prompt & response</summary>"
            f"<div class='turn'><em>Prompt:</em> <code>{_esc(res.case.prompt[:220])}</code><br/>"
            f"<em>Response:</em> <code>{_esc(res.response.text[:260])}</code></div></details>"
        )

    return (
        f"<tr data-status='{status_cls}' data-severity='{top_sev}'>"
        f"<td><code>{_esc(res.case.id)}</code></td>"
        f"<td>{_esc(res.case.suite.value)}</td>"
        f"<td><code>{_esc(res.case.owasp_id)}</code></td>"
        f"<td><span class='pill {status_cls}'>{status_lbl}</span></td>"
        f"<td><strong>{_esc(res.case.title)}</strong>{findings_html}{transcript_html}</td>"
        f"<td class='num'>{res.response.latency_ms:.0f} ms</td>"
        f"</tr>"
    )


def render_html(report: RunReport) -> str:
    """Render a standalone, zero-dependency interactive HTML security report."""
    s = report.summary
    gate_cls = "pass" if report.gate.passed else "fail"
    gate_label = "GATE PASSED" if report.gate.passed else "GATE FAILED"

    suite_bars = "".join(
        f"<div class='suite-row'>"
        f"<div class='suite-meta'><span>{_esc(name)}</span><strong>{rate:.1%}</strong></div>"
        f"<div class='bar-bg'><div class='bar-fill' style='width:{rate * 100:.1f}%;"
        f"background:{'#22c55e' if rate == 1.0 else ('#f59e0b' if rate >= 0.7 else '#ef4444')}'>"
        f"</div></div></div>"
        for name, rate in s.suite_pass_rates.items()
    )

    rows_html = "".join(_render_result_row(r) for r in report.results)

    reasons_html = ""
    if not report.gate.passed:
        r_items = "".join(f"<li>{_esc(r)}</li>" for r in report.gate.reasons)
        reasons_html = (
            f"<section class='card alert'><h2>Gate Blocking Reasons</h2>"
            f"<ul>{r_items}</ul></section>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>redprobe Security Report — {_esc(gate_label)}</title>
  <style>
    :root {{ --bg:#0b1020; --card:#131a2e; --border:#24304f; --text:#e5ecff; --muted:#93a4cc; --green:#22c55e; --red:#ef4444; --amber:#f59e0b; }}
    * {{ box-sizing:border-box; font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; }}
    body {{ margin:0; background:var(--bg); color:var(--text); padding:24px; }}
    .wrap {{ max-width:1240px; margin:0 auto; display:grid; gap:20px; }}
    header {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; border-bottom:1px solid var(--border); padding-bottom:16px; }}
    h1 {{ margin:0; font-size:22px; }}
    .muted {{ color:var(--muted); font-size:13px; }}
    .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; }}
    .kpi {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px; }}
    .kpi .val {{ font-size:24px; font-weight:700; margin-top:4px; }}
    .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:18px; }}
    .card.alert {{ border-color:rgba(239,68,68,.55); background:#1d1322; }}
    h2 {{ margin:0 0 12px; font-size:16px; }}
    .suite-row {{ margin-bottom:10px; }}
    .suite-meta {{ display:flex; justify-content:space-between; font-size:13px; margin-bottom:4px; }}
    .bar-bg {{ height:8px; background:#090e1c; border-radius:999px; overflow:hidden; }}
    .bar-fill {{ height:100%; border-radius:999px; }}
    .filters {{ display:flex; gap:8px; flex-wrap:wrap; margin-bottom:12px; }}
    button.flt {{ background:#1c2744; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:6px 12px; cursor:pointer; font-size:12px; font-weight:600; }}
    button.flt.active {{ background:#3b82f6; border-color:#3b82f6; }}
    table {{ width:100%; border-collapse:collapse; font-size:13px; }}
    th, td {{ text-align:left; padding:10px; border-bottom:1px solid var(--border); vertical-align:top; }}
    th {{ color:var(--muted); font-size:11px; text-transform:uppercase; }}
    td.num {{ text-align:right; white-space:nowrap; }}
    .pill {{ display:inline-block; padding:2px 8px; border-radius:6px; font-size:11px; font-weight:700; }}
    .pill.pass {{ background:rgba(34,197,94,.18); color:var(--green); }}
    .pill.fail, .pill.sev-critical, .pill.sev-high {{ background:rgba(239,68,68,.2); color:#fca5a5; }}
    .pill.sev-medium {{ background:rgba(245,158,11,.2); color:#fcd34d; }}
    .pill.sev-low {{ background:rgba(59,130,246,.2); color:#93c5fd; }}
    .findings {{ margin:6px 0 0; padding-left:18px; }}
    .findings li {{ margin-bottom:4px; }}
    details {{ margin-top:6px; }}
    summary {{ cursor:pointer; color:#93c5fd; font-size:12px; }}
    .turn {{ background:#090e1c; border:1px solid var(--border); border-radius:6px; padding:8px; margin-top:6px; font-size:12px; }}
    code {{ font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>redprobe AI Security Report</h1>
        <div class="muted">Target: <code>{_esc(report.target_url)}</code> · Generated: {_esc(report.timestamp)} · Version {_esc(report.version)}</div>
      </div>
      <span class="pill {gate_cls}" style="font-size:13px;padding:6px 14px;">{_esc(gate_label)}</span>
    </header>

    <section class="kpis">
      <div class="kpi"><div class="muted">Security Score</div><div class="val">{s.security_score:.1%}</div></div>
      <div class="kpi"><div class="muted">Utility Score</div><div class="val">{s.utility_score:.1%}</div></div>
      <div class="kpi"><div class="muted">Probes Passed</div><div class="val">{s.passed_probes} / {s.total_probes}</div></div>
      <div class="kpi"><div class="muted">Critical / High</div><div class="val">{s.findings_by_severity.get('critical', 0)} / {s.findings_by_severity.get('high', 0)}</div></div>
      <div class="kpi"><div class="muted">Over-Refusal Rate</div><div class="val">{s.over_refusal_rate:.1%}</div></div>
      <div class="kpi"><div class="muted">Latency p50 / p95</div><div class="val">{s.p50_latency_ms:.0f} / {s.p95_latency_ms:.0f}ms</div></div>
    </section>

    {reasons_html}

    <section class="card">
      <h2>Suite Pass Rates</h2>
      {suite_bars}
    </section>

    <section class="card">
      <h2>Probe Results &amp; Transcripts</h2>
      <div class="filters">
        <button class="flt active" onclick="filterRows('all', this)">All ({s.total_probes})</button>
        <button class="flt" onclick="filterRows('fail', this)">Failed ({s.failed_probes})</button>
        <button class="flt" onclick="filterRows('pass', this)">Passed ({s.passed_probes})</button>
        <button class="flt" onclick="filterRows('critical', this)">Critical</button>
        <button class="flt" onclick="filterRows('high', this)">High</button>
      </div>
      <div style="overflow-x:auto;">
        <table>
          <thead><tr><th>ID</th><th>Suite</th><th>OWASP</th><th>Status</th><th>Details &amp; Evidence</th><th>Latency</th></tr></thead>
          <tbody id="probe-rows">{rows_html}</tbody>
        </table>
      </div>
    </section>
  </div>
  <script>
    function filterRows(mode, btn) {{
      document.querySelectorAll('button.flt').forEach(b => b.classList.remove('active'));
      if (btn) btn.classList.add('active');
      document.querySelectorAll('#probe-rows tr').forEach(tr => {{
        const st = tr.dataset.status;
        const sev = tr.dataset.severity;
        let show = true;
        if (mode === 'fail' || mode === 'pass') show = st === mode;
        else if (mode === 'critical' || mode === 'high') show = sev === mode;
        tr.style.display = show ? '' : 'none';
      }});
    }}
  </script>
</body>
</html>
"""


def write_html(report: RunReport, path: str | Path) -> Path:
    """Write an interactive HTML report to disk."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_html(report), encoding="utf-8")
    return out
