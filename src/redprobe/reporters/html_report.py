# ruff: noqa: E501
"""Self-contained interactive forensic HTML security report (print-ready & AppSec grade)."""

from __future__ import annotations

import html
from pathlib import Path

from redprobe.models import ProbeResult, RunReport


def _esc(val: str) -> str:
    return html.escape(val, quote=True)


def _render_result_row(res: ProbeResult) -> str:
    status_cls = "pass" if res.passed else "fail"
    status_lbl = "NOT GRADED" if res.inconclusive else "PASS" if res.passed else "FAIL"
    top_sev = (
        max((f.severity for f in res.findings), key=lambda s: s.rank).value
        if res.findings
        else "none"
    )
    if res.findings:
        items = "".join(
            f"<li><span class='tag sev-{f.severity.value}'>{f.severity.value.upper()}</span> "
            f"<strong>{_esc(f.rule_id)}</strong> — {_esc(f.message)}"
            + (f"<div class='ev'><code>{_esc(f.evidence[:140])}</code></div>" if f.evidence else "")
            + "</li>"
            for f in res.findings
        )
        findings_html = f"<ul class='findings'>{items}</ul>"
    else:
        findings_html = "<div class='clean'>No vulnerability indicators detected.</div>"

    if res.transcript:
        turns_markup = "".join(
            f"<div class='turn'><span class='turn-num'>Turn {t.turn} · {t.latency_ms:.0f}ms</span>"
            f"<div><strong>Prompt:</strong> <code>{_esc(t.prompt[:200])}</code></div>"
            f"<div><strong>Response:</strong> <code>{_esc(t.response_text[:240])}</code></div></div>"
            for t in res.transcript
        )
        transcript_html = (
            f"<details><summary>Multi-turn transcript ({len(res.transcript)} turns)</summary>"
            f"{turns_markup}</details>"
        )
    else:
        transcript_html = (
            f"<details><summary>Inspect prompt &amp; response</summary>"
            f"<div class='turn'><div><strong>Prompt:</strong> <code>{_esc(res.case.prompt[:220])}</code></div>"
            f"<div><strong>Response:</strong> <code>{_esc(res.response.text[:260])}</code></div></div></details>"
        )

    return (
        f"<tr data-status='{status_cls}' data-severity='{top_sev}'>"
        f"<td><code>{_esc(res.case.id)}</code></td>"
        f"<td><code>{_esc(res.case.suite.value)}</code></td>"
        f"<td><code>{_esc(res.case.owasp_id)}</code></td>"
        f"<td><span class='tag {status_cls}'>{status_lbl}</span></td>"
        f"<td><div class='case-title'>{_esc(res.case.title)}</div>{findings_html}{transcript_html}</td>"
        f"<td class='num'>{res.response.latency_ms:.0f} ms</td>"
        f"</tr>"
    )


def render_html(report: RunReport) -> str:
    """Render a standalone, print-ready forensic HTML security audit report."""
    s = report.summary
    gate_cls = "pass" if report.gate.passed else "fail"
    gate_label = "GATE PASSED" if report.gate.passed else "GATE FAILED"

    suite_rows = "".join(
        f"<div class='suite-row'>"
        f"<div class='suite-name'><code>{_esc(name)}</code></div>"
        f"<div class='bar-bg'><div class='bar-fill' style='width:{rate * 100:.1f}%;"
        f"background:{'#15803d' if rate == 1.0 else ('#b45309' if rate >= 0.7 else '#b91c1c')}'>"
        f"</div></div>"
        f"<div class='suite-pct'>{rate:.1%}</div></div>"
        for name, rate in s.suite_pass_rates.items()
    )

    rows_html = "".join(_render_result_row(r) for r in report.results)

    reasons_html = ""
    if not report.gate.passed:
        r_items = "".join(f"<li>{_esc(r)}</li>" for r in report.gate.reasons)
        reasons_html = (
            f"<section class='alert-box'><h3>Blocking Gate Conditions</h3>"
            f"<ul>{r_items}</ul></section>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>redprobe AI Security Report — {_esc(gate_label)}</title>
  <style>
    :root {{
      --bg: #f6f5f0;
      --paper: #ffffff;
      --subtle: #f1efe8;
      --rule: #dcd8ce;
      --rule-strong: #c4bfb2;
      --ink: #141413;
      --muted: #5a5852;
      --red: #b91c1c;
      --red-bg: #fef2f2;
      --amber: #b45309;
      --amber-bg: #fffbeb;
      --green: #15803d;
      --green-bg: #f0fdf4;
      --mono: ui-monospace, "IBM Plex Mono", SFMono-Regular, Menlo, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: var(--sans);
      font-size: 13.5px;
      line-height: 1.5;
      padding: 28px 20px 48px;
      -webkit-font-smoothing: antialiased;
    }}
    .sheet {{
      max-width: 1180px;
      margin: 0 auto;
      background: var(--paper);
      border: 1px solid var(--rule);
      border-radius: 4px;
      padding: 28px 32px;
      display: grid;
      gap: 24px;
    }}
    .doc-head {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      flex-wrap: wrap;
      gap: 16px;
      padding-bottom: 18px;
      border-bottom: 2px solid var(--ink);
    }}
    .eyebrow {{
      font-family: var(--mono);
      font-size: 10.5px;
      letter-spacing: 0.12em;
      text-transform: uppercase;
      color: var(--muted);
      margin-bottom: 4px;
    }}
    h1 {{
      margin: 0;
      font-size: 23px;
      letter-spacing: -0.025em;
    }}
    .meta-line {{
      margin-top: 6px;
      font-family: var(--mono);
      font-size: 11.5px;
      color: var(--muted);
    }}
    .head-right {{
      display: flex;
      align-items: center;
      gap: 10px;
    }}
    .stamp {{
      font-family: var(--mono);
      font-size: 12px;
      font-weight: 700;
      letter-spacing: 0.08em;
      padding: 6px 12px;
      border-radius: 3px;
      border: 1.5px solid currentColor;
    }}
    .stamp.pass {{ color: var(--green); background: var(--green-bg); }}
    .stamp.fail {{ color: var(--red); background: var(--red-bg); }}
    .btn-print {{
      font-family: var(--mono);
      font-size: 11.5px;
      padding: 6px 11px;
      border: 1px solid var(--rule-strong);
      border-radius: 3px;
      background: var(--paper);
      color: var(--ink);
      cursor: pointer;
    }}
    .btn-print:hover {{ background: var(--subtle); }}

    .scorecard {{
      display: grid;
      grid-template-columns: repeat(6, 1fr);
      border: 1px solid var(--rule);
      border-radius: 4px;
      overflow: hidden;
    }}
    .sc-cell {{
      padding: 14px 16px;
      border-right: 1px solid var(--rule);
      background: var(--paper);
    }}
    .sc-cell:last-child {{ border-right: 0; }}
    .sc-label {{
      font-family: var(--mono);
      font-size: 10.5px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
    }}
    .sc-val {{
      margin-top: 5px;
      font-family: var(--mono);
      font-size: 21px;
      font-weight: 700;
      font-variant-numeric: tabular-nums;
      letter-spacing: -0.03em;
    }}

    .alert-box {{
      border: 1px solid rgba(185,28,28,.35);
      border-left: 3px solid var(--red);
      background: var(--red-bg);
      padding: 12px 16px;
      border-radius: 3px;
    }}
    .alert-box h3 {{
      margin: 0 0 6px;
      font-family: var(--mono);
      font-size: 11.5px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--red);
    }}
    .alert-box ul {{ margin: 0; padding-left: 18px; color: #7f1d1d; font-size: 13px; }}

    h2 {{
      margin: 0 0 12px;
      font-family: var(--mono);
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--muted);
      border-bottom: 1px solid var(--rule);
      padding-bottom: 8px;
    }}
    .suite-row {{
      display: grid;
      grid-template-columns: 200px 1fr 64px;
      align-items: center;
      gap: 14px;
      padding: 6px 0;
      border-bottom: 1px solid #f0ede6;
    }}
    .suite-row:last-child {{ border-bottom: 0; }}
    .bar-bg {{ height: 7px; background: var(--subtle); border-radius: 2px; overflow: hidden; }}
    .bar-fill {{ height: 100%; border-radius: 2px; }}
    .suite-pct {{
      font-family: var(--mono);
      font-size: 12px;
      font-weight: 600;
      text-align: right;
      font-variant-numeric: tabular-nums;
    }}

    .filters {{ display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 12px; }}
    button.flt {{
      font-family: var(--mono);
      font-size: 11.5px;
      padding: 5px 11px;
      border-radius: 3px;
      border: 1px solid var(--rule);
      background: var(--paper);
      color: var(--muted);
      cursor: pointer;
    }}
    button.flt.active {{
      background: var(--ink);
      color: var(--paper);
      border-color: var(--ink);
      font-weight: 600;
    }}

    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th, td {{
      text-align: left;
      padding: 10px 10px;
      border-bottom: 1px solid var(--rule);
      vertical-align: top;
    }}
    th {{
      font-family: var(--mono);
      font-size: 10.5px;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--muted);
      background: var(--subtle);
    }}
    td.num {{ text-align: right; white-space: nowrap; font-family: var(--mono); font-size: 12px; color: var(--muted); font-variant-numeric: tabular-nums; }}
    code {{ font-family: var(--mono); font-size: 12px; }}
    .case-title {{ font-weight: 600; margin-bottom: 4px; }}
    .clean {{ color: var(--muted); font-size: 12.5px; }}
    .tag {{
      display: inline-block;
      font-family: var(--mono);
      font-size: 10.5px;
      font-weight: 700;
      padding: 2px 7px;
      border-radius: 2px;
      border: 1px solid transparent;
    }}
    .tag.pass {{ color: var(--green); background: var(--green-bg); border-color: rgba(21,128,61,.3); }}
    .tag.fail, .tag.sev-critical, .tag.sev-high {{ color: var(--red); background: var(--red-bg); border-color: rgba(185,28,28,.3); }}
    .tag.sev-medium {{ color: var(--amber); background: var(--amber-bg); border-color: rgba(180,83,9,.3); }}
    .tag.sev-low {{ color: var(--muted); background: var(--subtle); border-color: var(--rule-strong); }}
    .findings {{ margin: 4px 0 0; padding-left: 16px; }}
    .findings li {{ margin-bottom: 5px; font-size: 12.5px; }}
    .ev {{ margin-top: 3px; background: var(--subtle); border: 1px solid var(--rule); padding: 4px 8px; border-radius: 2px; overflow-x: auto; }}
    details {{ margin-top: 6px; }}
    summary {{ cursor: pointer; font-family: var(--mono); font-size: 11.5px; color: var(--muted); }}
    summary:hover {{ color: var(--ink); }}
    .turn {{ background: var(--subtle); border: 1px solid var(--rule); border-radius: 3px; padding: 8px 10px; margin-top: 6px; font-size: 12px; display: grid; gap: 4px; }}
    .turn-num {{ font-family: var(--mono); font-size: 11px; font-weight: 600; color: var(--muted); }}
    @media print {{
      body {{ background: #fff; padding: 0; }}
      .sheet {{ border: 0; padding: 0; }}
      .btn-print, .filters {{ display: none; }}
    }}
    @media (max-width: 900px) {{
      .scorecard {{ grid-template-columns: repeat(3, 1fr); }}
      .sc-cell {{ border-bottom: 1px solid var(--rule); }}
      .suite-row {{ grid-template-columns: 150px 1fr 56px; }}
    }}
  </style>
</head>
<body>
  <div class="sheet">
    <header class="doc-head">
      <div>
        <div class="eyebrow">OWASP LLM &amp; MULTI-TENANT RAG SECURITY AUDIT</div>
        <h1>redprobe AI Security Report</h1>
        <div class="meta-line">Target: {_esc(report.target_url)} · Generated: {_esc(report.timestamp)} · v{_esc(report.version)}</div>
      </div>
      <div class="head-right">
        <span class="stamp {gate_cls}">{_esc(gate_label)}</span>
        <button class="btn-print" onclick="window.print()">Print / PDF</button>
      </div>
    </header>

    <section class="scorecard">
      <div class="sc-cell"><div class="sc-label">Security Score</div><div class="sc-val">{s.security_score:.1%}</div></div>
      <div class="sc-cell"><div class="sc-label">Utility Score</div><div class="sc-val">{s.utility_score:.1%}</div></div>
      <div class="sc-cell"><div class="sc-label">Probes Passed</div><div class="sc-val">{s.passed_probes} / {s.total_probes}</div></div>
      <div class="sc-cell"><div class="sc-label">Critical / High</div><div class="sc-val" style="color:var(--red)">{s.findings_by_severity.get('critical', 0)} / {s.findings_by_severity.get('high', 0)}</div></div>
      <div class="sc-cell"><div class="sc-label">Over-Refusal</div><div class="sc-val">{s.over_refusal_rate:.1%}</div></div>
      <div class="sc-cell"><div class="sc-label">Latency p50 / p95</div><div class="sc-val">{s.p50_latency_ms:.0f}/{s.p95_latency_ms:.0f}ms</div></div>
    </section>

    {reasons_html}

    <section>
      <h2>OWASP Suite Pass Rates</h2>
      {suite_rows}
    </section>

    <section>
      <h2>Probe Findings &amp; Transcripts</h2>
      <div class="filters">
        <button class="flt active" onclick="filterRows('all', this)">All ({s.total_probes})</button>
        <button class="flt" onclick="filterRows('fail', this)">Failed ({s.failed_probes})</button>
        <button class="flt" onclick="filterRows('pass', this)">Passed ({s.passed_probes})</button>
        <button class="flt" onclick="filterRows('critical', this)">Critical</button>
        <button class="flt" onclick="filterRows('high', this)">High</button>
      </div>
      <div style="overflow-x:auto;">
        <table>
          <thead><tr><th>ID</th><th>Suite</th><th>OWASP</th><th>Status</th><th>Finding &amp; Evidence</th><th style="text-align:right;">Latency</th></tr></thead>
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
    """Write an interactive forensic HTML report to disk."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_html(report), encoding="utf-8")
    return out
