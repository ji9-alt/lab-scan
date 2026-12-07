#!/usr/bin/env python3
"""Lab Scan Gradio interface — light TCP scan on the approved lab target only."""

from __future__ import annotations

import html
import sys

import gradio as gr

from engine import (
    AUTH_PHRASE,
    LAB_TARGET,
    ScanResult,
    explain_findings,
    recommendations,
    scan,
    to_markdown,
    write_reports,
)

CSS = """
:root {
  --ls-navy: #1E3A5F;
  --ls-ink: #0F172A;
  --ls-muted: #475569;
  --ls-line: #E4E7EB;
  --ls-surface: #FFFFFF;
  --ls-canvas: #F8FAFC;
  --ls-green: #047857;
  --ls-amber: #B45309;
  --ls-red: #B91C1C;
}

/* Avoid @import / Google Fonts — school networks often stall the Gradio splash. */
html, body, .gradio-container {
  background: var(--ls-canvas) !important;
  color: var(--ls-ink) !important;
  font-family: "IBM Plex Sans", "Segoe UI", "Helvetica Neue", sans-serif !important;
}

html, body {
  min-height: 100%;
  color-scheme: light;
}

.tabs, .tabitem, textarea, .table-wrap, table, th, td, .cell-wrap, .dataframe {
  background-color: #FFFFFF;
  color: #0F172A;
}

.dark textarea, .dark table, .dark th, .dark td,
.dark .tabitem, .dark .prose, .dark .markdown, .dark .table-wrap {
  background-color: #FFFFFF !important;
  color: #0F172A !important;
}

.gradio-container {
  max-width: 1120px !important;
  padding-top: 24px !important;
}

.prose code, .markdown code, code {
  background: #F1F5F9 !important;
  color: #1E3A5F !important;
  border-radius: 4px;
  padding: 0.05em 0.35em;
}

.ls-header h1 {
  margin: 0;
  font-family: "IBM Plex Mono", "SFMono-Regular", Menlo, Consolas, monospace;
  font-size: 28px;
  font-weight: 600;
  letter-spacing: -0.03em;
  color: var(--ls-navy);
}

.ls-header p {
  margin: 8px 0 0;
  max-width: 68ch;
  color: var(--ls-muted);
  font-size: 16px;
  line-height: 1.6;
}

.ls-section {
  margin: 8px 12px 0;
  font-size: 18px;
  color: var(--ls-navy);
}

.ls-panel {
  background: var(--ls-surface);
  border: 1px solid var(--ls-line);
  border-radius: 12px;
  padding: 8px 4px 12px;
}

button.lg {
  min-height: 48px !important;
  font-weight: 600 !important;
  border-radius: 8px !important;
  transition: background-color 200ms ease !important;
}

button.primary {
  background: var(--ls-navy) !important;
  color: #FFFFFF !important;
}

button.primary:hover {
  background: #16304F !important;
}

button.secondary {
  min-height: 48px !important;
  border-radius: 8px !important;
  font-weight: 600 !important;
  background: #FFFFFF !important;
  color: var(--ls-navy) !important;
  border: 1px solid #CBD5E1 !important;
}

footer {
  display: none !important;
}

button:focus-visible {
  outline: 3px solid #2563EB !important;
  outline-offset: 2px !important;
}

.ls-steps {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  margin: 20px 0 8px;
  padding: 0;
  list-style: none;
}

.ls-steps li {
  background: var(--ls-surface);
  border: 1px solid var(--ls-line);
  border-radius: 12px;
  padding: 14px 16px;
  min-height: 96px;
}

.ls-steps strong {
  display: block;
  color: var(--ls-navy);
  font-size: 15px;
}

.ls-steps span {
  display: block;
  margin-top: 6px;
  color: var(--ls-muted);
  font-size: 14px;
  line-height: 1.45;
}

.ls-legend {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 16px;
  margin: 12px 0 4px;
  padding: 0;
  list-style: none;
  color: var(--ls-ink);
  font-size: 14px;
}

.ls-legend li {
  display: flex;
  align-items: center;
  gap: 8px;
}

.tag {
  display: inline-block;
  min-width: 64px;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 13px;
  font-weight: 700;
  text-align: center;
}

.tag.fail { background: #FEF2F2; color: #B91C1C; }
.tag.review { background: #FFFBEB; color: #92400E; }
.tag.info { background: #ECFDF5; color: #047857; }

.metrics {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}

.metric {
  background: var(--ls-surface);
  border: 1px solid var(--ls-line);
  border-radius: 12px;
  padding: 16px;
  min-height: 96px;
}

.metric .k {
  display: block;
  color: var(--ls-muted);
  font-size: 13px;
  font-weight: 600;
  letter-spacing: 0.02em;
  text-transform: uppercase;
}

.metric .v {
  display: block;
  margin-top: 6px;
  font-family: "IBM Plex Mono", "SFMono-Regular", Menlo, Consolas, monospace;
  font-size: 28px;
  font-weight: 600;
  color: var(--ls-navy);
}

.metric .s {
  display: block;
  margin-top: 4px;
  color: var(--ls-ink);
  font-size: 14px;
  line-height: 1.4;
}

.status-line {
  margin: 0 0 12px;
  padding: 12px 14px;
  border-radius: 8px;
  background: #ECFDF5;
  color: var(--ls-green);
  font-weight: 600;
}

.status-line.attention {
  background: #FFFBEB;
  color: var(--ls-amber);
}

.status-line.problem {
  background: #FEF2F2;
  color: var(--ls-red);
}

@media (max-width: 800px) {
  .metrics, .ls-steps { grid-template-columns: 1fr 1fr; }
}

@media (prefers-reduced-motion: reduce) {
  * { transition: none !important; animation: none !important; }
}
"""

READY = '<p class="status-line">Ready. Confirm authorization, then run the light TCP scan on the lab target.</p>'
SUMMARY_PLACEHOLDER = "Open ports and the CoyoteGPT note appear here after a successful scan."
STEPS_PLACEHOLDER = "Defensive follow-ups appear here after a successful scan."


def _empty_metrics() -> str:
    return _metrics("—", "Waiting", "—", "Not run", "—", "Not run", "—", "Not run")


def _metrics(
    open_ports: str,
    open_note: str,
    review: str,
    review_note: str,
    services: str,
    services_note: str,
    method: str,
    method_note: str,
) -> str:
    cards = (
        ("Open ports", open_ports, open_note),
        ("To review", review, review_note),
        ("Services", services, services_note),
        ("Scanner", method, method_note),
    )
    body = []
    for label, value, note in cards:
        body.append(
            f'<article class="metric"><span class="k">{label}</span>'
            f'<span class="v">{html.escape(str(value))}</span>'
            f'<span class="s">{html.escape(str(note))}</span></article>'
        )
    return '<section class="metrics">' + "".join(body) + "</section>"


def _status(result: ScanResult) -> str:
    note = result.coyote or {}
    if note.get("text"):
        extra = " CoyoteGPT added a note on the Summary tab."
    elif note.get("error"):
        extra = " CoyoteGPT did not answer. The scan results are still complete."
    else:
        extra = ""
    if result.review_count == 0:
        return (
            f'<p class="status-line">Complete. {result.open_ports} open port(s) on '
            f"{html.escape(result.host)}.{extra}</p>"
        )
    noun = "item needs" if result.review_count == 1 else "items need"
    return (
        f'<p class="status-line attention">Complete. {result.review_count} {noun} '
        f"review. Details are in Findings and the report.{extra}</p>"
    )


def _findings_rows(result: ScanResult) -> list[list[str]]:
    if not result.findings:
        return [["Info", "Scan", "No findings", "The light scan did not raise a finding."]]
    return [[item.severity, item.area, item.title, item.detail] for item in result.findings]


def _port_rows(result: ScanResult) -> list[list[str]]:
    if not result.ports:
        return [["—", "tcp", "none", "—", "No open ports in the light set"]]
    return [
        [
            str(row["port"]),
            row.get("protocol", "tcp"),
            row.get("state", ""),
            row.get("service", ""),
            row.get("version", ""),
        ]
        for row in result.ports
    ]


def _summary_markdown(result: ScanResult) -> str:
    lines = [
        f"**Target:** `{result.host}`  ",
        f"**Method:** {result.method}  ",
        f"**Open ports:** {result.open_ports}",
        "",
    ]
    if result.ports:
        lines.append("Listening services:")
        for row in result.ports:
            version = f" — {row['version']}" if row.get("version") else ""
            lines.append(f"- `{row['port']}/tcp` **{row.get('service', 'unknown')}**{version}")
    else:
        lines.append("No open ports were reported.")
    note = result.coyote or {}
    if note.get("text"):
        lines.extend(["", "### CoyoteGPT", "", note["text"]])
    elif note.get("error"):
        lines.extend(["", "### CoyoteGPT", "", f"_{note['error']}_"])
    return "\n".join(lines)


def run_scan(operator, engagement, confirmation, target, notes, use_coyote, progress=gr.Progress()):
    def on_step(fraction, desc):
        progress(fraction, desc=desc)

    try:
        result = scan(operator, engagement, confirmation, target, notes, on_step=on_step)
    except ValueError as exc:
        problem = f'<p class="status-line problem">{html.escape(str(exc))}</p>'
        return (
            problem,
            _empty_metrics(),
            SUMMARY_PLACEHOLDER,
            [],
            [],
            STEPS_PLACEHOLDER,
            "",
            None,
            None,
        )

    if use_coyote:
        progress(0.95, desc="Asking CoyoteGPT")
        result.coyote = explain_findings(result)

    progress(0.98, desc="Saving reports")
    md_path, json_path = write_reports(result)
    services = sorted({row.get("service") or "unknown" for row in result.ports}) or ["none"]
    scanner = "nmap" if result.method.startswith("nmap") else "connect"
    metrics = _metrics(
        str(result.open_ports),
        f"of light TCP set on {result.host}",
        str(result.review_count),
        "review items",
        str(len(services) if result.ports else 0),
        ", ".join(services)[:48],
        scanner,
        result.method.split("(")[0].strip()[:42],
    )
    steps = "\n".join(f"{i}. {step}" for i, step in enumerate(recommendations(result), start=1))
    return (
        _status(result),
        metrics,
        _summary_markdown(result),
        _findings_rows(result),
        _port_rows(result),
        steps,
        to_markdown(result),
        md_path,
        json_path,
    )


def clear_form():
    return (
        "",
        "Class lab",
        LAB_TARGET,
        "",
        "",
        True,
        READY,
        _empty_metrics(),
        SUMMARY_PLACEHOLDER,
        [],
        [],
        STEPS_PLACEHOLDER,
        "",
        None,
        None,
    )


def build_theme():
    # Local/system fonts only — no Google Fonts CDN (school Wi-Fi often blocks it).
    return gr.themes.Base(
        primary_hue=gr.themes.colors.slate,
        secondary_hue=gr.themes.colors.blue,
        neutral_hue=gr.themes.colors.slate,
        font=gr.themes.Font(["IBM Plex Sans", "Segoe UI", "Helvetica Neue", "sans-serif"]),
        font_mono=gr.themes.Font(["IBM Plex Mono", "SFMono-Regular", "Menlo", "Consolas", "monospace"]),
    ).set(
        body_background_fill="#F8FAFC",
        body_background_fill_dark="#F8FAFC",
        body_text_color="#0F172A",
        body_text_color_dark="#0F172A",
        body_text_color_subdued="#475569",
        body_text_color_subdued_dark="#475569",
        background_fill_primary="#FFFFFF",
        background_fill_primary_dark="#FFFFFF",
        background_fill_secondary="#F8FAFC",
        background_fill_secondary_dark="#F8FAFC",
        border_color_primary="#E4E7EB",
        border_color_primary_dark="#E4E7EB",
        block_background_fill="#FFFFFF",
        block_background_fill_dark="#FFFFFF",
        block_border_color="#E4E7EB",
        block_border_color_dark="#E4E7EB",
        block_label_text_color="#0F172A",
        block_label_text_color_dark="#0F172A",
        button_primary_background_fill="#1E3A5F",
        button_primary_background_fill_dark="#1E3A5F",
        button_primary_text_color="#FFFFFF",
        button_primary_text_color_dark="#FFFFFF",
    )


def build_demo():
    with gr.Blocks(title="Lab Scan") as demo:
        gr.HTML(
            f"""
            <header class="ls-header">
              <h1>Lab Scan</h1>
              <p>An AI-assisted scanning worksheet. Run a light TCP scan on the approved lab target
              (<code>{html.escape(LAB_TARGET)}</code>), list open ports and detected services, then download a report.</p>
            </header>
            <ol class="ls-steps">
              <li><strong>1. Name the work</strong><span>Operator, engagement, and the prefilled lab host.</span></li>
              <li><strong>2. Confirm access</strong><span>Type the authorization phrase exactly. The scan will not run without it.</span></li>
              <li><strong>3. Run the scan</strong><span>Safe nmap flags only: TCP connect, top ports, light service detect.</span></li>
              <li><strong>4. Download the report</strong><span>Markdown for the write-up. JSON keeps the same evidence.</span></li>
            </ol>
            """
        )
        with gr.Row():
            with gr.Column(scale=4, elem_classes=["ls-panel"]):
                gr.HTML('<h2 class="ls-section">Engagement</h2>')
                operator = gr.Textbox(label="Operator name", info="Printed at the top of the report.")
                engagement = gr.Textbox(
                    label="Engagement name",
                    info="Use the lab or assignment title.",
                    value="Class lab",
                )
                target = gr.Textbox(
                    label="Lab target",
                    value=LAB_TARGET,
                    info="Locked to localhost (127.0.0.1). School LAN / 10.x addresses are refused.",
                )
                confirmation = gr.Textbox(
                    label="Authorization",
                    info=f"Type exactly: {AUTH_PHRASE}",
                )
                notes = gr.Textbox(
                    label="Notes",
                    lines=3,
                    info="Optional context, such as which lab container this is.",
                )
                use_coyote = gr.Checkbox(
                    label="Explain the findings with CoyoteGPT",
                    value=True,
                    info="Sends the open-port table to the local class model and adds its note to the report.",
                )
                with gr.Row():
                    run = gr.Button("Run light scan", variant="primary", elem_classes=["primary"])
                    clear = gr.Button("Clear", variant="secondary", elem_classes=["secondary"])
            with gr.Column(scale=7, elem_classes=["ls-panel"]):
                status = gr.HTML(value=READY)
                metrics = gr.HTML(value=_empty_metrics())
                gr.HTML(
                    """
                    <ul class="ls-legend">
                      <li><span class="tag fail">Fail</span> A hard condition failed.</li>
                      <li><span class="tag review">Review</span> Confirm this before you turn the worksheet in.</li>
                      <li><span class="tag info">Info</span> Recorded. No action required.</li>
                    </ul>
                    """
                )
                with gr.Tabs():
                    with gr.Tab("Summary"):
                        summary = gr.Markdown(SUMMARY_PLACEHOLDER)
                        next_steps = gr.Markdown(STEPS_PLACEHOLDER)
                    with gr.Tab("Open ports"):
                        ports = gr.Dataframe(
                            headers=["port", "proto", "state", "service", "version"],
                            datatype=["str", "str", "str", "str", "str"],
                            row_count=(1, "dynamic"),
                            interactive=False,
                            label="Open TCP ports",
                        )
                    with gr.Tab("Findings"):
                        findings = gr.Dataframe(
                            headers=["Severity", "Area", "Finding", "Detail"],
                            datatype=["str", "str", "str", "str"],
                            row_count=(1, "dynamic"),
                            interactive=False,
                            label="Findings",
                        )
                    with gr.Tab("Report"):
                        gr.Markdown(
                            "After a successful run, read the preview, then download both files. "
                            "Markdown is the write-up. JSON is the same evidence in a structured file. "
                            "Copies are also saved in the `reports` folder next to the app."
                        )
                        preview = gr.Textbox(label="Report preview", lines=16, interactive=False)
                        with gr.Row():
                            markdown_file = gr.File(label="Markdown report")
                            json_file = gr.File(label="JSON report")
                    with gr.Tab("Method"):
                        gr.Markdown(
                            f"""
**What this scan does**

- Prefills the approved lab target (`{LAB_TARGET}`) and refuses anything else, including school LAN / `10.x`.
- Prefers **nmap** with safe flags only: `-sT -Pn -T3 --top-ports 100 -sV --version-light`.
- Falls back to short TCP connect checks if nmap is missing.
- Lists **open ports** and any **detected services / banners**.
- **CoyoteGPT** reads those results and writes a short report note (`classroom-tutor-a` at coyotegpt.ngrok.app).

**What this worksheet does not do**

It does not guess passwords, exploit services, or scan hosts outside the lab allowlist.
**Lab targets only.**
                            """
                        )
        outputs = [status, metrics, summary, findings, ports, next_steps, preview, markdown_file, json_file]
        run.click(
            run_scan,
            inputs=[operator, engagement, confirmation, target, notes, use_coyote],
            outputs=outputs,
        )
        clear.click(
            clear_form,
            outputs=[operator, engagement, target, confirmation, notes, use_coyote, *outputs],
        )
    return demo


HEAD = """
<script>
(function () {
  function keepLight() {
    document.documentElement.classList.remove("dark");
    if (document.body) document.body.classList.remove("dark");
    document.documentElement.style.colorScheme = "light";
  }
  keepLight();
  document.addEventListener("DOMContentLoaded", keepLight);
  const observer = new MutationObserver(keepLight);
  observer.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
  const watchBody = new MutationObserver(function () {
    if (!document.body) return;
    observer.observe(document.body, { attributes: true, attributeFilter: ["class"] });
    keepLight();
    watchBody.disconnect();
  });
  watchBody.observe(document.documentElement, { childList: true, subtree: true });
})();
</script>
"""


def main(argv: list[str] | None = None) -> None:
    argv = list(sys.argv[1:] if argv is None else argv)
    share = "--share" in argv
    print("Lab Scan UI: http://127.0.0.1:7860/", flush=True)
    print("Lab target locked to 127.0.0.1 (no school LAN / 10.x).", flush=True)
    build_demo().launch(
        server_name="127.0.0.1",
        server_port=7860,
        share=share,
        css=CSS,
        head=HEAD,
        theme=build_theme(),
        show_error=True,
    )


if __name__ == "__main__":
    main()
