"""Authorized light TCP scan for the class lab target only."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

AUTH_PHRASE = "I am authorized to test this host"

# Provided lab host for this assignment. Localhost ONLY — never school LAN
# (10/8, 172.16/12, 192.168/16) or other non-loopback addresses.
LAB_TARGET = "127.0.0.1"
ALLOWED_TARGETS = {
    "127.0.0.1",
    "localhost",
    "::1",
}

TOP_PORTS = 100
CONNECT_TIMEOUT = 1.0
PORT_PAUSE_SECONDS = 0.05
NMAP_TIMEOUT = 120
REPORT_DIR = Path(__file__).resolve().parent / "reports"
COYOTE_URL = os.environ.get("COYOTE_BASE_URL", "https://coyotegpt.ngrok.app/api/v1").rstrip("/")
COYOTE_MODEL = os.environ.get("COYOTE_MODEL", "classroom-tutor-a")

# Fallback port list when nmap is not installed (subset of common TCP services).
FALLBACK_PORTS = (
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    111,
    135,
    139,
    143,
    443,
    445,
    993,
    995,
    1433,
    1521,
    3306,
    3389,
    5432,
    5900,
    6379,
    8000,
    8080,
    8443,
    8888,
    9200,
    27017,
)

SERVICE_HINTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    443: "https",
    445: "microsoft-ds",
    993: "imaps",
    995: "pop3s",
    1433: "ms-sql-s",
    1521: "oracle",
    3306: "mysql",
    3389: "ms-wbt-server",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    8888: "http-alt",
    9200: "elasticsearch",
    27017: "mongodb",
}


@dataclass
class Finding:
    severity: str
    area: str
    title: str
    detail: str


@dataclass
class ScanResult:
    operator: str
    engagement: str
    host: str
    notes: str
    generated_at: str
    method: str
    ports: list[dict] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    coyote: dict = field(default_factory=dict)
    raw: str = ""

    @property
    def open_ports(self) -> int:
        return sum(1 for item in self.ports if item.get("state") == "open")

    @property
    def review_count(self) -> int:
        return sum(1 for item in self.findings if item.severity in {"Review", "Fail"})


def normalize_host(raw: str) -> str:
    text = (raw or "").strip()
    if not text or any(ch.isspace() for ch in text):
        raise ValueError("Enter one hostname or IP address.")
    if "://" in text:
        text = urlparse(text).hostname or ""
    text = text.strip("[]").rstrip(".")
    if not text or "/" in text or len(text) > 253:
        raise ValueError("Enter a hostname or IP, without a path.")
    return text


def _is_non_loopback_ip(host: str) -> bool:
    try:
        import ipaddress

        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return not addr.is_loopback


def assert_lab_target(host: str) -> str:
    host = normalize_host(host)
    lowered = host.lower()
    if lowered not in ALLOWED_TARGETS or _is_non_loopback_ip(lowered):
        raise ValueError(
            "Lab Scan is locked to localhost only (127.0.0.1 / localhost). "
            f"Refused: {host}. Do not scan school Wi-Fi or LAN addresses "
            "(including 10.x)."
        )
    return "127.0.0.1" if lowered in {"127.0.0.1", "localhost", "::1"} else lowered


def scan(
    operator: str,
    engagement: str,
    confirmation: str,
    target: str,
    notes: str,
    on_step=None,
) -> ScanResult:
    operator = (operator or "").strip()
    engagement = (engagement or "").strip()
    if not operator:
        raise ValueError("Enter your name. It is printed on the report.")
    if not engagement:
        raise ValueError("Enter an engagement name, such as the class lab title.")
    if (confirmation or "").strip() != AUTH_PHRASE:
        raise ValueError(f"Type the authorization phrase exactly: {AUTH_PHRASE}")

    host = assert_lab_target(target)
    result = ScanResult(
        operator=operator,
        engagement=engagement,
        host=host,
        notes=(notes or "").strip(),
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        method="",
    )

    _step(on_step, 0.15, "Starting light TCP scan")
    if shutil.which("nmap"):
        result.ports, result.raw, result.method = _nmap_light(host, on_step)
    else:
        result.ports, result.raw, result.method = _connect_fallback(host, on_step)

    _step(on_step, 0.9, "Writing findings")
    result.findings = _findings(result)
    return result


def _step(on_step, fraction: float, desc: str) -> None:
    if on_step is not None:
        on_step(fraction, desc)


def _nmap_light(host: str, on_step=None) -> tuple[list[dict], str, str]:
    """Safe flags only: TCP connect, no ping, polite timing, top ports, light -sV."""
    _step(on_step, 0.35, f"nmap top-{TOP_PORTS} on {host}")
    cmd = [
        "nmap",
        "-sT",
        "-Pn",
        "-T3",
        "--top-ports",
        str(TOP_PORTS),
        "-sV",
        "--version-light",
        "-oX",
        "-",
        host,
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=NMAP_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raw = (exc.stdout or "") + "\n" + (exc.stderr or "")
        return [], raw, "nmap (timed out)"
    raw = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    ports = _parse_nmap_xml(proc.stdout or "")
    method = (
        f"nmap -sT -Pn -T3 --top-ports {TOP_PORTS} -sV --version-light "
        f"(exit {proc.returncode})"
    )
    return ports, raw[:40000], method


def _parse_nmap_xml(xml_text: str) -> list[dict]:
    if not xml_text.strip():
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    rows: list[dict] = []
    for host_el in root.findall("host"):
        for port_el in host_el.findall("ports/port"):
            state_el = port_el.find("state")
            state = state_el.get("state") if state_el is not None else ""
            if state != "open":
                continue
            portid = int(port_el.get("portid", "0"))
            proto = port_el.get("protocol", "tcp")
            service_el = port_el.find("service")
            name = ""
            product = ""
            version = ""
            extrainfo = ""
            if service_el is not None:
                name = service_el.get("name") or ""
                product = service_el.get("product") or ""
                version = service_el.get("version") or ""
                extrainfo = service_el.get("extrainfo") or ""
            service = name or SERVICE_HINTS.get(portid, "unknown")
            detail_parts = [part for part in (product, version, extrainfo) if part]
            rows.append(
                {
                    "port": portid,
                    "protocol": proto,
                    "state": "open",
                    "service": service,
                    "version": " ".join(detail_parts).strip(),
                }
            )
    rows.sort(key=lambda item: item["port"])
    return rows


def _connect_fallback(host: str, on_step=None) -> tuple[list[dict], str, str]:
    _step(on_step, 0.35, f"TCP connect fallback on {host}")
    rows: list[dict] = []
    raw_lines = [f"# python connect fallback top={len(FALLBACK_PORTS)}"]
    for index, port in enumerate(FALLBACK_PORTS):
        if index and PORT_PAUSE_SECONDS:
            time.sleep(PORT_PAUSE_SECONDS)
        state = _probe_port(host, port)
        raw_lines.append(f"{port}/tcp {state}")
        if state == "open":
            banner = _banner_grab(host, port)
            rows.append(
                {
                    "port": port,
                    "protocol": "tcp",
                    "state": "open",
                    "service": SERVICE_HINTS.get(port, "unknown"),
                    "version": banner,
                }
            )
        if on_step is not None and index % 5 == 0:
            frac = 0.35 + 0.5 * (index / max(len(FALLBACK_PORTS) - 1, 1))
            on_step(frac, f"Probing port {port}")
    return rows, "\n".join(raw_lines), "python TCP connect (nmap not found)"


def _probe_port(host: str, port: int) -> str:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return f"error ({exc.strerror or exc.__class__.__name__})"
    infos.sort(key=lambda item: 0 if item[0] == socket.AF_INET else 1)
    saw_closed = False
    last = "no address"
    for family, socktype, proto, _canon, sockaddr in infos:
        try:
            with socket.socket(family, socktype, proto) as sock:
                sock.settimeout(CONNECT_TIMEOUT)
                sock.connect(sockaddr)
            return "open"
        except ConnectionRefusedError:
            saw_closed = True
        except TimeoutError:
            last = "filtered or timed out"
        except OSError as exc:
            if exc.errno in {101, 113}:
                last = "filtered or unreachable"
            else:
                last = f"error ({exc.strerror or exc.__class__.__name__})"
    return "closed" if saw_closed else last


def _banner_grab(host: str, port: int, limit: int = 120) -> str:
    try:
        with socket.create_connection((host, port), timeout=CONNECT_TIMEOUT) as sock:
            sock.settimeout(CONNECT_TIMEOUT)
            if port in {80, 8000, 8080, 8888}:
                sock.sendall(b"HEAD / HTTP/1.0\r\nHost: lab\r\n\r\n")
            try:
                data = sock.recv(256)
            except TimeoutError:
                return ""
    except OSError:
        return ""
    text = data.decode("utf-8", errors="replace").replace("\r", " ").replace("\n", " ")
    return " ".join(text.split())[:limit]


def _findings(result: ScanResult) -> list[Finding]:
    findings: list[Finding] = []
    if not result.ports:
        findings.append(
            Finding(
                "Info",
                "Scan",
                "No open ports in the light scan set",
                f"Top {TOP_PORTS} TCP ports (or the fallback list) reported nothing open.",
            )
        )
        return findings

    findings.append(
        Finding(
            "Info",
            "Scan",
            f"{result.open_ports} open TCP port(s)",
            ", ".join(f"{row['port']}/{row['service']}" for row in result.ports),
        )
    )
    for row in result.ports:
        port = row["port"]
        service = row.get("service") or "unknown"
        version = row.get("version") or ""
        detail = f"{port}/tcp open {service}"
        if version:
            detail += f" ({version})"
        if port in {21, 23, 445, 3389, 5900}:
            findings.append(
                Finding(
                    "Review",
                    "Ports",
                    f"Sensitive service on {port}",
                    detail + ". Confirm this service belongs on the lab host.",
                )
            )
        elif port == 22:
            findings.append(
                Finding(
                    "Review",
                    "Ports",
                    "SSH is reachable",
                    detail + ". Confirm key-based login is required.",
                )
            )
        elif port in {80, 8000, 8080, 8888} and "ssl" not in service and "https" not in service:
            findings.append(
                Finding(
                    "Info",
                    "Ports",
                    f"HTTP listener on {port}",
                    detail,
                )
            )
        elif port in {443, 8443} or "https" in service or "ssl" in service:
            findings.append(
                Finding(
                    "Info",
                    "Ports",
                    f"TLS service on {port}",
                    detail,
                )
            )
        else:
            findings.append(
                Finding("Info", "Ports", f"Open port {port}", detail)
            )
    return findings


def recommendations(result: ScanResult) -> list[str]:
    steps: list[str] = []
    for item in result.findings:
        if item.severity not in {"Review", "Fail"}:
            continue
        if item.title.startswith("Sensitive service"):
            steps.append("Confirm the sensitive service is required on the lab host, then document why it is exposed.")
        elif item.title == "SSH is reachable":
            steps.append("Confirm SSH is meant to be reachable and that login uses keys.")
    if not steps:
        if result.open_ports:
            steps.append("Record the open ports and service names in the lab write-up, then attach this report.")
        else:
            steps.append("No open ports in the light set. Confirm the lab target is up, then rescan.")
    return steps


def to_markdown(result: ScanResult) -> str:
    lines = [
        f"# {result.engagement}",
        "",
        "## Engagement",
        "",
        f"- Operator: {result.operator}",
        f"- Target: {result.host}",
        f"- Generated: {result.generated_at}",
        f"- Method: {result.method}",
        "",
        result.notes or "No operator notes.",
        "",
        "## Summary",
        "",
        f"- Open ports: {result.open_ports}",
        f"- Items to review: {result.review_count}",
        "",
        "## Open ports",
        "",
    ]
    if not result.ports:
        lines.append("No open ports reported.")
    else:
        lines.append("| Port | Proto | State | Service | Version / banner |")
        lines.append("| --- | --- | --- | --- | --- |")
        for row in result.ports:
            lines.append(
                f"| {row['port']} | {row.get('protocol', 'tcp')} | {row['state']} | "
                f"{row.get('service', '')} | {row.get('version', '')} |"
            )
    lines.extend(["", "## Findings", ""])
    if not result.findings:
        lines.append("No findings were produced.")
    for item in result.findings:
        lines.append(f"### {item.severity} — {item.title}")
        lines.append("")
        lines.append(f"{item.area}. {item.detail}")
        lines.append("")
    lines.extend(["## Next steps", ""])
    for index, step in enumerate(recommendations(result), start=1):
        lines.append(f"{index}. {step}")
    lines.append("")
    note = result.coyote or {}
    if note.get("text") or note.get("error"):
        lines.extend(["## CoyoteGPT", ""])
        if note.get("model"):
            lines.append(f"Model: {note['model']}")
            lines.append("")
        lines.append(note.get("text") or note.get("error"))
        lines.append("")
    lines.extend(
        [
            "## Method",
            "",
            "Lab Scan runs a light TCP scan against the approved lab target only. "
            f"Preferred command shape: `nmap -sT -Pn -T3 --top-ports {TOP_PORTS} -sV --version-light`. "
            "If nmap is missing, it falls back to short TCP connect checks on a fixed common-port list. "
            "When CoyoteGPT is selected, the class model reads the open-port table and writes a short note. "
            "It does not exploit services, guess passwords, or scan outside the allowlist.",
            "",
            "Lab targets only.",
            "",
        ]
    )
    return "\n".join(lines)


def write_reports(result: ScanResult) -> tuple[str, str]:
    REPORT_DIR.mkdir(exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    safe_host = "".join(ch if ch.isalnum() else "-" for ch in result.host)[:40].strip("-")
    stem = f"{safe_host or 'host'}-{stamp}"
    markdown_path = REPORT_DIR / f"{stem}.md"
    json_path = REPORT_DIR / f"{stem}.json"
    markdown_path.write_text(to_markdown(result), encoding="utf-8")
    payload = asdict(result)
    payload["findings"] = [asdict(item) for item in result.findings]
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return str(markdown_path), str(json_path)


def _coyote_key() -> str:
    placeholders = {"", "ollama", "changeme"}
    for name in ("COYOTE_API_KEY", "OPENAI_API_KEY"):
        value = os.environ.get(name, "").strip().strip('"').strip("'")
        if value and value not in placeholders and not value.startswith("${"):
            return value
    return ""


def explain_findings(result: ScanResult) -> dict:
    model = COYOTE_MODEL
    key = _coyote_key()
    if not key:
        return {
            "ok": False,
            "model": model,
            "text": "",
            "error": "CoyoteGPT did not run. Set COYOTE_API_KEY, then run the scan again.",
        }
    packet = {
        "host": result.host,
        "engagement": result.engagement,
        "method": result.method,
        "open_ports": result.ports,
        "findings": [
            {
                "severity": item.severity,
                "area": item.area,
                "title": item.title,
                "detail": item.detail,
            }
            for item in result.findings
        ],
        "next_steps": recommendations(result),
    }
    payload = {
        "model": model,
        "temperature": 0.2,
        "max_tokens": 450,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You write a short note for an authorized lab scanning report. "
                    "Use only the open ports and findings in the user message. "
                    "Explain what the listening services suggest at a high level. "
                    "Suggest defensive follow-up only. "
                    "Do not invent ports. Do not give exploit steps, payloads, credentials, or attack commands. "
                    "Stay under 180 words."
                ),
            },
            {"role": "user", "content": json.dumps(packet)},
        ],
    }
    request = Request(
        f"{COYOTE_URL}/chat/completions",
        data=json.dumps(payload).encode(),
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
    )
    try:
        with urlopen(request, timeout=45) as response:
            body = json.load(response)
        text = body["choices"][0]["message"]["content"].strip()
        used = body.get("model") or model
        return {"ok": True, "model": used, "text": text, "error": ""}
    except (URLError, TimeoutError, KeyError, json.JSONDecodeError, OSError) as exc:
        return {
            "ok": False,
            "model": model,
            "text": "",
            "error": f"CoyoteGPT did not answer ({exc.__class__.__name__}). The scan results are still in this report.",
        }
