# Lab Scan

An AI-assisted scanning worksheet for class. It runs a **light TCP scan** on the **approved lab target only**, lists open ports and detected services, and can ask CoyoteGPT for a short report note.

Like [Lab Recon](https://github.com/ji9-alt/lab-recon), but focused on scanning.

**Lab targets only.** Do not point this tool at school Wi-Fi, campus hosts, or random Internet systems.

## What it does

- Prefills the provided lab host (`127.0.0.1`) and refuses anything else — including school LAN / `10.x` addresses.
- Runs a light TCP scan with safe flags only:
  - Preferred: `nmap -sT -Pn -T3 --top-ports 100 -sV --version-light`
  - Fallback: short Python TCP connect checks if `nmap` is missing
- Shows open ports and any detected services / banners.
- Optional **CoyoteGPT** note via the class API (`classroom-tutor-a` at `coyotegpt.ngrok.app`).
- Writes Markdown + JSON under `reports/`.

It does not exploit services, guess passwords, or scan outside the allowlist.

## Lab target

Start the bundled Docker target so localhost has a few listening services:

```bash
cd lab
docker compose up -d --build
```

That publishes SSH/HTTP/HTTPS on `127.0.0.1` only (ports 22, 80, 443, 8000). The Gradio app is prefilled with `127.0.0.1` and will not scan Wi-Fi / LAN addresses.

## Download and set up

```bash
curl -fsSL https://raw.githubusercontent.com/ji9-alt/lab-scan/main/setup.sh | bash
cd lab-scan
source .venv/bin/activate
python app.py
```

If you already have the folder, run `./setup.sh` inside it. The script installs the dependencies. It does not ask for or save an API key.

For the CoyoteGPT note, set `COYOTE_API_KEY` in the terminal that starts the app, then run `python app.py`. Keep that key in your shell only. Do not put it in a file in this project.

## Run

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open the local URL Gradio prints.

Before the scan runs, type this phrase exactly:

```text
I am authorized to test this host
```

## Screenshot

![Lab Scan running on 127.0.0.1](screenshots/lab-scan-localhost.png)

Light TCP scan against the approved localhost lab target (`127.0.0.1` only).

## Safety

- Authorization phrase is required.
- Target allowlist is enforced in the engine.
- Safe nmap flags only (TCP connect, polite timing, top ports, light version detect).
- **Lab targets only.**
