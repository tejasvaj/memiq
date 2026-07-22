<div align="center">

# MEMIQ

**Memory forensics, in plain language.**

Ask a memory image questions in plain English and get court-ready findings —
MITRE ATT&CK mapped, confidence-scored, and hashed for chain of custody. All
analysis runs **on-device**; evidence never leaves the machine.

![MEMIQ splash](docs/screenshots/splash.webp)

</div>

---

## What it does

Traditional memory forensics means memorising dozens of Volatility plugin names
and reading dense tabular output. MEMIQ sits on top of [Volatility 3](https://github.com/volatilityfoundation/volatility3)
and lets an analyst simply ask *"Is there any injected process?"* or *"What
network connections were active?"*. It routes the question to the right
plugins, runs them, interprets the results, and returns a plain-language finding
with a MITRE ATT&CK technique, a confidence level, and an evidence hash.

A one-click **Auto-Investigate** runs a full triage battery and produces an
overall verdict — Clean, Suspicious, or Compromised — with a threat score and a
narrative that ties the evidence together.

## Key features

- **Natural-language investigation** — no need to know plugin names; ask in plain English.
- **On-device AI** — interpretation runs through a local model (via [Ollama](https://ollama.com)); if it's unavailable, MEMIQ falls back to deterministic rule-based analysis. Evidence stays local either way.
- **Auto-Investigate + verdict** — one click runs the full triage battery and returns a Clean / Suspicious / Compromised verdict with a 0–100 threat score.
- **Court-ready by default** — every finding carries a MITRE ATT&CK technique, a confidence level, an evidence hash, and an append-only chain-of-custody ledger.
- **Forensic timeline** — process creation, exit, and network events reconstructed from the image, in chronological order.
- **MITRE ATT&CK coverage matrix** — a heatmap of observed techniques across tactics.
- **IOC extraction** — external IPs, processes, paths, and hashes pulled from findings.
- **Reports** — a structured forensic report with PDF export.

## Screenshots

**Auto-Investigate — one click, full verdict**

MEMIQ runs a triage battery and returns a Clean / Suspicious / Compromised
verdict with a threat score and a narrative. Below: a MemLabs sample scored
91/100 — Compromised, with injection into `svchost.exe` and `explorer.exe`, an
abnormal `explorer.exe → cmd.exe` spawn, and external network activity.

![Auto-Investigate verdict](docs/screenshots/verdict.webp)

**Case loader**

![Case loader](docs/screenshots/loader.webp)

**Investigation workspace**

![Workspace](docs/screenshots/workspace.webp)

**Forensic timeline — reconstructed from the image**

![Timeline](docs/screenshots/timeline.webp)

**Chain of custody — every action logged**

![Chain of custody](docs/screenshots/custody.webp)

**Exported PDF report**

![PDF report](docs/screenshots/report.png)

## How it works

```
┌─────────────────────────────┐
│  Tauri desktop app (UI)     │  HTML / CSS / vanilla JS
└──────────────┬──────────────┘
               │  localhost:8756 (loopback only)
┌──────────────┴──────────────┐
│  FastAPI bridge             │
└──────────────┬──────────────┘
┌──────────────┴──────────────┐
│  MEMIQ engine               │
│  • question router          │
│  • Volatility 3 runner      │
│  • rule-based + local-AI    │
│    interpreter              │
│  • verdict / timeline /     │
│    IOCs / MITRE / reporting │
└─────────────────────────────┘
```

The interpreter always derives the MITRE technique and confidence from
deterministic rules; the local model only writes the prose explanation, and a
safety guard rejects any model output that contradicts the rule-based
assessment. This keeps findings reproducible — the same image always yields the
same verdict.

## Tech stack

| Layer      | Technology                                        |
|------------|---------------------------------------------------|
| Desktop    | Tauri 2 (Rust shell)                              |
| Frontend   | HTML, CSS, vanilla JavaScript                     |
| Bridge     | FastAPI + Uvicorn                                 |
| Engine     | Python, Volatility 3, pydantic                    |
| Local AI   | Ollama (llama3.1) — optional                      |
| Packaging  | PyInstaller (engine) + Tauri bundler (installer)  |

## Getting started (development)

**Prerequisites:** Python 3.11+, Node.js, Rust, and (optional) Ollama.

```bash
# 1. Engine environment
python -m venv memiq-engine
# Windows: .\memiq-engine\Scripts\Activate.ps1
# macOS/Linux: source memiq-engine/bin/activate
pip install volatility3 pydantic yara-x pycryptodome ollama fastapi uvicorn python-multipart httpx

# 2. Frontend deps
cd app/memiq-desktop
npm install

# 3. (Optional) local AI
ollama pull llama3.1:8b
ollama serve

# 4. Run
npm run tauri dev
```

The desktop app starts the Python engine automatically.

## Building an installer

```bash
# From the project root, with the engine venv active:
pyinstaller memiq-engine.spec --noconfirm

# Then build the desktop installer:
cd app/memiq-desktop
npm run tauri build
```

The installer is produced under
`app/memiq-desktop/src-tauri/target/release/bundle/`.

## Tests

```bash
pytest
```

## Disclaimer

MEMIQ is a research and educational project. It assists analysis but does not
replace a trained forensic examiner's judgement. Always validate findings
against primary evidence.

## License

Released under the MIT License. See [LICENSE](LICENSE).
