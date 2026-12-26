# MacAdyton

A local macOS file security scanner and file organizer. It runs entirely on your machine: no cloud, no accounts with third parties, no telemetry. A local language model explains what the scanner found, and a second model pass checks the first one's claims against the raw evidence.

## What it does

**Scan a file.** Give it a path and it runs three passes:

1. **Deterministic checks.** Runs Apple's own `codesign` and `spctl`, plus `shasum`, `file`, and ClamAV's `clamscan`. It also checks a hash blocklist, entropy, and signature trust tier. Apple-signed binaries with no suspicious signals skip the model entirely.
2. **Investigator.** `qwen2.5-coder:7b` (via Ollama) reads the tool output, may run up to three follow-up read-only checks, and returns a structured verdict with specific indicators.
3. **Verifier.** A fresh model context audits the investigator's indicators against the raw output. Any indicator that does not appear in the evidence is discarded.

**Organize files.** Chat in plain language ("find my large PDFs from last month"), or ask for a tidy plan. Plans are confirm-first: you review every move, click Apply, and can undo it. Files only ever go to the Trash, never deleted. iCloud placeholders are detected and left alone.

## Requirements

- macOS 12 or later (the scanner relies on `codesign`, `spctl`, and `file`)
- Python 3.9 or later
- Node.js 18 or later
- [Ollama](https://ollama.com) with the model pulled: `ollama pull qwen2.5-coder:7b`
- ClamAV, optional but recommended: `brew install clamav`

## Run it from source

Backend:

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --host 127.0.0.1 --port 8001
```

Frontend, in a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Open http://localhost:5173. On first run the backend creates an `admin` account and prints a generated password once to its output. Set `SCANNER_ADMIN_PASSWORD` beforehand if you want your own.

## Build the app

```bash
bash scripts/build_app.sh
```

This builds the frontend, copies it into `backend/static/`, generates `icon.icns` if missing, assembles `dist/MacAdyton.app`, and packages `dist/MacAdyton-0.1.0.dmg`.

The app's launcher creates a virtualenv in `~/Library/Application Support/MacAdyton/`, starts the server on `127.0.0.1:8001`, and opens your browser. Its log, including the first-run admin password, is at `~/Library/Application Support/MacAdyton/server.log`.

## Layout

```
backend/
  main.py       app, middleware, startup, routers
  config.py     paths, model settings, limits, folder vocabulary
  commands.py   allowlisted subprocess runner and argument checks
  llm.py        bounded Ollama client and output normalizers
  streaming.py  server-sent events
  db.py         SQLite schema and queries
  auth.py       password hashing, JWTs, login
  scan.py       the three-pass scan pipeline
  tidy.py       caches, old files, organizing, moves, undo
  chat.py       natural-language file assistant
  eval/         test scripts (grounding and tidy safety)
frontend/
  src/          React + TypeScript UI
scripts/
  build_app.sh  builds the .app and .dmg
  gen_icon.py   generates the app icon
```

## Tests

No test runner is needed. Each file is a script:

```bash
cd backend
.venv/bin/python eval/test_grounding.py
.venv/bin/python eval/test_tidy.py
```

## Security model

- The backend binds to `127.0.0.1` only.
- Subprocess calls use `shell=False` and an allowlist of read-only tools. Arguments are checked against per-tool flag allowlists.
- Tool output given to the model is wrapped in randomized tags, so a file's contents cannot pose as instructions.
- Model claims are checked against the evidence before they reach you. Quoted text and indicators must appear in the raw output.
- File moves are confirm-first, recorded, and reversible. Nothing is deleted.

## Limitations

- Static analysis only. Files are never executed, so runtime behavior is not observed.
- Detection relies on ClamAV signatures and a 7B model. It is not a replacement for a commercial endpoint product.
- No real-time protection. Scans run only when you request them.

## License

MIT. See [LICENSE](LICENSE).
