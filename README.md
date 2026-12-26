# MacAdyton

A local, zero-cost macOS file security scanner. Runs entirely on your machine — no cloud, no subscriptions.

## What it does

Drop a file path and MacAdyton runs a three-pass analysis:

1. **Deterministic checks** — `shasum`, `codesign`, `spctl`, `file`, `clamscan`, plus a built-in hash blocklist and static triage (entropy, signature trust tiers, suspicious patterns)
2. **AI investigator** — a local `qwen2.5-coder:7b` model (via Ollama) examines the evidence in a tool-loop, producing structured findings
3. **AI verifier** — a fresh-context pass audits the investigator's claims against the raw evidence to catch hallucinations

Apple-signed binaries with no suspicious signals skip the LLM passes entirely.

## Stack

| Layer | Tech |
|-------|------|
| Backend | FastAPI, SQLite, Pydantic v2, Ollama |
| Frontend | React 18, TypeScript, Tailwind CSS v4, Motion |
| LLM | `qwen2.5-coder:7b` (Q4_K_M, runs locally) |
| Tools | `shasum`, `codesign`, `spctl`, `file`, `clamscan`, `strings`, `plutil`, `yara` |

## Prerequisites

- macOS (uses `codesign`, `spctl`, and other macOS-specific tools)
- Python 3.9+
- Node.js 18+
- [Ollama](https://ollama.ai) with `qwen2.5-coder:7b` pulled
- ClamAV (`brew install clamav`) — optional but recommended

## Setup

```bash
# Pull the model
ollama pull qwen2.5-coder:7b

# Backend
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install fastapi uvicorn pydantic ollama aiofiles

# Start the backend
uvicorn main:app --host 127.0.0.1 --port 8001

# Frontend (in another terminal)
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173` and log in. On first run, the backend prints a generated admin password to stdout.

## Architecture

```
backend/
  main.py        — app, middleware, startup
  config.py      — paths, model settings, folder vocabulary
  commands.py    — subprocess allowlist and argument checks
  llm.py         — bounded Ollama client
  streaming.py   — SSE helpers
  db.py          — SQLite schema and queries
  auth.py        — JWT auth, password hashing
  scan.py        — the three-pass scan pipeline
  tidy.py        — file organization and cleanup
  chat.py        — natural-language file assistant
  eval/          — test suites (grounding, tidy safety)

frontend/
  src/
    App.tsx            — orchestration
    components/        — UI components (Brand, Login, Sidebar, etc.)
    lib/               — utilities, types, hooks
```

## Security model

- The backend binds to `127.0.0.1` only — never exposed to the network
- Subprocess execution is restricted to a strict allowlist of read-only tools
- All command outputs are wrapped in randomized XML tags to prevent prompt injection
- The verifier pass audits the investigator's claims against raw evidence
- File organization uses confirm-first plans with undo support; moves go to Trash, never delete

## License

MIT
