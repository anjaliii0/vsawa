# VSAWA

VSAWA is a vulnerability scanning web app with a Flask backend, React/Vite frontend, SQLite database, OWASP ZAP web scanning, APK static analysis, PDF reports, and an assistant chatbot.

## Requirements

- Python 3.10+
- Node.js 18+
- OWASP ZAP running on port `8080`

## Setup

### 1. Clone and open the project

```bash
cd VSAWA-Final
```

### 2. Backend setup

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python init_db.py
python app.py
```

Backend runs at:

```text
http://127.0.0.1:5000
```

### 3. Start OWASP ZAP

Start ZAP before running web scans. The backend expects:

```text
http://localhost:8080
```

Optional environment override:

```bash
set ZAP_BASE_URL=http://localhost:8080
```

### 4. Frontend setup

Open a new terminal:

```bash
cd frontend/ReactVsawa
npm install
npm run dev
```

Frontend runs at:

```text
http://localhost:5173
```

## Useful Commands

Build frontend:

```bash
cd frontend/ReactVsawa
npm run build
```

Run frontend lint:

```bash
cd frontend/ReactVsawa
npm run lint
```

Reset/recreate database:

```bash
cd backend
python init_db.py
```

## Environment

Create `backend/.env` for local secrets/settings:

```env
JWT_SECRET_KEY=change-me
ZAP_BASE_URL=http://localhost:8080
GEMINI_API_KEY=your_key_here
```

## AI Vulnerability Analysis (Free, Local — Ollama)

Every finding can now be expanded into a full AI-generated report: plain-English explanation, technical description, exploitation method, business impact, CVSS estimate, priority ranking, code-level fix, and more. This runs **fully free and offline** using [Ollama](https://ollama.com) — no API key, no internet required after setup, no rate limits.

### 1. Install Ollama

Download and install from [ollama.com](https://ollama.com/download) (Windows/Mac/Linux all supported).

### 2. Pull a model

```bash
ollama pull llama3.2
```

`llama3.2` (3B) is fast and works well on most laptops. If your machine has more RAM/VRAM and you want better-quality analysis, you can instead use:

```bash
ollama pull mistral
```

(then set `OLLAMA_MODEL=mistral` in `backend/.env`)

### 3. Make sure Ollama is running

Ollama usually starts automatically after install and runs in the background on `http://localhost:11434`. To check:

```bash
curl http://localhost:11434
```

If it's not running, start it with:

```bash
ollama serve
```

### 4. Configure the backend

In `backend/.env` (already added for you):

```env
AI_PROVIDER=ollama
OLLAMA_MODEL=llama3.2
OLLAMA_HOST=http://localhost:11434
```

Restart Flask after editing `.env`.

### 5. Use it

1. Run a scan as usual.
2. Open the report → expand any finding.
3. Click **"Get AI Insights"**.
4. The first request for a finding takes a few seconds (the model is "thinking"); the result is cached in the database afterward, so reopening the same finding loads instantly.
5. Click **"Regenerate"** any time to get a fresh analysis.

### Notes

- The very first request after starting Ollama is slower because it has to load the model into memory. Subsequent requests are much faster.
- Analysis is cached per finding in the `findings.ai_analysis` column, so you don't waste time/compute re-generating it on every page load.
- There's also a bulk endpoint (`POST /api/scans/<scan_id>/ai-analysis/bulk`) that analyzes every finding in a scan in one go, if you want to wire up a "Generate All" button later.
- If you ever want to switch back to the cloud Gemini integration instead (e.g. for a faster/larger model from your phone or a low-spec deploy box), set `AI_PROVIDER=gemini` in `.env` — the existing `GEMINI_API_KEY` is still wired up and used as a fallback path.



- Do not scan websites you do not own or have permission to test.
- SQLite database files are stored under `data/`.
- Uploaded APK files are stored temporarily and should not be committed.
