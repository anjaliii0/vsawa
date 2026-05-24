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

## Notes

- Do not scan websites you do not own or have permission to test.
- SQLite database files are stored under `data/`.
- Uploaded APK files are stored temporarily and should not be committed.
