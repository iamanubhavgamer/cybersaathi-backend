# Cyber Saathi Backend (FastAPI + Gemini)

This implements the exact contract your friend's app expects (`app/src/api/types.ts`),
so nothing in the frontend needs to change — just point the app at this server.

## Setup

**Windows:** double-click `start_windows.bat` inside this folder.
**macOS:** right-click `start_mac.command` → Open (allow it the first time).

Either script will: create a virtual environment, install requirements, open a text
editor for you to paste your Gemini key, and start the server.

Or manually:
```
python -m venv venv
venv\Scripts\activate        (Windows)   /   source venv/bin/activate   (macOS)
pip install -r requirements.txt
copy .env.example .env       (Windows)   /   cp .env.example .env       (macOS)
# open .env and paste GEMINI_API_KEY=your_key
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

Check it's working:
- http://localhost:8000/health → `{"status":"ok", ..., "models":{"gemini":true}}`
- http://localhost:8000/gemini/ping → `{"ok":true, ...}` once the key is set
- http://localhost:8000/docs → try every endpoint by hand

## Connecting the app
In Cyber Saathi: **Settings → Backend & API**, paste `http://<this-computer's-IP>:8000`,
tap **Test connection**. Find your IP with `ipconfig` (Windows) or
`ipconfig getifaddr en0` (macOS). Your phone and laptop must be on the same Wi-Fi.
If the backend is unreachable, the app silently keeps working on its on-device engine.

## What's implemented

| Feature from the roadmap | Where it lives |
|---|---|
| Explainable risk scoring (0–100) for calls, video, messages, email, links/QR/UPI | `analyze_text` / `analyze_url` / `analyze_email_signals` — ported line-for-line from the app's on-device engine, so cloud and offline scores agree |
| "Why was this flagged?" breakdown | Every `AnalyzeResponse.signals[]` entry has a human-readable `label` + `detail` |
| Gemini AI contextual analysis | Adds an `ai_context` signal on top of the heuristics for `/analyze/link`, `/analyze/message`, `/analyze/email` when `GEMINI_API_KEY` is set |
| Real WHOIS/domain-age check | `/analyze/link` replaces the on-device *estimated* domain age with a real RDAP lookup |
| Live call transcription + coercion detection | `/ws/stream` `audio_chunk` → Gemini audio transcription → risk scoring → `transcript` / `signal` / `risk` events |
| Voice-clone detection | Gemini flags synthetic voice artifacts in the same audio pass → `synthetic_voice` signal |
| Deepfake video-frame analysis | `/ws/stream` `video_frame` → Gemini vision → `frame_score` event + `deepfake_visual` signal |
| Auto-termination at score ≥ 80 | `/ws/stream` emits `threat_alert {action:"terminate"}` the moment a session crosses 80; the app's `ThreatOverlay` handles the rest (cool-down, triage, SHA-256 dossier) entirely on-device |
| Saathi Assistant (chatbot) | `/chat` — Gemini-powered, grounded in the same scam-safety facts as the app's offline topics. Returns `{"reply":""}` with no key so the app falls back to its built-in answers |
| Real-time cyber-crime news feed | `/news?lang=` — aggregates Google News India RSS server-side (same as the app's own client-side fetch, which tries this endpoint first) |
| Evidence archive | `/reports` saves each sealed incident (score, signals, transcript, SHA-256) to `data/reports/<incident_id>.json` |
| Simulator (demo sandbox) | Runs entirely on-device in the app (`src/screens/Sandbox.tsx`) — no backend needed, works offline |

## Where the Gemini API key goes
**Only here** — `backend/.env`, as `GEMINI_API_KEY=...`. Never put it in the app itself:
the app only ever talks to *this* server, which holds the key and calls Gemini for you.

## Notes
- No key: every analyze endpoint still works (pure heuristics), `/chat` returns an empty
  reply so the app uses its offline topic answers, and `/ws/stream` returns neutral,
  honestly-labelled defaults for frame scoring instead of making anything up.
- Change the model with `GEMINI_MODEL` in `.env` if your key doesn't support the default.
- `/news` needs outbound internet to `news.google.com`; if blocked, the app falls back to
  fetching the RSS feed itself, then to cached headlines, then to official advisories.
