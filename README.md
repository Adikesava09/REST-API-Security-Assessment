# REST API Security Assessment Tool (MVP)

A beginner-friendly, **passive-first** API security assessment dashboard.
Only scan APIs you own or have explicit permission to test.

## Features
- Submit an API URL and run basic, non-destructive checks
- HTTPS usage check
- Security response headers check
- CORS response-header review
- Server / technology banner disclosure check
- HTTP methods advertised through the `Allow` header
- Severity-labelled findings and JSON report download

This MVP does **not** perform exploit attempts, brute force, fuzzing, SQL injection payloads,
or authenticated access-control tests. Those can be added later in a controlled local lab.

## Requirements
- Python 3.10+
- Internet access only to install packages; scanning a target requires network access to that target.

## Run on Windows
1. Extract this ZIP.
2. Open the extracted folder in File Explorer.
3. Click the address bar, type `cmd`, and press Enter.
4. Run:

   `py -m pip install -r requirements.txt`

5. Then run:

   `py -m uvicorn app.main:app --host 127.0.0.1 --port 8001`

6. Open `http://127.0.0.1:8001` in your browser.

If `py` is unavailable, use `python` instead.

## Safe usage
- Use `http://127.0.0.1:...` or a deliberately vulnerable local training API first.
- Do not scan public systems, production systems, or third-party APIs without written authorization.
- A missing header is an observation, not proof of a vulnerability. Review findings in context.

## Project structure
- `app/main.py` - FastAPI endpoints and assessment logic
- `app/static/index.html` - dashboard UI
- `requirements.txt` - dependencies
