# AutoPatchVerify
**Verification of AI-Generated Security Patches** — an MSc research prototype.

## What it does
Evaluates whether a proposed code repair (1) removes a known security weakness, (2) preserves required behavior, and (3) avoids an obvious regression. The starter includes SQL injection, command injection, and path traversal benchmark examples.

## Research question
Can combining security checks, functional contracts, and regression checks reject unsafe or behavior-breaking AI-generated patches more reliably than LLM-only or scanner-only baselines?

## Safety boundary
This starter inspects bundled source examples as text. It does **not** execute arbitrary pasted/uploaded code. The LLM-only option is explicitly a labelled simulation, not a real model call. The checks are simple heuristics, not proof of security. Do not use this prototype to approve production patches.

## Requirements
Python 3.10–3.12 recommended; Node.js 20.19+ or 22.12+.

## Run backend (PowerShell)
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```
API docs: http://localhost:8000/docs

## Run frontend (second terminal)
```powershell
cd frontend
npm install
npm run dev
```
Open the Vite URL, usually http://localhost:5173. Keep both terminals running.

## Test
```powershell
cd backend
pytest
```
From the project root, run `python research/evaluate.py` to produce `research/results.csv`. The included dataset is tiny and curated; it is only a smoke test, not thesis-grade evidence.

## Research metrics
Vulnerability-removal rate, functional pass rate, false-acceptance rate, regression detection rate, patch acceptance rate, and verification latency. Define denominators and manually label a larger held-out dataset before drawing conclusions.
