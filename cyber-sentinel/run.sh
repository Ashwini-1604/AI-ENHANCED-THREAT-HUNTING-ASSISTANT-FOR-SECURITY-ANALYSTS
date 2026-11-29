#!/usr/bin/env bash
# One-command start (Linux/macOS): creates a venv, installs deps, trains a model if none exists, serves API + UI on :8000
cd "$(dirname "$0")"
[ -d .venv ] || python3 -m venv .venv
source .venv/bin/activate
pip install -q -r backend/requirements.txt
[ -f models/current.txt ] || python ml/train.py
cd backend && exec uvicorn app.main:app --host 0.0.0.0 --port 8000
