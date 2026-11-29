@echo off
cd /d "%~dp0"
if not exist .venv python -m venv .venv
call .venv\Scripts\activate
pip install -q -r backend\requirements.txt
if not exist models\current.txt python ml\train.py
cd backend
uvicorn app.main:app --host 0.0.0.0 --port 8000
