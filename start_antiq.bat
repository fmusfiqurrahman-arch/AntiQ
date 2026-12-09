@echo off
cd /d "%~dp0"
echo Starting AntiQ Post-Quantum Cryptography Platform...
echo Open http://127.0.0.1:8000 in your browser!
"%~dp0.venv\Scripts\python.exe" run.py
pause
