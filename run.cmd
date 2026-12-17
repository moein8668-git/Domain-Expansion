@echo off
setlocal
set "ROOT=%~dp0"
if not exist "%ROOT%.venv\Scripts\python.exe" (
  echo Virtual environment missing. Run: python -m venv .venv
  exit /b 1
)
"%ROOT%.venv\Scripts\python.exe" "%ROOT%domain-expansion.py" %*
