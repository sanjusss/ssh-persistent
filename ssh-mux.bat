@echo off
setlocal EnableExtensions DisableDelayedExpansion

rem Windows launcher for ssh-mux: run ssh-mux.py with native Python 3.10+.
rem No WSL and no path mapping: local paths reach Python unchanged.
rem Keep this file ASCII only: non-UTF8 code pages break cmd parsing.

if not exist "%~dp0ssh-mux.py" (
    echo ssh-mux: ssh-mux.py not found next to this script ^(%~dp0^)
    exit /b 1
)

rem Prefer python on PATH, so an activated venv is used; otherwise the py
rem launcher. Both must be a native Windows build (os.name == "nt") with
rem 3.10 or newer; the Store alias stub and MSYS POSIX Python both fail.
set "PY="
python -c "import os, sys; sys.exit(0 if os.name == 'nt' and sys.version_info >= (3, 10) else 1)" >nul 2>&1
if not errorlevel 1 set "PY=python"
if not defined PY (
    py -3 -c "import os, sys; sys.exit(0 if os.name == 'nt' and sys.version_info >= (3, 10) else 1)" >nul 2>&1
    if not errorlevel 1 set "PY=py -3"
)
if not defined PY (
    echo ssh-mux: Python 3.10 or newer is required on Windows. Install it from https://www.python.org/downloads/windows/ then run: python -m pip install paramiko
    exit /b 1
)

%PY% "%~dp0ssh-mux.py" %*
exit /b %errorlevel%
