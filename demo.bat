@echo off
setlocal
pushd "%~dp0" || exit /b 1
set "PYTHONPATH="
set "PYTHONUTF8=1"
set "ENV_PY=.venv\Scripts\python.exe"
if exist "%ENV_PY%" goto verify
if exist ".venv" goto incompatible
py -3.15 -V >nul 2>&1
if not errorlevel 1 (
    py -3.15 -m venv .venv
    goto verify
)
python -c "import sys; sys.exit(sys.version_info[:2] < (3,15))" >nul 2>&1
if not errorlevel 1 (
    python -m venv .venv
    goto verify
)
set "LOCAL_PY=%LOCALAPPDATA%\HSE-Python-Homework\CPython-3.15.3\tools\python.exe"
if not exist "%LOCAL_PY%" goto incompatible
"%LOCAL_PY%" -m venv .venv
:verify
"%ENV_PY%" -c "import sys; sys.exit(sys.version_info[:2] < (3,15))" || goto incompatible
"%ENV_PY%" -c "import monitor.cli, matplotlib, seaborn, openpyxl; import importlib.metadata as m; m.version('hse-python-homework-final')" >nul 2>&1
if not errorlevel 1 goto ready
"%ENV_PY%" -m pip install -r requirements.txt || goto failed
:ready
"%ENV_PY%" -m pip check || goto failed
"%ENV_PY%" main.py demo --open || goto failed
popd
exit /b 0
:incompatible
echo Python 3.15+ required. Check Python and .venv.
goto error
:failed
echo Demo failed. Check dependencies, data and default browser.
:error
popd
pause
exit /b 1
