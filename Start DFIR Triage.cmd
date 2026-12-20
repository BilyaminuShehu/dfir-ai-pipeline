@echo off
setlocal DisableDelayedExpansion
title DFIR Triage - keep this window open
set "PYTHONPATH=%~dp0src"
setlocal
set "DFIR_VT_API_KEY="
set "DFIR_PYTHON="
for /f "usebackq delims=" %%P in (`"%SystemRoot%\System32\where.exe" $PATH:python.exe 2^>nul`) do (
    for %%D in ("%%~dpP.") do if /i not "%%~nxD"=="WindowsApps" if not defined DFIR_PYTHON (
        "%%~fP" -s -c "import sys; sys.exit(sys.version_info < (3, 10))" >nul 2>&1
        if not errorlevel 1 set "DFIR_PYTHON=%%~fP"
    )
)
if not defined DFIR_PYTHON (
    echo Python 3.10 or newer was not found on PATH.
    pause
    exit /b 1
)
endlocal & "%DFIR_PYTHON%" -s -m dfir_report serve %*
if not "%errorlevel%"=="0" (
    pause
    exit /b 1
)
