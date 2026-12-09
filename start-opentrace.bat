@echo off
setlocal
title OpenTrace OSINT Launcher
cd /d "%~dp0"

echo ==================================================
echo   OpenTrace OSINT - Starting Backend ^& Frontend
echo ==================================================

set "OPENBLAS_NUM_THREADS=1"
set "OMP_NUM_THREADS=1"

:: Free ports 8000 and 5173 if an older instance is already running
for /f "tokens=5" %%a in ('netstat -ano 2^>nul ^| findstr ":8000 " ^| findstr "LISTENING"') do (
    echo Stopping previous Backend process on port 8000 ^(PID %%a^)...
    taskkill /F /PID %%a >nul 2>&1
)
for /f "tokens=5" %%a in ('netstat -ano 2^>nul ^| findstr ":5173 " ^| findstr "LISTENING"') do (
    echo Stopping previous Frontend process on port 5173 ^(PID %%a^)...
    taskkill /F /PID %%a >nul 2>&1
)
timeout /t 1 /nobreak >nul

:: Detect Python 3.13 launcher or fallback to python
set "PY_CMD=py -3.13"
py -3.13 --version >nul 2>&1
if errorlevel 1 (
    set "PY_CMD=python"
)

echo [1/3] Starting Backend API on http://127.0.0.1:8000 ...
start "OpenTrace Backend (8000)" cmd /k "cd /d ""%~dp0"" && set OPENBLAS_NUM_THREADS=1 && set OMP_NUM_THREADS=1 && %PY_CMD% -m uvicorn opentrace.api.app:app --host 127.0.0.1 --port 8000"

echo [2/3] Starting Frontend Vite on http://127.0.0.1:5173 ...
start "OpenTrace Frontend (5173)" cmd /k "cd /d ""%~dp0frontend"" && npm run dev -- --host 127.0.0.1 --port 5173"

echo [3/3] Waiting for servers to initialize...
timeout /t 4 /nobreak >nul

echo Opening http://127.0.0.1:5173/ in your browser...
start "" "http://127.0.0.1:5173/"

echo.
echo OpenTrace is running!
echo   - Frontend: http://127.0.0.1:5173/
echo   - Backend:  http://127.0.0.1:8000/docs
echo Close the two opened terminal windows whenever you want to stop the servers.
pause
