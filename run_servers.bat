@echo off
REM Run both WAF proxy and backend server on Windows

echo.
echo ========================================
echo    WAF System Startup Script
echo ========================================
echo.

REM Check if venv exists
if not exist "venv\" (
    echo ERROR: Virtual environment not found!
    echo Please run: python -m venv venv
    pause
    exit /b 1
)

REM Activate virtual environment
echo Activating virtual environment...
call venv\Scripts\activate.bat

REM Create logs directory
if not exist "logs\" (
    mkdir logs
)

echo.
echo Starting WAF System...
echo.

REM Start backend
echo Starting Backend Application (Port 5000)...
start "Backend" cmd /k "python backend_target/app.py"
timeout /t 2 /nobreak

REM Start proxy
echo Starting Reverse Proxy WAF (Port 8080)...
start "Proxy WAF" cmd /k "python waf/app.py"

echo.
echo ========================================
echo Services Started Successfully!
echo ========================================
echo.
echo Services:
echo   Backend: http://127.0.0.1:5000
echo   Proxy:   http://127.0.0.1:8080
echo.
echo Quick Test:
echo   curl http://localhost:8080/
echo.
echo Logs:
echo   logs/waf.log
echo   logs/waf_blocked.log
echo.
pause
