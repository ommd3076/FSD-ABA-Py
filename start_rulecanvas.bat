@echo off
setlocal
title RuleCanvas-Py Launcher

echo ================================================
echo   RuleCanvas-Py  ^|  MongoDB + Server + Postman
echo ================================================
echo.

REM 1. Start MongoDB Windows service if not already running
sc query MongoDB | findstr /I "RUNNING" >nul 2>&1
if %ERRORLEVEL%==0 (
    echo [OK] MongoDB service is already running.
) else (
    echo [..] Starting MongoDB service...
    net start MongoDB
    if not %ERRORLEVEL%==0 (
        echo [WARN] Could not start MongoDB. Right-click this .bat file and choose "Run as administrator".
        echo.
    ) else (
        echo [OK] MongoDB started.
    )
)

REM 2. Start RuleCanvas-Py FastAPI server if port 3000 is free
netstat -ano | findstr ":3000 " | findstr "LISTENING" >nul 2>&1
if %ERRORLEVEL%==0 (
    echo [OK] RuleCanvas-Py server is already listening on http://127.0.0.1:3000
) else (
    echo [..] Starting RuleCanvas-Py FastAPI server on http://127.0.0.1:3000 ...
    start "RuleCanvas-Py Server" /D "%~dp0" cmd /k python app.py
    timeout /t 2 /nobreak >nul
)

REM 3. Launch Postman desktop app
if exist "%LOCALAPPDATA%\Postman\Postman.exe" (
    echo [..] Launching Postman...
    start "" "%LOCALAPPDATA%\Postman\Postman.exe"
    echo [OK] Postman launched.
) else (
    where postman >nul 2>&1
    if %ERRORLEVEL%==0 (
        echo [..] Launching Postman from PATH...
        start "" postman
        echo [OK] Postman launched.
    ) else (
        echo [WARN] Postman.exe not found in %LOCALAPPDATA%\Postman\ or PATH.
    )
)

echo.
echo   UI:       http://127.0.0.1:3000
echo   Swagger:  http://127.0.0.1:3000/docs
echo   Health:   http://127.0.0.1:3000/api/health
echo   Logins:   admin / admin123   ^|   student / student123
echo.
pause
