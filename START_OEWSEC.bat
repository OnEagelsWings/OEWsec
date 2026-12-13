@echo off
rem Startet OEWsec Spionageschutz aus dem Quellcode (Python 3.10+ erforderlich).
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 -m oewsec %*
) else (
  python -m oewsec %*
)
if errorlevel 1 pause
