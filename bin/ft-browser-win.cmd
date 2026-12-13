@echo off
setlocal enabledelayedexpansion
set "SCRIPT_DIR=%~dp0"
for %%I in ("%SCRIPT_DIR%..") do set "APP_DIR=%%~fI"

if not defined TOMATO_BROWSER_PORT set "TOMATO_BROWSER_PORT=8790"
if not defined TOMATO_BROWSER_MODE set "TOMATO_BROWSER_MODE=destructive"

rem Headless crawler mode runs directly in console
for %%A in (%*) do (
  if /I "%%~A"=="--headless-crawler" (
    node "%APP_DIR%\src\browser-server.mjs" %*
    exit /b %ERRORLEVEL%
  )
)

rem Prefer compiled native Edge WebView2 shell if built
if exist "%APP_DIR%\win\dist\FlyingTomatoBrowser.exe" (
  start "" "%APP_DIR%\win\dist\FlyingTomatoBrowser.exe" %*
  exit /b 0
)

rem Fallback: start encrypted loopback engine and open isolated Edge --app window
start "Flying Tomato Windows Browser Engine" /B node "%APP_DIR%\src\browser-server.mjs" %*
timeout /t 2 /nobreak >nul

set "EDGE_EXE=%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe"
if not exist "%EDGE_EXE%" set "EDGE_EXE=%ProgramFiles%\Microsoft\Edge\Application\msedge.exe"
set "EPH_PROFILE=%TEMP%\FTWinBrowserEdge_%RANDOM%%RANDOM%"

if exist "%EDGE_EXE%" (
  "%EDGE_EXE%" --app="http://127.0.0.1:%TOMATO_BROWSER_PORT%/" --user-data-dir="%EPH_PROFILE%" --no-first-run --disable-sync --inprivate
  rmdir /s /q "%EPH_PROFILE%" 2>nul
) else (
  echo Flying Tomato Windows Browser running at http://127.0.0.1:%TOMATO_BROWSER_PORT%/
)
endlocal
