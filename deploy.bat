@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0"
set "REPO=https://github.com/luuhainam-hht/astrix-intel-bot.git"
title Astrix - GitHub Deploy
where git >nul 2>&1 || goto fail
if not exist main.py goto fail
if not exist .gitignore goto fail
if not exist .git git init -b main || goto fail
if not exist .git goto fail
for /f "delims=" %%G in ('git rev-parse --show-prefix') do if not "%%G"=="" goto fail
 git remote get-url origin >nul 2>&1
if errorlevel 1 git remote add origin "%REPO%" || goto fail
set "REMOTE="
for /f "delims=" %%G in ('git remote get-url origin') do set "REMOTE=%%G"
if not "%REMOTE%"=="%REPO%" goto fail
set "BRANCH="
for /f "delims=" %%G in ('git symbolic-ref --short HEAD') do set "BRANCH=%%G"
if not "%BRANCH%"=="main" goto fail
rem Stage only known project source files, never runtime data.
git add -- main.py .gitignore || goto fail
for %%F in (requirements.txt render.yaml config.example.json session_setup.py .env.example README.md deploy.bat recovery_v19.py access_v20.py) do if exist "%%F" git add -- "%%F" || goto fail
rem Refuse unexpected staged paths, including previously staged secrets.
for /f "delims=" %%F in ('git diff --cached --name-only') do call :check "%%F" || goto fail
 git diff --cached --quiet
if errorlevel 2 goto fail
if not errorlevel 1 goto push
 git diff --cached --stat
for /f "delims=" %%T in ('powershell -NoProfile -Command "Get-Date -Format yyyy-MM-dd_HH-mm-ss"') do set "STAMP=%%T"
git commit -m "Astrix update %STAMP%" || goto fail
:push
git push -u origin main || goto fail
echo.
echo GitHub push successful. Check Render Events for deployment status.
pause
exit /b 0
:check
for %%A in (main.py .gitignore requirements.txt render.yaml config.example.json session_setup.py .env.example README.md deploy.bat recovery_v19.py access_v20.py) do if "%~1"=="%%A" exit /b 0
echo Unexpected staged file: %~1
exit /b 1
:fail
echo.
echo Deployment stopped. Check Git, repository URL, main branch, files or push errors.
echo No force push is performed. Never commit secrets or session files.
pause
exit /b 1
