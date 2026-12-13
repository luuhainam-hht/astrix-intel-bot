@echo off
setlocal EnableExtensions DisableDelayedExpansion
cd /d "%~dp0" || exit /b 1
title Astrix - Universal GitHub Deploy
set "REPO=https://github.com/luuhainam-hht/astrix-intel-bot.git"
set "STEP=Check repository"
echo [1/5] %STEP%
where git >nul 2>&1 || goto fail
if not exist .git (echo Put deploy.bat in your existing Git repository root. & goto fail)
if not exist .gitignore (echo Missing .gitignore. & goto fail)
git rev-parse --is-inside-work-tree || goto fail
set "BRANCH="
for /f "delims=" %%B in ('git branch --show-current') do set "BRANCH=%%B"
if not "%BRANCH%"=="main" (echo Switch to main before deployment. & goto fail)
set "REMOTE="
for /f "delims=" %%R in ('git remote get-url --push origin') do set "REMOTE=%%R"
if /i "%REMOTE%"=="%REPO%" goto remoteok
if /i "%REMOTE%"=="https://luuhainam-hht@github.com/luuhainam-hht/astrix-intel-bot.git" goto remoteok
echo Unexpected origin push URL. Check git remote -v.
echo Expected: %REPO%
goto fail
:remoteok
set "STEP=Check existing staged changes"
echo [2/5] %STEP%
git diff --cached --quiet
if errorlevel 1 (echo Existing staged changes detected. Review and commit or unstage them first. & goto fail)
set "STEP=Offline preflight"
where python >nul 2>&1
if not errorlevel 1 (
  python -m unittest discover -v || goto fail
  python -m py_compile main.py || goto fail
) else (
  echo Python not on PATH. GitHub Actions will check the source.
)
set "STEP=Stage source files"
echo [3/5] %STEP%
rem Git ignore rules apply to untracked files. Only source patterns are staged.
for %%P in ("*.py" "*.md" "*.bat" "*.sh" "*.html" "*.css" "*.js" "*.ts" "*.toml" "requirements*.txt" "render.yaml" "render.yml" ".github/workflows/check.yml" "Dockerfile" ".gitignore" ".env.example" "*.example.json" "*.example.yaml") do (
  call :stage "%%~P"
  if errorlevel 1 goto fail
)
set "STEP=Review changes"
echo [4/5] %STEP%
git diff --cached --quiet
if errorlevel 2 goto fail
if not errorlevel 1 goto push
rem Refuse common sensitive paths even if already tracked.
git diff --cached --quiet -- "*.session*" "*.db*" "*.sqlite*" ".env" ".env.*" ":(exclude).env.example" "*secret*" "*credential*" "*token*" "*private_key*" "config.json" "*/config.json"
if errorlevel 1 (echo Sensitive-looking staged path detected. Review before committing. & goto fail)
git --no-pager diff --cached --stat || goto fail
git --no-pager diff --cached --name-status || goto fail
echo Review these files. Never commit tokens, passwords or session strings.
choice /c YN /n /m "Commit and push these changes? [Y/N] "
if errorlevel 2 goto cancel
if not errorlevel 1 goto cancel
set "STAMP=manual"
for /f "delims=" %%T in ('powershell -NoProfile -Command "Get-Date -Format yyyy-MM-dd_HH-mm-ss"') do set "STAMP=%%T"
git commit -m "Astrix update %STAMP%" || goto fail
:push
set "STEP=Push to GitHub"
echo [5/5] %STEP%
git push -u origin main || goto fail
echo SUCCESS: GitHub push complete. Check Render Deploys.
pause
exit /b 0
:stage
set "MATCH="
for /f "delims=" %%F in ('git ls-files --cached --others --exclude-standard -- "%~1"') do set "MATCH=1"
if not defined MATCH exit /b 0
git add -A -- "%~1" ":(exclude,glob)**/.venv/**" ":(exclude,glob)**/venv/**" ":(exclude,glob)**/data/**" ":(exclude,glob)**/backups/**" ":(exclude,glob)**/logs/**" ":(exclude,glob)**/__pycache__/**" ":(exclude,glob)**/node_modules/**" ":(exclude)*secret*" ":(exclude)*credential*" ":(exclude)*token*" ":(exclude)*private_key*"
exit /b %errorlevel%
:cancel
echo Cancelled. Staged files remain for review. To unstage: git restore --staged .
pause
exit /b 1
:fail
echo FAILED: %STEP%
echo Review the message above. No force push or reset was performed.
echo If files remain staged, review git diff --cached --name-only.
pause
exit /b 1
