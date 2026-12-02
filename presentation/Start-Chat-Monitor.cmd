@echo off
cd /d "%~dp0.."
uv run --locked python -m ai_chakravyuh.live_demo_ui --monitor
if errorlevel 1 (
  echo.
  echo The chat monitor did not start. Check uv and the repository environment.
  pause
)
