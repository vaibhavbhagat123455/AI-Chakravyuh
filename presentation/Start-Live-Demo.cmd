@echo off
cd /d "%~dp0.."
uv run --locked python -m ai_chakravyuh.live_demo_ui --workspace "C:\Users\Bhagat\AI-Chakravyuh-Workspace" --distribution Ubuntu --linux-workspace /home/vaibhav_bhagat/ai-chakravyuh-sandbox
if errorlevel 1 (
  echo.
  echo The visual demo did not start. Check uv, WSL, and the local credentials.
  pause
)
