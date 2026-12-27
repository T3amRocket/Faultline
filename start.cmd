@echo off
rem Starts Faultline. Close this window or press Ctrl+C to stop it.
cd /d "%~dp0"
set PYTHON=python
if exist .venv\Scripts\python.exe set PYTHON=.venv\Scripts\python.exe
%PYTHON% -m faultline up
pause
