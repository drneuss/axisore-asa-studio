@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "PYTHONHOME="
set "PYTHONPATH="
set "VIRTUAL_ENV="
set "PYTHONDONTWRITEBYTECODE=1"
set "ASA_PY="
if defined AXISORE_ASA_PYTHON call :probe "%AXISORE_ASA_PYTHON%"
for %%V in (314 313 312) do if not defined ASA_PY call :probe "%LOCALAPPDATA%\Programs\Python\Python%%V\python.exe"
for %%V in (314 313 312) do if not defined ASA_PY call :probe "%ProgramFiles%\Python%%V\python.exe"
if not defined ASA_PY for /f "delims=" %%P in ('where python.exe 2^>nul') do if not defined ASA_PY call :probe "%%P"
if not defined ASA_PY (
  echo No compatible direct Python interpreter found. Set AXISORE_ASA_PYTHON to the full python.exe path.
  pause
  exit /b 1
)
"%ASA_PY%" -B "%~dp0Axisore_ASA_Events.py" %*
if errorlevel 1 (echo ASA operation failed. See logs or console. & pause & exit /b 1)
exit /b 0
:probe
if not exist "%~1" exit /b 0
"%~1" -I -B -c "import sys,struct,tkinter,pip;assert sys.version_info[:2] in [(3,12),(3,13),(3,14)] and struct.calcsize('P')==8" >nul 2>&1
if not errorlevel 1 set "ASA_PY=%~1"
exit /b 0
