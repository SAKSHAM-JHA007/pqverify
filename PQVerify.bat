@echo off
setlocal
cd /d "%~dp0"

set "PYW_EXE=%LOCALAPPDATA%\Python\pythoncore-3.14-64\pythonw.exe"
if exist "%PYW_EXE%" (
    start "" "%PYW_EXE%" "%~dp0desktop_app.py"
    exit /b 0
)

where pythonw >nul 2>&1
if %ERRORLEVEL%==0 (
    start "" pythonw "%~dp0desktop_app.py"
    exit /b 0
)

where python >nul 2>&1
if %ERRORLEVEL%==0 (
    python "%~dp0desktop_app.py"
    exit /b 0
)

echo [ERROR] Python 3.14+ was not found. Please install Python and run:
echo         pip install -r requirements.txt
pause
exit /b 1
