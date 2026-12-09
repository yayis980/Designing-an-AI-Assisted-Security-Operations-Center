@echo off
setlocal
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (set PYTHON=py -3) else (set PYTHON=python)
if not exist ".venv\Scripts\python.exe" (
    %PYTHON% -m venv .venv || goto :failed
)
set "PY=.venv\Scripts\python.exe"
"%PY%" -m pip install -r requirements.txt pyinstaller || goto :failed
"%PY%" -c "import scanner_ui.theme; import scanner_ui.main_window" || goto :failed
"%PY%" -m PyInstaller --clean --noconfirm --windowed --paths . --collect-submodules scanner_ui --name MCPScanner main.py || goto :failed
echo.
echo Build successful. Open dist\MCPScanner\MCPScanner.exe
pause
exit /b 0
:failed
echo Build failed. See error above.
pause
exit /b 1
