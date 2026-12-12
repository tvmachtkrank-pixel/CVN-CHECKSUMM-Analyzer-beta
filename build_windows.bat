@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

echo ===============================================
echo   MEDC17 CVN & Checksum Calculator - EXE build
echo ===============================================
echo.

where py >nul 2>nul
if errorlevel 1 (
  echo Python 3 is required ONLY on the build computer.
  echo The resulting EXE will not require Python on target PCs.
  echo Download Python from https://www.python.org/downloads/windows/
  pause
  exit /b 1
)

py -3 -m pip install --upgrade pip
if errorlevel 1 goto failed
py -3 -m pip install --upgrade pyinstaller
if errorlevel 1 goto failed

if exist build rmdir /s /q build
if exist dist rmdir /s /q dist
if exist MEDC17_CVN_Checksum_Calculator.spec del /q MEDC17_CVN_Checksum_Calculator.spec

py -3 -m PyInstaller --noconfirm --clean --onefile --windowed ^
  --name MEDC17_CVN_Checksum_Calculator ^
  --version-file version_info.txt ^
  medc17_calculator.pyw

if errorlevel 1 goto failed

echo.
echo BUILD COMPLETE:
echo %CD%\dist\MEDC17_CVN_Checksum_Calculator.exe
echo.
pause
exit /b 0

:failed
echo.
echo Build failed. Read the error messages above.
pause
exit /b 1
