@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

where python >nul 2>nul
if %errorlevel%==0 (
  python knock_helper.py %*
  goto :end
)

where py >nul 2>nul
if %errorlevel%==0 (
  py -3 knock_helper.py %*
  goto :end
)

echo [错误] 未检测到 Python 3，请先前往 https://www.python.org/downloads/ 安装 Python 3 并勾选 "Add Python to PATH"。
pause

:end
endlocal
