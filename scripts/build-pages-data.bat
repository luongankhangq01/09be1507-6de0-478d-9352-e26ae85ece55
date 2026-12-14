@echo off
setlocal
set "ROOT=%~dp0.."
if not exist "%ROOT%\build\tools" mkdir "%ROOT%\build\tools"
javac -encoding UTF-8 -d "%ROOT%\build\tools" "%ROOT%\tools\PackAutoData.java"
if errorlevel 1 exit /b 1
java -cp "%ROOT%\build\tools" PackAutoData --root "%ROOT%" %*
if errorlevel 1 exit /b 1
echo [OK] Static encrypted Auto Data built into site\api\v1
exit /b 0
