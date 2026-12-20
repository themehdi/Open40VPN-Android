@echo off
setlocal
cd /d "%~dp0"
where java.exe >nul 2>&1
if errorlevel 1 (
  echo Install JDK 17 with PATH enabled and reopen this folder.
  pause
  exit /b 1
)
java.exe -cp "apksig-8.13.2.jar" SignRelease.java
if errorlevel 1 (
  echo Signing did not finish. Keep your original signing key.
  pause
  exit /b 1
)
pause
