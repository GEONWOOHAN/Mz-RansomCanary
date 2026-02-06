@echo off
setlocal enabledelayedexpansion

set CONFIG=Release
set ARCH=x64
set GENERATOR=Visual Studio 17 2022
set BUILDDIR=build

REM 옵션 파싱 (예: build.bat Release x64)
if not "%~1"=="" set CONFIG=%~1
if not "%~2"=="" set ARCH=%~2

if not exist CMakeLists.txt (
  echo [ERROR] CMakeLists.txt가 현재 폴더에 없습니다.
  exit /b 1
)

if not exist "%BUILDDIR%" mkdir "%BUILDDIR%"

echo [*] Configure
cmake -G "%GENERATOR%" -A %ARCH% -S . -B "%BUILDDIR%"
if errorlevel 1 exit /b 1

echo [*] Build
cmake --build "%BUILDDIR%" --config %CONFIG% -- /m
if errorlevel 1 exit /b 1

echo [*] Artifacts:
for /r "%BUILDDIR%" %%F in (*.sys *.exe *.dll) do (
  echo   %%F
)

echo [✓] Done.
endlocal
