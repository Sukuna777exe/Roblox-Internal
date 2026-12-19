@echo off
rem file: tools/build.bat — configure + build with the VS 2022 BuildTools toolchain
setlocal
set "VS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools"
call "%VS%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 (
    echo vcvars64 failed
    exit /b 1
)
set "PATH=%VS%\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin;%VS%\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja;%PATH%"

set "ROOT=%~dp0.."
if "%CONFIG%"=="" set "CONFIG=Release"

rem A running harness keeps rbxexec.dll locked; release it before relinking.
taskkill /IM rbxtarget.exe /F >nul 2>&1

cmake -S "%ROOT%" -B "%ROOT%\build" -G Ninja -DCMAKE_BUILD_TYPE=%CONFIG% %*
if errorlevel 1 exit /b 1

cmake --build "%ROOT%\build" --parallel
if errorlevel 1 exit /b 1

echo.
echo built: %ROOT%\build\bin\rbxexec.dll
echo built: %ROOT%\build\bin\rbxinject.exe
echo built: %ROOT%\build\bin\rbxtarget.exe
endlocal
