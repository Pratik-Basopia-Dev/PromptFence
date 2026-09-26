@echo off
REM Generate an import library (.lib) from xberg_ffi.dll for MSVC linking.
REM Run from a Visual Studio Developer Command Prompt.
REM
REM Usage: gen-xberg-implib.bat <path\to\xberg_ffi.dll>
REM Output: xberg_ffi.lib in the same directory as the DLL.

if "%~1"=="" (
    echo usage: gen-xberg-implib.bat ^<path\to\xberg_ffi.dll^>
    exit /b 1
)

set DLL=%~1
set DIR=%~dp1
set DEF=%DIR%xberg_ffi.def
set LIB_OUT=%DIR%xberg_ffi.lib

echo Extracting exports from %DLL% ...
dumpbin /exports "%DLL%" | findstr /r "^ *[0-9]" > "%DIR%exports.tmp"

echo LIBRARY xberg_ffi > "%DEF%"
echo EXPORTS >> "%DEF%"
for /f "tokens=4" %%a in (%DIR%exports.tmp) do (
    echo   %%a >> "%DEF%"
)
del "%DIR%exports.tmp"

echo Generating import library ...
lib /def:"%DEF%" /out:"%LIB_OUT%" /machine:x64

if %ERRORLEVEL% neq 0 (
    echo FAILED — ensure you are in a VS Developer Command Prompt.
    exit /b 1
)

echo Created: %LIB_OUT%
del "%DEF%" "%DIR%xberg_ffi.exp" 2>nul
