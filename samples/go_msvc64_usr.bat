@echo off
rem -----------------------------------------------------------------------
rem  go_msvc64_usr.bat --  generic builder for user-facing DBFCDXEX samples.
rem
rem  Usage:   go_msvc64_usr <sampleN>    e.g.  go_msvc64_usr sample19
rem                                            go_msvc64_usr sample20
rem
rem  Expects <sampleN>.hbp in the current directory.  Compiles with MSVC64
rem  and runs the resulting <sampleN>.exe.
rem -----------------------------------------------------------------------

cd /d "%~dp0"

if "%~1"=="" (
    echo Usage: %~n0 ^<sample-name^>
    echo   e.g. %~n0 sample19
    echo        %~n0 sample20
    exit /b 1
)

set SAMPLE=%~1

if not exist "%SAMPLE%.hbp" (
    echo ERROR: %SAMPLE%.hbp not found in %CD%
    exit /b 1
)

if exist "%SAMPLE%.exe" del "%SAMPLE%.exe"

setlocal

if exist "%ProgramFiles%\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" (
    call "%ProgramFiles%\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" amd64
)

set hbdir=c:\harbour
set hbmsvc=%hbdir%\bin\win\msvc64
set include=%include%;%hbdir%\include
set lib=%lib%;%hbdir%\lib
set path=%path%;c:\windows\system32;c:\windows;%hbmsvc%;%hbdir%

hbmk2.exe "%SAMPLE%.hbp" -comp=msvc64 "-o%SAMPLE%"

endlocal

if exist "%SAMPLE%.exe" (
 .\%SAMPLE%.exe
)
