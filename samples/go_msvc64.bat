@echo off

cd /d "%~dp0"

if not exist %1.prg ( 
 echo Error dont exist %1.prg
 goto :eof
)

if exist %1.exe del %1.exe

setlocal

if exist "%ProgramFiles%\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" (
    call "%ProgramFiles%\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" amd64
)

set hbdir=c:\harbour
set hbmsvc=%hbdir%\bin\win\msvc64
set include=%include%;%hbdir%\include;%hix%\src\include
set lib=%lib%;%hbdir%\lib
set path=%path%;c:\windows\system32;c:\windows;%hbmsvc%;%hbdir%

hbmk2.exe sample.hbp %1.prg -comp=msvc64 -o%1

endlocal

if exist %1.exe (
 .\%1.exe
)

