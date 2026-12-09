@echo off

cd /d "%~dp0"

if not exist %1.prg (
 echo Error dont exist %1.prg
 goto :eof
)

if exist %1.exe del %1.exe

setlocal

set ccdir=c:\gcc85\mingw64
set hbdir=c:\harbour
set hbgcc=%hbdir%\bin\win\mingw64
set include=%include%;%hbdir%\include;%ccdir%\include;
set lib=%lib%;%hbgcc%\lib;%ccdir%\lib;%ccdir%\x86_64-w64-mingw32\lib;
set path=%path%;c:\windows\system32;c:\windows;%hbgcc%;%hbdir%;%ccdir%\bin;

hbmk2 sample.hbp %1.prg -comp=mingw64 -o%1

endlocal

if exist %1.exe (
 .\%1.exe
)
