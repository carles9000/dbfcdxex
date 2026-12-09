rem --------------------------------------------------------------
rem go_lib_msvc64.bat - Compile dbfcdxex library on Windows
rem --------------------------------------------------------------

@echo off
cls 

if exist "%ProgramFiles%\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" call "%ProgramFiles%\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat" amd64

set hbdir=c:\harbour
set hbmsvc=%hbdir%\bin\win\msvc64
set include=%include%;%hbdir%\include
set lib=%lib%;%hbdir%\lib
set path=%path%;c:\windows\system32;c:\windows;%hbmsvc%;%hbdir%

hbmk2 dbfcdxex.hbp -comp=msvc64

pause


