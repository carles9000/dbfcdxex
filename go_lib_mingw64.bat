rem --------------------------------------------------------------
rem go_lib_mingw64.bat - Compile dbfcdxex library on Windows
rem --------------------------------------------------------------

@echo off
cls

set ccdir=c:\gcc85\mingw64
set hbdir=c:\harbour
set hbgcc=%hbdir%\bin\win\mingw64
set include=%include%;%hbdir%\include;%ccdir%\include;
set HB_USER_LIBPATHS=%hbgcc%\lib
set lib=%lib%;%hbgcc%\lib;%ccdir%\lib;%ccdir%\x86_64-w64-mingw32\lib;
set path=%path%;c:\windows\system32;c:\windows;%hbgcc%;%hbdir%;%ccdir%\bin;


hbmk2 dbfcdxex.hbp -comp=mingw64

pause





