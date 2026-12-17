@echo off
setlocal enabledelayedexpansion
REM Windows CI driver for bk383/bk511 (MSVC cl.exe and clang-cl, x64 and x86).
REM Usage: bk\ci\ci_win.bat <x64|x86> <cl|clang-cl> [extra_cflags...]

set ARCH=%1
set COMP=%2
shift
shift
set EXTRA_FLAGS=
:flagloop
if "%1"=="" goto flagsdone
set EXTRA_FLAGS=!EXTRA_FLAGS! %1
shift
goto flagloop
:flagsdone

call "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvarsall.bat" %ARCH% || exit /b 1

if /I "%COMP%"=="clang-cl" (
    set "PATH=C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Tools\Llvm\x64\bin;%PATH%"
    set CC=clang-cl.exe
    set WARN=/W3 /WX /D_CRT_SECURE_NO_WARNINGS -Wno-unused-function
) else (
    set CC=cl.exe
    set WARN=/W3 /WX /D_CRT_SECURE_NO_WARNINGS /wd4146 /wd4244 /wd4267
)

set MODS=/DECMULT_WINDOW_SIZE=15 /DENABLE_MODULE_ECDH /DENABLE_MODULE_RECOVERY /DENABLE_MODULE_EXTRAKEYS /DENABLE_MODULE_SCHNORRSIG /DENABLE_MODULE_MUSIG /DENABLE_MODULE_ELLSWIFT /DENABLE_MODULE_SILENTPAYMENTS
set INC=/Isrc /I..\src
set B=build-ci-win

cd bk || exit /b 1
if exist %B% rmdir /s /q %B%
mkdir %B% || exit /b 1

%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% %INC% /DBK_CURVE=383 src\tests.c /Fe%B%\test_field_383.exe /Fo%B%\ || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% %INC% /DBK_CURVE=511 src\tests.c /Fe%B%\test_field_511.exe /Fo%B%\ || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% %INC% /DBK_CURVE=256 src\tests.c /Fe%B%\test_field_256.exe /Fo%B%\ || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% /DVERIFY %INC% /DBK_CURVE=383 src\tests.c /Fe%B%\test_field_383_v.exe /Fo%B%\ || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% /DVERIFY %INC% /DBK_CURVE=511 src\tests.c /Fe%B%\test_field_511_v.exe /Fo%B%\ || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% /DVERIFY %INC% /DBK_CURVE=256 src\tests.c /Fe%B%\test_field_256_v.exe /Fo%B%\ || goto fail

%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% %MODS% %INC% /c src\precomputed_ecmult_bk383.c /Fo%B%\precomputed_ecmult_bk383.obj || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% %MODS% %INC% /c src\precomputed_ecmult_bk511.c /Fo%B%\precomputed_ecmult_bk511.obj || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% %MODS% %INC% /c src\precomputed_ecmult_gen_bk383.c /Fo%B%\precomputed_ecmult_gen_bk383.obj || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% %MODS% %INC% /c src\precomputed_ecmult_gen_bk511.c /Fo%B%\precomputed_ecmult_gen_bk511.obj || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% %MODS% %INC% /c src\bk383.c /Fo%B%\bk383.obj || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% %MODS% %INC% /c src\bk511.c /Fo%B%\bk511.obj || goto fail

lib.exe /nologo /OUT:%B%\bk383.lib %B%\bk383.obj %B%\precomputed_ecmult_bk383.obj %B%\precomputed_ecmult_gen_bk383.obj || goto fail
lib.exe /nologo /OUT:%B%\bk511.lib %B%\bk511.obj %B%\precomputed_ecmult_bk511.obj %B%\precomputed_ecmult_gen_bk511.obj || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% %MODS% /DBK383_STATIC /DBK511_STATIC /Iinclude /I..\include src\test_link.c %B%\bk383.lib %B%\bk511.lib /Fe%B%\test_link.exe /Fo%B%\ || goto fail

%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% %MODS% %INC% /DBK_CURVE=383 src\test_verify.c %B%\precomputed_ecmult_bk383.obj %B%\precomputed_ecmult_gen_bk383.obj /Fe%B%\test_verify_383.exe /Fo%B%\ || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% %MODS% %INC% /DBK_CURVE=511 src\test_verify.c %B%\precomputed_ecmult_bk511.obj %B%\precomputed_ecmult_gen_bk511.obj /Fe%B%\test_verify_511.exe /Fo%B%\ || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% /DVERIFY %MODS% %INC% /DBK_CURVE=383 src\test_verify.c %B%\precomputed_ecmult_bk383.obj %B%\precomputed_ecmult_gen_bk383.obj /Fe%B%\test_verify_383_v.exe /Fo%B%\ || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% /DVERIFY %MODS% %INC% /DBK_CURVE=511 src\test_verify.c %B%\precomputed_ecmult_bk511.obj %B%\precomputed_ecmult_gen_bk511.obj /Fe%B%\test_verify_511_v.exe /Fo%B%\ || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% %MODS% %INC% /DBK_CURVE=383 src\tests_exhaustive.c %B%\precomputed_ecmult_bk383.obj %B%\precomputed_ecmult_gen_bk383.obj /Fe%B%\test_exhaustive_383.exe /Fo%B%\ || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% %MODS% %INC% /DBK_CURVE=511 src\tests_exhaustive.c %B%\precomputed_ecmult_bk511.obj %B%\precomputed_ecmult_gen_bk511.obj /Fe%B%\test_exhaustive_511.exe /Fo%B%\ || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% /DVERIFY %MODS% %INC% /DBK_CURVE=383 src\tests_exhaustive.c %B%\precomputed_ecmult_bk383.obj %B%\precomputed_ecmult_gen_bk383.obj /Fe%B%\test_exhaustive_383_v.exe /Fo%B%\ || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% /DVERIFY %MODS% %INC% /DBK_CURVE=511 src\tests_exhaustive.c %B%\precomputed_ecmult_bk511.obj %B%\precomputed_ecmult_gen_bk511.obj /Fe%B%\test_exhaustive_511_v.exe /Fo%B%\ || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% %MODS% %INC% /DBK_CURVE=383 /DEXHAUSTIVE_TEST_ORDER=19 src\tests_exhaustive.c /Fe%B%\test_exhaustive_order_383.exe /Fo%B%\ || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% %MODS% %INC% /DBK_CURVE=511 /DEXHAUSTIVE_TEST_ORDER=19 src\tests_exhaustive.c /Fe%B%\test_exhaustive_order_511.exe /Fo%B%\ || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% /DVERIFY %MODS% %INC% /DBK_CURVE=383 /DEXHAUSTIVE_TEST_ORDER=19 src\tests_exhaustive.c /Fe%B%\test_exhaustive_order_383_v.exe /Fo%B%\ || goto fail
%CC% /nologo /O2 %WARN% %EXTRA_FLAGS% /DVERIFY %MODS% %INC% /DBK_CURVE=511 /DEXHAUSTIVE_TEST_ORDER=19 src\tests_exhaustive.c /Fe%B%\test_exhaustive_order_511_v.exe /Fo%B%\ || goto fail

%B%\test_link.exe || goto fail
%B%\test_field_383.exe || goto fail
%B%\test_field_511.exe || goto fail
%B%\test_field_256.exe || goto fail
%B%\test_field_383_v.exe || goto fail
%B%\test_field_511_v.exe || goto fail
%B%\test_field_256_v.exe || goto fail
%B%\test_verify_383.exe || goto fail
%B%\test_verify_511.exe || goto fail
%B%\test_verify_383_v.exe || goto fail
%B%\test_verify_511_v.exe || goto fail
%B%\test_exhaustive_383.exe || goto fail
%B%\test_exhaustive_511.exe || goto fail
%B%\test_exhaustive_383_v.exe || goto fail
%B%\test_exhaustive_511_v.exe || goto fail
%B%\test_exhaustive_order_383.exe || goto fail
%B%\test_exhaustive_order_511.exe || goto fail
%B%\test_exhaustive_order_383_v.exe || goto fail
%B%\test_exhaustive_order_511_v.exe || goto fail

rmdir /s /q %B%
echo bk\ci\ci_win.bat: all checks passed
exit /b 0

:fail
if exist %B% rmdir /s /q %B%
exit /b 1
