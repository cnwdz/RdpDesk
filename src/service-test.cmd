@echo off
setlocal
set "RDPDESK_TEST_SCM=1"
call "%~dp0build.cmd" test
exit /b %errorlevel%
