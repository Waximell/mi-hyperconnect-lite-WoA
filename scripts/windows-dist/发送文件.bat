@echo off
chcp 65001 >nul
start "" "%~dp0mi-hyperconnect.exe" --send-ui %*
