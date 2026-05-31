@echo off
title SQLiScope
cd /d "%~dp0"
echo Starting SQLiScope ...
python main.py
if errorlevel 1 (
    pause
)
