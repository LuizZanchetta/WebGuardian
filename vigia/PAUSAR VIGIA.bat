@echo off
REM Pausa o Vigia por 2 horas (ex.: antes de desinstalar o WebGuardian de proposito). Volta sozinho.
title Pausar o WebGuardian Vigia
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Vigia.ps1" -Pausar -Horas 2
