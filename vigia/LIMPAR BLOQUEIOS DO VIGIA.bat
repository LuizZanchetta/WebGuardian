@echo off
REM Remove do firewall os IPs bloqueados pelo Vigia enquanto ele cobria o WebGuardian.
title Limpar bloqueios do WebGuardian Vigia
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Vigia.ps1" -LimparBloqueios
