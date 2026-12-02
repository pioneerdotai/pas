@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; $url=$env:PIONEER_APPS_INSTALL_PS1_URL; if (-not $url) {$url='https://getpioneer.dev/pas.ps1'}; $script=Invoke-WebRequest -UseBasicParsing $url; & ([ScriptBlock]::Create($script.Content))"
exit /b %errorlevel%
