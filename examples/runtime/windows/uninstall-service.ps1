<#
.SYNOPSIS
Stops and removes the Secfoo Runtime Sensor Windows Service (#71).
#>
param(
    [string]$ServiceName = "SecfooSensor"
)

$ErrorActionPreference = "SilentlyContinue"
sc.exe stop $ServiceName | Out-Null
sc.exe delete $ServiceName | Out-Null
Write-Host "Stopped and removed $ServiceName."
