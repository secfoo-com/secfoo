<#
.SYNOPSIS
Installs the Secfoo Runtime Sensor as a Windows Service (#71).
#>
param(
    [string]$ServiceName = "SecfooSensor",
    [string]$SecfooExe = "secfoo.exe",
    [string]$ListenAddr = "npipe:////./pipe/secfoo-sensor"
)

$ErrorActionPreference = "Stop"
$resolved = (Get-Command $SecfooExe -ErrorAction Stop).Source
$binPath = "`"$resolved`" sensor serve --listen $ListenAddr"

sc.exe create $ServiceName binPath= $binPath start= auto DisplayName= "Secfoo Runtime Sensor" | Out-Null
sc.exe description $ServiceName "Opt-in Secfoo runtime reachability sensor" | Out-Null
sc.exe start $ServiceName | Out-Null
Write-Host "Installed and started $ServiceName ($ListenAddr)."
