# Explicitly register the Secfoo Windows runtime sensor service (#71).
# `secfoo sensor install --os win32` writes install-secfoo-sensor.ps1, which
# registers the "SecfooSensor" service with sc.exe (manual start).
param(
    [string]$Listen = "npipe:////./pipe/secfoo-sensor",
    [string]$OutputDir = ".secfoo-service",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
secfoo sensor install --os win32 --listen $Listen --output-dir $OutputDir
$script = Join-Path $OutputDir "install-secfoo-sensor.ps1"
if ($DryRun) {
    Get-Content $script
} else {
    & $script
    sc.exe start SecfooSensor
}
