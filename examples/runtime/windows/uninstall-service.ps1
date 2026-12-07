# Remove the Secfoo Windows runtime sensor service (#71) registered by
# install-service.ps1 (service name "SecfooSensor").
param(
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
if ($DryRun) {
    Write-Output "sc.exe stop SecfooSensor"
    Write-Output "sc.exe delete SecfooSensor"
} else {
    sc.exe stop SecfooSensor | Out-Null
    sc.exe delete SecfooSensor
}
