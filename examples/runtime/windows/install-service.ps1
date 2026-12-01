# Explicitly register the Secfoo Windows runtime sensor service (#71)
param(
    [string]$Listen = "npipe:////./pipe/secfoo-sensor",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
if ($DryRun) {
    secfoo sensor install --platform windows --listen $Listen --dry-run
} else {
    secfoo sensor install --platform windows --listen $Listen
}
