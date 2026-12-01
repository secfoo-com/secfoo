# Remove the Secfoo Windows runtime sensor service (#71)
param(
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
if ($DryRun) {
    secfoo sensor uninstall --platform windows --dry-run
} else {
    secfoo sensor uninstall --platform windows
}
