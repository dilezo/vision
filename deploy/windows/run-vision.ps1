param(
    [switch]$OpenReport,
    [string]$ConfigPath = ""
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

$ArgsList = @("$RootDir\vision.py", "--format", "all", "--diff")
if ($ConfigPath -ne "") {
    $ArgsList += @("--config", $ConfigPath)
}

python @ArgsList

if ($OpenReport) {
    $ReportPath = Join-Path $RootDir "reports\vision-report.html"
    if (Test-Path $ReportPath) {
        Start-Process $ReportPath
    }
}
