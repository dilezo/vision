param(
    [string]$TaskName = "VisionSecurityAudit",
    [string]$Time = "08:00"
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$ScriptPath = Join-Path $RootDir "vision.py"
$PythonExe = (Get-Command python -ErrorAction Stop).Source

$Action = New-ScheduledTaskAction -Execute $PythonExe -Argument "`"$ScriptPath`" --format all --diff" -WorkingDirectory $RootDir
$Trigger = New-ScheduledTaskTrigger -Daily -At $Time
$Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Force | Out-Null
Write-Host "[Vision] Scheduled task '$TaskName' registered (daily at $Time)."
