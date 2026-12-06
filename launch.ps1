# Vision bootstrap launcher for Windows (PowerShell 5.1+ / PowerShell 7+)

$ErrorActionPreference = "Stop"

function Find-Python3 {
    $pythonCmd = Get-Command python -ErrorAction SilentlyContinue
    if ($pythonCmd) {
        try {
            $verOut = & $pythonCmd.Source --version 2>&1 | Out-String
            if ($LASTEXITCODE -eq 0 -and $verOut.Trim() -match '^Python 3\.(\d+)') {
                if ([int]$Matches[1] -lt 10) {
                    Write-Warning "Python 3.10+ is recommended (detected: $($verOut.Trim()))."
                }
                return @{
                    Exe    = $pythonCmd.Source
                    Prefix = @()
                }
            }
        } catch {
            # Ignore Windows Store alias or broken shim
        }
    }

    $pyCmd = Get-Command py -ErrorAction SilentlyContinue
    if ($pyCmd) {
        try {
            $verOut = & $pyCmd.Source -3 --version 2>&1 | Out-String
            if ($LASTEXITCODE -eq 0 -and $verOut.Trim() -match '^Python 3\.(\d+)') {
                if ([int]$Matches[1] -lt 10) {
                    Write-Warning "Python 3.10+ is recommended (detected: $($verOut.Trim()))."
                }
                return @{
                    Exe    = $pyCmd.Source
                    Prefix = @("-3")
                }
            }
        } catch {
            # Ignore launcher error
        }
    }

    return $null
}

$py = Find-Python3
if (-not $py) {
    $winget = Get-Command winget -ErrorAction SilentlyContinue
    if (-not $winget) {
        Write-Error "Python 3 was not found and winget is unavailable. Please install Python 3.12+ from https://www.python.org/downloads/ and re-run launch.ps1."
        exit 1
    }

    Write-Host "Install command: winget install --id Python.Python.3.12 -e --source winget"
    $reply = Read-Host "Python 3 was not found. Install Python 3.12 via winget now? [y/N]"
    if ($reply -notmatch '^[yY]$') {
        Write-Host "Aborted: Python 3 is required to run Vision."
        exit 1
    }

    & $winget.Source install --id Python.Python.3.12 -e --source winget
    if ($LASTEXITCODE -ne 0) {
        Write-Error "winget exited with code $LASTEXITCODE. Please install Python 3 manually and re-run launch.ps1."
        exit $LASTEXITCODE
    }

    $machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $env:PATH = (@($machinePath, $userPath) | Where-Object { $_ }) -join ";"

    $py = Find-Python3
    if (-not $py) {
        Write-Host "Python 3.12 was installed, but PATH has not updated in this session yet."
        Write-Host "Please open a new terminal window and re-run launch.ps1."
        exit 1
    }
}

$visionScript = Join-Path $PSScriptRoot "vision.py"
if ($py.Prefix.Count -gt 0) {
    $prefix = $py.Prefix
    & $py.Exe @prefix $visionScript --launch @args
} else {
    & $py.Exe $visionScript --launch @args
}
exit $LASTEXITCODE
