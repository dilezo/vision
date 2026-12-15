# Vision bootstrap launcher for Windows (PowerShell 5.1+ / PowerShell 7+)

$ErrorActionPreference = "Stop"

# 0xC000013A (STATUS_CONTROL_C_EXIT) as a signed Int32, and the POSIX-style 128 + SIGINT.
$CtrlCExitCodes = @(130, -1073741510)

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

function Install-PythonWithWinget {
    $winget = Get-Command winget -ErrorAction SilentlyContinue
    if (-not $winget) {
        Write-Host "Python 3 was not found and winget is unavailable. Please install Python 3.12+ from https://www.python.org/downloads/ and re-run launch.ps1." -ForegroundColor Red
        return $false
    }

    Write-Host "Install command: winget install --id Python.Python.3.12 -e --source winget"
    $reply = Read-Host "Python 3 was not found. Install Python 3.12 via winget now? [y/N]"
    if ($reply -notmatch '^[yY]$') {
        Write-Host "Aborted: Python 3 is required to run Vision."
        return $false
    }

    & $winget.Source install --id Python.Python.3.12 -e --source winget | Out-Host
    if ($LASTEXITCODE -ne 0) {
        Write-Host "winget exited with code $LASTEXITCODE. Please install Python 3 manually and re-run launch.ps1." -ForegroundColor Red
        return $false
    }

    $machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $env:PATH = (@($machinePath, $userPath) | Where-Object { $_ }) -join ";"
    return $true
}

$exitCode = 1
$finished = $false
try {
    $py = Find-Python3
    if (-not $py -and (Install-PythonWithWinget)) {
        $py = Find-Python3
        if (-not $py) {
            Write-Host "Python 3.12 was installed, but PATH has not updated in this session yet."
            Write-Host "Please open a new terminal window and re-run launch.ps1."
        }
    }

    if ($py) {
        $visionScript = Join-Path $PSScriptRoot "vision.py"
        $prefix = @($py.Prefix)
        & $py.Exe @prefix $visionScript --launch @args
        $exitCode = $LASTEXITCODE
    }
    $finished = $true
} catch {
    $finished = $true
    Write-Host "[Vision] Launcher error: $($_.Exception.Message)" -ForegroundColor Red
    $exitCode = 1
} finally {
    # Ctrl+C stops the script without reaching catch: only finally runs, with $finished still false.
    if (-not $finished) {
        Write-Host "`n[Vision] Interrupted by user." -ForegroundColor Yellow
    }
}

if ($CtrlCExitCodes -contains $exitCode) {
    # Python already printed its own short "Interrupted" line; normalise the exit code.
    exit 130
}
exit $exitCode
