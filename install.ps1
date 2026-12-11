$ErrorActionPreference = "Stop"

$ProjectDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvDir = Join-Path $ProjectDir ".venv"
$PythonwExe = Join-Path $VenvDir "Scripts\pythonw.exe"
$PythonExe = Join-Path $VenvDir "Scripts\python.exe"

Write-Host "[1/3] Checking Python 3.10+ / uv..." -ForegroundColor Cyan

if (Get-Command uv -ErrorAction SilentlyContinue) {
    Write-Host "Using uv to create .venv and install dependencies..."
    Push-Location $ProjectDir
    try {
        uv sync
    } finally {
        Pop-Location
    }
} else {
    $BasePy = $null
    foreach ($cmd in @("py", "python", "python3")) {
        if (Get-Command $cmd -ErrorAction SilentlyContinue) {
            $BasePy = $cmd
            break
        }
    }
    if (-not $BasePy) {
        Write-Error "Python 3.10+ or uv is required. Install Python from https://www.python.org/downloads/ or winget install Astral-sh.uv"
    }

    if (-not (Test-Path $PythonExe)) {
        Write-Host "[2/3] Creating virtual environment in $VenvDir..." -ForegroundColor Cyan
        if ($BasePy -eq "py") {
            & py -3 -m venv $VenvDir
        } else {
            & $BasePy -m venv $VenvDir
        }
    }

    Write-Host "[3/3] Installing Hash Finder and PySide6..." -ForegroundColor Cyan
    & $PythonExe -m pip install --upgrade pip
    & $PythonExe -m pip install -e $ProjectDir
}

# Create Start Menu shortcut using pythonw.exe (no console window popup)
$ProgramsDir = [Environment]::GetFolderPath("Programs")
$ShortcutPath = Join-Path $ProgramsDir "Hash Finder.lnk"
$Shell = New-Object -ComObject WScript.Shell
$Shortcut = $Shell.CreateShortcut($ShortcutPath)
$Shortcut.TargetPath = $PythonwExe
$Shortcut.Arguments = "-m hash_finder.main"
$Shortcut.WorkingDirectory = $ProjectDir
$Shortcut.Description = "Hash Finder - File Hashing, Search, Duplicate Finder & Hash Identifier"
$Shortcut.Save()

Write-Host ""
Write-Host "Installation complete!" -ForegroundColor Green
Write-Host "Launch from Start Menu ('Hash Finder'), double-click run_windows.bat, or run:"
Write-Host "  `"$PythonwExe`" -m hash_finder.main"
