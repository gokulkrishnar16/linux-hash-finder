param(
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

$ProjectDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$VenvDir = Join-Path $ProjectDir ".venv"
$PythonwExe = Join-Path $VenvDir "Scripts\pythonw.exe"
$PythonExe = Join-Path $VenvDir "Scripts\python.exe"
$ProgramsDir = [Environment]::GetFolderPath("Programs")
$ShortcutPath = Join-Path $ProgramsDir "Hash Finder.lnk"
$FileMenuKey = "HKCU:\Software\Classes\*\shell\HashFinder"
$DirMenuKey = "HKCU:\Software\Classes\Directory\shell\HashFinder"

if ($Uninstall) {
    Remove-Item $ShortcutPath -ErrorAction SilentlyContinue
    Remove-Item $FileMenuKey -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item $DirMenuKey -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "Removed Start Menu shortcut and Explorer context-menu entries." -ForegroundColor Green
    exit 0
}

Write-Host "[1/4] Checking Python 3.10+ / uv..." -ForegroundColor Cyan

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
        Write-Host "[2/4] Creating virtual environment in $VenvDir..." -ForegroundColor Cyan
        if ($BasePy -eq "py") {
            & py -3 -m venv $VenvDir
        } else {
            & $BasePy -m venv $VenvDir
        }
    }

    Write-Host "[3/4] Installing Hash Finder and PySide6..." -ForegroundColor Cyan
    & $PythonExe -m pip install --upgrade pip
    & $PythonExe -m pip install -e $ProjectDir
}

# Create Start Menu shortcut using pythonw.exe (no console window popup)
$Shell = New-Object -ComObject WScript.Shell
$Shortcut = $Shell.CreateShortcut($ShortcutPath)
$Shortcut.TargetPath = $PythonwExe
$Shortcut.Arguments = "-m hash_finder.main"
$Shortcut.WorkingDirectory = $ProjectDir
$Shortcut.Description = "Hash Finder - File Hashing, Search, Duplicate Finder & Hash Identifier"
$Shortcut.Save()

Write-Host "[4/4] Registering Windows Explorer right-click context menu (current user)..." -ForegroundColor Cyan
New-Item -Path "$FileMenuKey\command" -Force | Out-Null
Set-ItemProperty -Path $FileMenuKey -Name "(Default)" -Value "Check Hash with Hash Finder"
Set-ItemProperty -Path "$FileMenuKey\command" -Name "(Default)" -Value "`"$PythonwExe`" -m hash_finder.main `"%1`""

New-Item -Path "$DirMenuKey\command" -Force | Out-Null
Set-ItemProperty -Path $DirMenuKey -Name "(Default)" -Value "Scan Folder with Hash Finder"
Set-ItemProperty -Path "$DirMenuKey\command" -Name "(Default)" -Value "`"$PythonwExe`" -m hash_finder.main `"%V`""

Write-Host ""
Write-Host "Installation complete!" -ForegroundColor Green
Write-Host "Launch from Start Menu ('Hash Finder'), right-click any file/folder in Explorer, double-click run_windows.bat, or run:"
Write-Host "  `"$PythonwExe`" -m hash_finder.main"
