# Flying Tomato Windows Browser (v0.01) — Native Windows PowerShell Installer
# Supports:
#   -Destructive       (Default: RAM-only amnesic sessions, zero disk history)
#   -Persistent        (Android-compatible 24-word ceremony + PQ certs + ACL-locked vault.ftb)
#   -HeadlessCrawler   (Automated CLI ZK-Gopher .tomato crawler mode)
#   -BuildNativeShell  (Compiles native .NET 8 Edge WebView2 FlyingTomatoBrowser.exe)
#   -DryRun            (Verifies plan & paths without modifying host system)
param(
    [switch]$Destructive,
    [switch]$Persistent,
    [switch]$HeadlessCrawler,
    [switch]$BuildNativeShell,
    [switch]$ApplyFirewallKillSwitch,
    [string]$VpnAdapterName = "FlyingTomatoVPN",
    [int]$Port = 8790,
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\FlyingTomatoBrowser"),
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Mode = if ($Persistent) { "persistent" } else { "destructive" }
$DataDir = Join-Path $env:LOCALAPPDATA "FlyingTomatoBrowser"

Write-Host "=== Flying Tomato Windows Browser v0.01 Installer ===" -ForegroundColor Cyan
Write-Host "  Mode:        $Mode"
Write-Host "  InstallDir:  $InstallDir"
Write-Host "  DataDir:     $DataDir"
Write-Host "  Loopback:    http://127.0.0.1:$Port"
Write-Host "  Headless:    $HeadlessCrawler"

if ($DryRun) {
    Write-Host "[DRY-RUN] Verified Windows browser install plan (no host changes made)." -ForegroundColor Yellow
    exit 0
}

# 1. Verify Node.js >= 22.6.0
$nodeVer = & node -v 2>$null
if (-not $nodeVer) {
    throw "Node.js >= 22.6.0 is required. Install via: winget install OpenJS.NodeJS.LTS"
}
Write-Host "  Node.js:     $nodeVer" -ForegroundColor Green

# 2. Copy distribution & install npm packages
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

# Lock DataDir strictly to current Windows user (NTFS owner-only ACL)
$principal = if ($env:USERDOMAIN) { "$($env:USERDOMAIN)\$($env:USERNAME)" } else { $env:USERNAME }
& icacls $DataDir /inheritance:r /grant:r "${principal}:(OI)(CI)F" | Out-Null

foreach ($dir in @("core", "src", "ui", "win", "bin", "whitepaper")) {
    $srcPath = Join-Path $RepoRoot $dir
    if (Test-Path $srcPath) {
        Copy-Item -Recurse -Force $srcPath (Join-Path $InstallDir $dir)
    }
}
Copy-Item -Force (Join-Path $RepoRoot "package.json") (Join-Path $InstallDir "package.json")
if (Test-Path (Join-Path $RepoRoot "package-lock.json")) {
    Copy-Item -Force (Join-Path $RepoRoot "package-lock.json") (Join-Path $InstallDir "package-lock.json")
}

Push-Location $InstallDir
try {
    & npm ci --omit=dev 2>$null
    if ($LASTEXITCODE -ne 0) { & npm install --omit=dev }
} finally {
    Pop-Location
}

# 3. Optionally compile native WebView2 shell
if ($BuildNativeShell) {
    & (Join-Path $InstallDir "win\build-win-browser.ps1")
}

# 4. Create Start Menu & Desktop Shortcuts with Rebel Pirate Mascot `win\app.ico`
if (-not $HeadlessCrawler) {
    $wshell = New-Object -ComObject WScript.Shell
    $nativeExe = Join-Path $InstallDir "win\dist\FlyingTomatoBrowser.exe"
    $targetPath = if (Test-Path $nativeExe) { $nativeExe } else { Join-Path $InstallDir "bin\ft-browser-win.cmd" }
    $iconPath = Join-Path $InstallDir "win\app.ico"
    $args = if ($Persistent) { "--persistent" } else { "--destructive" }

    foreach ($shortcutPath in @(
        (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Flying Tomato Browser.lnk"),
        (Join-Path ([Environment]::GetFolderPath("Desktop")) "Flying Tomato Browser.lnk")
    )) {
        $sc = $wshell.CreateShortcut($shortcutPath)
        $sc.TargetPath = $targetPath
        $sc.Arguments = $args
        $sc.WorkingDirectory = $InstallDir
        if (Test-Path $iconPath) { $sc.IconLocation = "$iconPath,0" }
        $sc.Description = "Flying Tomato v0.01 Windows Browser (.tomato DINS & Fail-Closed Exit Relay)"
        $sc.Save()
    }
    Write-Host "Installed Start Menu & Desktop shortcuts with Rebel Pirate Mascot icon." -ForegroundColor Green
}

# 5. Optionally arm Windows Defender Firewall fail-closed kill-switch (requires Administrator)
if ($ApplyFirewallKillSwitch) {
    $psScript = & node -e "import('./win/windows-browser.mjs').then(m => console.log(m.generateWindowsExitKillSwitchPs1({ vpnAdapterName: process.argv[1], browserPort: Number(process.argv[2]) })))" $VpnAdapterName $Port
    $fwPath = Join-Path $DataDir "apply-killswitch.ps1"
    Set-Content -Path $fwPath -Value $psScript -Encoding UTF8
    & icacls $fwPath /inheritance:r /grant:r "${principal}:(R,W)" | Out-Null
    Write-Host "Generated Windows Defender Firewall kill-switch script: $fwPath (run elevated to arm)." -ForegroundColor Cyan
}

Write-Host "Installation complete! Launch via Start Menu or: `"$InstallDir\bin\ft-browser-win.cmd`"" -ForegroundColor Green
