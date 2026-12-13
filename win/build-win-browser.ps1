# Builds the native Windows Edge WebView2 shell `win\dist\FlyingTomatoBrowser.exe` (.NET 8, self-contained or framework-dependent).
param(
    [switch]$SelfContained,
    [string]$Runtime = "win-x64"
)

$ErrorActionPreference = "Stop"
$WinDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Proj = Join-Path $WinDir "FlyingTomatoBrowser.csproj"
$OutDir = Join-Path $WinDir "dist"

if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    throw ".NET 8 SDK ('dotnet') is required to compile FlyingTomatoBrowser.exe. Install via: winget install Microsoft.DotNet.SDK.8"
}

Write-Host "Building Flying Tomato Windows Browser v0.01 (WebView2 native shell)..." -ForegroundColor Cyan
$sc = if ($SelfContained) { "true" } else { "false" }
dotnet publish $Proj `
    -c Release `
    -r $Runtime `
    --self-contained $sc `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -o $OutDir

$Exe = Join-Path $OutDir "FlyingTomatoBrowser.exe"
if (-not (Test-Path $Exe)) {
    throw "Build completed without producing $Exe"
}
Write-Host "Built native Windows browser shell: $Exe" -ForegroundColor Green
