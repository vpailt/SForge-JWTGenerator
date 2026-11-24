# Builds SForge JWT Generator (Tauri 2 + React).
#
# Usage:
#   .\build.ps1            # full build with NSIS installer (in src-tauri\target\release\bundle\)
#   .\build.ps1 -NoBundle  # just the .exe (faster, no installer)
#   .\build.ps1 -Dev       # run in dev mode with hot reload
#   .\build.ps1 -Test      # run the Rust test suite (keystore parsing, JWT signing)
param(
    [switch]$Dev,
    [switch]$NoBundle,
    [switch]$Test
)

$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here

# --- Locate prerequisites ---
$cargo = Join-Path $env:USERPROFILE ".cargo\bin\cargo.exe"
if (-not (Test-Path $cargo)) {
    Write-Host "==> Rust toolchain not found at $cargo" -ForegroundColor Red
    Write-Host "    Install with: winget install Rustlang.Rustup" -ForegroundColor Yellow
    exit 1
}
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"

# vcvarsall.bat calls vswhere.exe; in a stripped shell it is not on PATH and the
# resulting stderr line would be promoted to a fatal error by "Stop" above.
$vswhereDir = "C:\Program Files (x86)\Microsoft Visual Studio\Installer"
if ((Test-Path (Join-Path $vswhereDir "vswhere.exe")) -and ($env:PATH -notlike "*$vswhereDir*")) {
    $env:PATH = "$vswhereDir;$env:PATH"
}

$vcvars = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvarsall.bat"
if (-not (Test-Path $vcvars)) {
    $vcvars = "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvarsall.bat"
}
if (-not (Test-Path $vcvars)) {
    Write-Host "==> MSVC linker not found." -ForegroundColor Red
    Write-Host "    Install with: winget install Microsoft.VisualStudio.2022.BuildTools --override `"--quiet --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended`"" -ForegroundColor Yellow
    exit 1
}

Write-Host "==> Loading MSVC environment" -ForegroundColor Cyan
cmd /c "`"$vcvars`" x64 && set" 2>$null `
    | Where-Object { $_ -match '^(PATH|INCLUDE|LIB|LIBPATH)=' } `
    | ForEach-Object {
        $name, $value = $_ -split '=', 2
        [Environment]::SetEnvironmentVariable($name, $value, 'Process')
    }

if (-not (Test-Path "node_modules")) {
    Write-Host "==> Installing npm dependencies" -ForegroundColor Cyan
    npm install
}

if ($Test) {
    # generate_context! embeds ../dist, so the frontend must exist even for tests.
    if (-not (Test-Path "dist")) {
        npm run build
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    Write-Host "==> Running Rust tests" -ForegroundColor Cyan
    & $cargo test --manifest-path src-tauri\Cargo.toml
    exit $LASTEXITCODE
}

if ($Dev) {
    Write-Host "==> Starting Tauri dev mode" -ForegroundColor Cyan
    npm run tauri dev
    exit 0
}

Write-Host "==> Building frontend (vite)" -ForegroundColor Cyan
npm run build
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($NoBundle) {
    Write-Host "==> Building Tauri (no installer)" -ForegroundColor Cyan
    npm run tauri build -- --no-bundle
} else {
    Write-Host "==> Building Tauri (full bundle)" -ForegroundColor Cyan
    npm run tauri build
}

$exe = "src-tauri\target\release\sforge-jwtgenerator.exe"
if (Test-Path $exe) {
    $size = (Get-Item $exe).Length / 1MB
    Write-Host ("==> Built $exe  ({0:N1} MB)" -f $size) -ForegroundColor Green
    if (-not $NoBundle) {
        $bundleDir = "src-tauri\target\release\bundle"
        if (Test-Path $bundleDir) {
            Get-ChildItem -Recurse $bundleDir -Include *.exe, *.msi `
                | ForEach-Object {
                    Write-Host ("    bundle: {0}" -f $_.FullName) -ForegroundColor Green
                }
        }
    }
} else {
    Write-Host "==> Build failed: $exe not found" -ForegroundColor Red
    exit 1
}
