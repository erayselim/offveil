# Builds ByeDPI (ciadpi.exe) for Windows amd64 from the pinned upstream tag
# (v0.17.3) with offveil's reviewed patches applied.
# Source: https://github.com/hufrea/byedpi
$ErrorActionPreference = "Stop"

$Version = "0.17.3"
$Tag = "v$Version"
$Commit = "7efde1b1296eaaa187b70e951894dde17527489c"
$Repo = "https://github.com/hufrea/byedpi.git"

$Root = Split-Path $PSScriptRoot -Parent  # offveil-core
$OutDir = Join-Path $Root "third_party\byedpi"
$PatchesDir = Join-Path $Root "patches"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

function Resolve-MinGWGCC {
    $candidates = @(
        "C:\msys64\mingw64\bin\gcc.exe",
        "C:\ProgramData\mingw64\mingw64\bin\gcc.exe",
        "C:\mingw64\bin\gcc.exe"
    )
    foreach ($candidate in $candidates) {
        if (Test-Path $candidate) { return $candidate }
    }
    $cmd = Get-Command gcc.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    throw "MinGW-w64 gcc.exe not found (install MSYS2 mingw64 or add gcc.exe to PATH)"
}

$Gcc = Resolve-MinGWGCC
$GccDir = Split-Path $Gcc -Parent
$env:PATH = "$GccDir;$env:PATH"

$Tmp = Join-Path $env:TEMP ("offveil-byedpi-win-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $Tmp | Out-Null
try {
    $SrcDir = Join-Path $Tmp "src"
    Write-Host "Cloning $Repo $Tag"
    git clone --depth 1 --branch $Tag $Repo $SrcDir
    if ($LASTEXITCODE -ne 0) { throw "git clone failed" }

    Push-Location $SrcDir
    try {
        $Got = (git rev-parse HEAD).Trim()
        if ($Got -ne $Commit) {
            throw "ByeDPI commit mismatch: got $Got expected $Commit"
        }
        $patches = @(
            "byedpi-on-fin-client-close.patch",
            "byedpi-hrr-clienthello.patch",
            "byedpi-restore-timeout.patch",
            "byedpi-response-timeout.patch"
        )
        foreach ($patch in $patches) {
            $patchPath = Join-Path $PatchesDir $patch
            git apply --check $patchPath
            if ($LASTEXITCODE -ne 0) { throw "Patch check failed: $patch" }
            git apply $patchPath
            if ($LASTEXITCODE -ne 0) { throw "Patch apply failed: $patch" }
        }

        $sources = @(
            "packets.c",
            "main.c",
            "conev.c",
            "proxy.c",
            "desync.c",
            "mpool.c",
            "extend.c",
            "win_service.c"
        )
        & $Gcc -D_DEFAULT_SOURCE -I. -std=c99 -O2 -s -static-libgcc "-Wl,--no-insert-timestamp" -o ciadpi.exe @sources -lws2_32 -lmswsock
        if ($LASTEXITCODE -ne 0) { throw "gcc build failed" }
        if (-not (Test-Path ".\ciadpi.exe")) { throw "ciadpi.exe was not produced" }

        Copy-Item ".\ciadpi.exe" (Join-Path $OutDir "ciadpi.exe") -Force
        if (Test-Path ".\LICENSE") {
            Copy-Item ".\LICENSE" (Join-Path $OutDir "LICENSE") -Force
        }
    } finally {
        Pop-Location
    }
} finally {
    if (Test-Path $Tmp) { Remove-Item -Recurse -Force $Tmp }
}

Write-Host "OK -> $(Join-Path $OutDir 'ciadpi.exe')"
Write-Host "Place next to offveil-core.exe: Copy-Item third_party\byedpi\ciadpi.exe .\ciadpi.exe"
