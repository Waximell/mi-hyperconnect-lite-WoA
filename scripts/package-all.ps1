param(
    [string]$Version = "2.6.0",
    [string]$OutDir = "",
    [switch]$SkipHostBuild
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $RepoRoot "dist\release-v$Version"
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# Prepend WinGet MinGW and protoc if present
$mingw = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages" -Filter "BrechtSanders.WinLibs.POSIX.UCRT*" -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
if ($mingw) {
    $bin = Join-Path $mingw.FullName "mingw64\bin"
    if (Test-Path $bin) { $env:PATH = "$bin;$env:PATH" }
}
$protoc = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages" -Filter "Google.Protobuf*" -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
if ($protoc) {
    $pbin = Join-Path $protoc.FullName "bin"
    if (Test-Path $pbin) { $env:PATH = "$pbin;$env:PATH" }
}

# 1. Host package (optional modules live in separate repo: Aurum807/mi-hyperconnect-modules)
$hostOut = Join-Path $OutDir "host"
$hostArgs = @{ Version = $Version; DistRoot = $hostOut }
if ($SkipHostBuild) { $hostArgs.SkipBuild = $true }
& (Join-Path $PSScriptRoot "package-release.ps1") @hostArgs
Copy-Item -LiteralPath (Join-Path $hostOut "mi-hyperconnect-win64.zip") -Destination $OutDir -Force
Copy-Item -LiteralPath (Join-Path $hostOut "SHA256SUMS.txt") -Destination $OutDir -Force

# 2. Clean open-source archive from git HEAD
$srcZip = Join-Path $OutDir "mi-hyperconnect-lite-v$Version-source.zip"
if (Test-Path $srcZip) { Remove-Item -LiteralPath $srcZip -Force }
Push-Location -LiteralPath $RepoRoot
try {
    & git archive --format=zip --output=$srcZip HEAD
    if ($LASTEXITCODE -ne 0) { throw "git archive failed with exit code $LASTEXITCODE" }
} finally {
    Pop-Location
}

# 3. Audit every zip for forbidden Xiaomi binaries and sensitive leftovers
$forbidden = @("MiScreenShare.exe", "libmirror.dll", "avcodec.dll", "avutil.dll", "DuiLib.dll", "MiDropTransfer.dll", "SDL2.dll", "ssleay32.dll", "libeay32.dll", "swscale.dll", "swresample.dll", "components.lock.json")
Add-Type -AssemblyName System.IO.Compression.FileSystem
foreach ($zf in Get-ChildItem -LiteralPath $OutDir -Filter "*.zip") {
    $z = [System.IO.Compression.ZipFile]::OpenRead($zf.FullName)
    try {
        foreach ($e in $z.Entries) {
            $leaf = [System.IO.Path]::GetFileName($e.FullName)
            if ($forbidden -contains $leaf) {
                throw "AUDIT FAILED: forbidden file '$leaf' found inside $($zf.Name)"
            }
            if ($e.FullName -match '(^|/)adapters/' -or $e.FullName -match 'AUDIT.*\.md$' -or $e.FullName -match 'FIX_PLAN.*\.md$' -or $e.FullName -match '\.(log|ipc|flag|session)$') {
                throw "AUDIT FAILED: unwanted file '$($e.FullName)' found inside $($zf.Name)"
            }
        }
    } finally {
        $z.Dispose()
    }
    Write-Host "[AUDIT OK] $($zf.Name) ($($zf.Length) bytes)"
}

Write-Host "All host release artifacts staged in: $OutDir"
