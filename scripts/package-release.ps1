param(
    [string]$Version = "2.6.0",
    [string]$DistRoot = "",
    [switch]$SkipBuild,
    [switch]$AllowStale
)

$ErrorActionPreference = "Stop"

# Strictly validate semver (ASCII digits only, \z avoids trailing newline bypass).
if ([string]::IsNullOrWhiteSpace($Version) -or $Version -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?\z' -or $Version.Contains('..')) {
    throw "Invalid -Version '$Version'. Expected semver matching ^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$"
}

if ([string]::IsNullOrWhiteSpace($PSScriptRoot)) {
    throw "PSScriptRoot is empty; run this script via -File scripts\package-release.ps1"
}
$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($DistRoot)) {
    $DistRoot = Join-Path $RepoRoot "dist"
}

function Assert-NoReparsePointInPath {
    param([Parameter(Mandatory = $true)][string]$Path)
    $full = [System.IO.Path]::GetFullPath($Path)
    $root = [System.IO.Path]::GetPathRoot($full)
    $current = $full
    while (-not [string]::IsNullOrEmpty($current) -and $current -ne $root) {
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Refusing to operate on path containing symlink/junction/reparse point: $current"
            }
        }
        $parent = Split-Path -Path $current -Parent
        if ($parent -eq $current) { break }
        $current = $parent
    }
}

function Assert-NoReparsePointInTree {
    param([Parameter(Mandatory = $true)][string]$Path)
    Assert-NoReparsePointInPath -Path $Path
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $rootItem = Get-Item -LiteralPath $Path -Force
    if (-not $rootItem.PSIsContainer) { return }
    $queue = New-Object 'System.Collections.Generic.Queue[string]'
    $queue.Enqueue($rootItem.FullName)
    while ($queue.Count -gt 0) {
        $dir = $queue.Dequeue()
        foreach ($child in (Get-ChildItem -LiteralPath $dir -Force)) {
            if (($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Refusing to remove tree containing symlink/junction/reparse point: $($child.FullName)"
            }
            if ($child.PSIsContainer) {
                $queue.Enqueue($child.FullName)
            }
        }
    }
}

if (-not $SkipBuild) {
    Push-Location -LiteralPath $RepoRoot
    try {
        & cargo build --release
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

$exe = Join-Path $RepoRoot "target\release\mi-hyperconnect.exe"
if (-not (Test-Path -LiteralPath $exe)) { throw "Release binary missing: $exe" }

if ($SkipBuild -and -not $AllowStale) {
    $exeTime = (Get-Item -LiteralPath $exe).LastWriteTimeUtc
    $inputs = @()
    foreach ($manifest in @("Cargo.toml", "Cargo.lock")) {
        $mp = Join-Path $RepoRoot $manifest
        if (Test-Path -LiteralPath $mp) {
            $inputs += Get-Item -LiteralPath $mp
        }
    }
    $cratesDir = Join-Path $RepoRoot "crates"
    if (Test-Path -LiteralPath $cratesDir) {
        $inputs += Get-ChildItem -LiteralPath $cratesDir -Recurse -File
    }
    $newest = $inputs | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
    if ($null -ne $newest -and $newest.LastWriteTimeUtc -gt $exeTime) {
        throw "Refusing to package stale binary with -SkipBuild: '$($newest.FullName)' ($($newest.LastWriteTimeUtc.ToString('o'))) is newer than '$exe' ($($exeTime.ToString('o'))). Remove -SkipBuild to rebuild or pass -AllowStale explicitly."
    }
}

# Capture stdout/stderr via ProcessStartInfo because release exe uses windows_subsystem = "windows".
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $exe
$psi.Arguments = "--version"
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.CreateNoWindow = $true
$proc = [System.Diagnostics.Process]::Start($psi)
if ($null -eq $proc) {
    throw "Failed to start '$exe --version'"
}
try {
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit(10000)) {
        try { $proc.Kill() } catch {}
        throw "Timed out running '$exe --version'"
    }
    $exeVersionOut = $stdoutTask.Result.Trim()
    $exeVersionErr = $stderrTask.Result.Trim()
    $exeExitCode = $proc.ExitCode
} finally {
    $proc.Dispose()
}
if ($exeExitCode -ne 0) {
    throw "'$exe --version' failed with exit code $exeExitCode`: $exeVersionErr"
}
$expectedVersionLine = "mi-hyperconnect $Version"
if ($exeVersionOut -cne $expectedVersionLine -and $exeVersionOut -cne $Version) {
    throw "Binary version mismatch: '$exe --version' reported '$exeVersionOut', expected '$expectedVersionLine' (for -Version '$Version')"
}

$pkgName = "mi-hyperconnect-win64"
$pkgDir = Join-Path $DistRoot $pkgName
$zipPath = Join-Path $DistRoot "$pkgName.zip"
$sumPath = Join-Path $DistRoot "SHA256SUMS.txt"

$resolvedDist = [System.IO.Path]::GetFullPath($DistRoot).TrimEnd('\') + '\'
$resolvedPkgDir = [System.IO.Path]::GetFullPath($pkgDir)
if (-not $resolvedPkgDir.StartsWith($resolvedDist, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing to package outside DistRoot: $resolvedPkgDir"
}

Assert-NoReparsePointInPath -Path $DistRoot
Assert-NoReparsePointInTree -Path $pkgDir
Assert-NoReparsePointInPath -Path $zipPath
Assert-NoReparsePointInPath -Path $sumPath

# Validate required shared Windows dist files BEFORE removing any previous good package (P-L9).
$winDist = Join-Path $RepoRoot "scripts\windows-dist"
$requiredWinDistFiles = @(
    "启动小米互联轻量版.bat",
    "启动纯后台服务.bat",
    "发送文件.bat",
    "配置防火墙放行(可选).bat",
    "一键卸载还原.bat",
    "scripts\config-firewall.ps1"
)
foreach ($rel in $requiredWinDistFiles) {
    if (-not (Test-Path -LiteralPath (Join-Path $winDist $rel))) {
        throw "Missing shared Windows dist file: scripts\windows-dist\$rel"
    }
}

if (Test-Path -LiteralPath $pkgDir) { Remove-Item -LiteralPath $pkgDir -Recurse -Force }
if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
New-Item -ItemType Directory -Force -Path "$pkgDir\scripts" | Out-Null

Copy-Item -LiteralPath $exe "$pkgDir\mi-hyperconnect.exe" -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "LICENSE") "$pkgDir\LICENSE" -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "THIRD_PARTY_NOTICES.md") "$pkgDir\THIRD_PARTY_NOTICES.md" -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "CHANGELOG.md") "$pkgDir\CHANGELOG.md" -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "README.md") "$pkgDir\README.md" -Force
# Guard against accidentally bundling any Xiaomi proprietary binaries into the host zip.
$forbidden = @("MiScreenShare.exe", "libmirror.dll", "avcodec.dll", "avutil.dll", "DuiLib.dll", "MiDropTransfer.dll", "SDL2.dll")
foreach ($bad in $forbidden) {
    if (Get-ChildItem -LiteralPath $pkgDir -Recurse -Filter $bad -ErrorAction SilentlyContinue) {
        throw "SECURITY VIOLATION: Forbidden official binary '$bad' found in host package"
    }
}
Assert-NoReparsePointInTree -Path $winDist
foreach ($rel in $requiredWinDistFiles) {
    $src = Join-Path $winDist $rel
    $dst = Join-Path $pkgDir $rel
    $dstDir = Split-Path -Path $dst -Parent
    if (-not (Test-Path -LiteralPath $dstDir)) {
        New-Item -ItemType Directory -Force -Path $dstDir | Out-Null
    }
    Copy-Item -LiteralPath $src -Destination $dst -Force
}

Compress-Archive -Path "$pkgDir\*" -DestinationPath $zipPath -Force

$exeHash = (Get-FileHash -Algorithm SHA256 $exe).Hash
$zipHash = (Get-FileHash -Algorithm SHA256 $zipPath).Hash
@"
$zipHash  $pkgName.zip
"@ | Set-Content -Path $sumPath -Encoding ASCII

Write-Host "exe sha256 (inside $pkgName.zip): $exeHash"
Get-Item $zipPath, $sumPath | Select-Object Name, Length
Get-Content $sumPath
