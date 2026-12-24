param(
    [string]$Version = "2.4.2",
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

$pkgName = "MiHyperConnectLite-v$Version-win64"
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

if (Test-Path -LiteralPath $pkgDir) { Remove-Item -LiteralPath $pkgDir -Recurse -Force }
if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
New-Item -ItemType Directory -Force -Path "$pkgDir\scripts" | Out-Null

Copy-Item -LiteralPath $exe "$pkgDir\mi-hyperconnect.exe" -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "LICENSE") "$pkgDir\LICENSE" -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "THIRD_PARTY_NOTICES.md") "$pkgDir\THIRD_PARTY_NOTICES.md" -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "CHANGELOG.md") "$pkgDir\CHANGELOG.md" -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "README.md") "$pkgDir\README.md" -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "scripts\bench-memory.ps1") "$pkgDir\scripts\bench-memory.ps1" -Force

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
function Write-BatNoBom([string]$Path, [string]$Content) {
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

Write-BatNoBom "$pkgDir\启动小米互联轻量版.bat" @'
@echo off
chcp 65001 >nul
start "" "%~dp0mi-hyperconnect.exe"
'@

Write-BatNoBom "$pkgDir\启动纯后台服务.bat" @'
@echo off
chcp 65001 >nul
start "" "%~dp0mi-hyperconnect.exe" --daemon
'@

Write-BatNoBom "$pkgDir\发送文件.bat" @'
@echo off
chcp 65001 >nul
start "" "%~dp0mi-hyperconnect.exe" --send-ui %*
'@

@'
param([switch]$Remove)
$ErrorActionPreference = "Stop"
$exe = Join-Path (Split-Path $PSScriptRoot -Parent) "mi-hyperconnect.exe"
$ruleInTcp = "MiHyperConnectLite-Rust-TCP"
$ruleInUdp = "MiHyperConnectLite-Rust-UDP"
$ruleInP2pTcp = "MiHyperConnectLite-Rust-P2P-TCP"
$ruleInP2pUdp = "MiHyperConnectLite-Rust-P2P-UDP"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "需要管理员权限仅用于添加/移除 mi-hyperconnect.exe 的入站规则（专用网络/本地子网，及公用网络下仅限 192.168.49.0/24 Wi-Fi 直连子网）。" -ForegroundColor Yellow
    $arg = if ($Remove) { "-Remove" } else { "" }
    Start-Process powershell -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" $arg"
    exit 0
}

Remove-NetFirewallRule -DisplayName $ruleInTcp -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName $ruleInUdp -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName $ruleInP2pTcp -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName $ruleInP2pUdp -ErrorAction SilentlyContinue

if (-not $Remove) {
    if (-not (Test-Path $exe)) { throw "未找到 $exe" }
    New-NetFirewallRule -DisplayName $ruleInTcp -Direction Inbound -Action Allow -Protocol TCP -Program $exe -Profile Private -RemoteAddress LocalSubnet | Out-Null
    New-NetFirewallRule -DisplayName $ruleInUdp -Direction Inbound -Action Allow -Protocol UDP -Program $exe -Profile Private -RemoteAddress LocalSubnet | Out-Null
    New-NetFirewallRule -DisplayName $ruleInP2pTcp -Direction Inbound -Action Allow -Protocol TCP -Program $exe -Profile Public -RemoteAddress 192.168.49.0/24 | Out-Null
    New-NetFirewallRule -DisplayName $ruleInP2pUdp -Direction Inbound -Action Allow -Protocol UDP -Program $exe -Profile Public -RemoteAddress 192.168.49.0/24 | Out-Null
    Write-Host "已仅对 mi-hyperconnect.exe 添加专用网络/本地子网 TCP+UDP 入站放行规则，以及公用网络 192.168.49.0/24（Wi-Fi 直连热点）TCP+UDP 放行规则。" -ForegroundColor Green
} else {
    Write-Host "已移除 mi-hyperconnect.exe 防火墙规则。" -ForegroundColor Green
}
Read-Host "按回车键退出"
'@ | Set-Content -Path "$pkgDir\scripts\config-firewall.ps1" -Encoding UTF8

Write-BatNoBom "$pkgDir\配置防火墙放行(可选).bat" @'
@echo off
chcp 65001 >nul
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\config-firewall.ps1"
'@

Write-BatNoBom "$pkgDir\一键卸载还原.bat" @'
@echo off
chcp 65001 >nul
setlocal
echo 正在停止小米互联轻量版并移除开机自启与右键菜单项...
taskkill /IM mi-hyperconnect.exe /F >nul 2>&1
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v MiHyperConnectLite /f >nul 2>&1
reg delete "HKCU\Software\Classes\*\shell\MiHyperConnectLiteSend" /f >nul 2>&1
reg delete "HKCU\Software\Classes\Directory\shell\MiHyperConnectLiteSend" /f >nul 2>&1
if exist "%APPDATA%\Microsoft\Windows\SendTo\小米互联发送.lnk" del /f /q "%APPDATA%\Microsoft\Windows\SendTo\小米互联发送.lnk" >nul 2>&1
echo 已停止进程并移除开机自启、右键菜单与「发送到」入口。
echo.
echo 如选择彻底删除，将删除以下本地数据目录（如存在）：
echo   %LOCALAPPDATA%\aurum807\mi-hyperconnect-lite
echo   %APPDATA%\aurum807\mi-hyperconnect-lite
set "DELETE_DATA="
set /p "DELETE_DATA=是否同时彻底删除本地账号凭证、私钥、配置、日志与剪贴板缓存？[Y/N] (默认 N): "
if /i "%DELETE_DATA%"=="Y" goto :delete_data
echo 已保留本地账号凭证、私钥、配置、日志与剪贴板缓存。
goto :after_data_delete
:delete_data
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; foreach ($base in @($env:LOCALAPPDATA, $env:APPDATA)) { if ([string]::IsNullOrWhiteSpace($base)) { continue }; $parent = Join-Path $base 'aurum807'; $target = Join-Path $parent 'mi-hyperconnect-lite'; if (-not (Test-Path -LiteralPath $target)) { Write-Host ('未找到，跳过: ' + $target); continue }; $bad = $null; foreach ($p in @($parent, $target)) { $item = Get-Item -LiteralPath $p -Force; if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { $bad = $p; break } }; if (-not $bad) { $queue = New-Object 'System.Collections.Generic.Queue[string]'; $queue.Enqueue($target); while ($queue.Count -gt 0 -and -not $bad) { $dir = $queue.Dequeue(); foreach ($child in (Get-ChildItem -LiteralPath $dir -Force)) { if (($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { $bad = $child.FullName; break }; if ($child.PSIsContainer) { $queue.Enqueue($child.FullName) } } } }; if ($bad) { Write-Host ('检测到重解析点（符号链接/联接点），已跳过删除: ' + $bad) -ForegroundColor Yellow; continue }; Remove-Item -LiteralPath $target -Recurse -Force; Write-Host ('已删除: ' + $target) }"
if errorlevel 1 echo 警告：数据目录清理未完全成功，请检查上方输出后手动处理。
:after_data_delete
if not exist "%~dp0scripts\config-firewall.ps1" goto :after_firewall_remove
echo.
set "REMOVE_FIREWALL="
set /p "REMOVE_FIREWALL=是否同时移除本程序添加的 Windows 防火墙规则（需管理员权限）？[Y/N] (默认 N): "
if /i "%REMOVE_FIREWALL%"=="Y" goto :remove_firewall
echo 已保留 Windows 防火墙规则。
goto :after_firewall_remove
:remove_firewall
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\config-firewall.ps1" -Remove
:after_firewall_remove
echo.
echo 卸载还原完成。
pause
'@

Compress-Archive -Path "$pkgDir\*" -DestinationPath $zipPath -Force

$exeHash = (Get-FileHash -Algorithm SHA256 $exe).Hash
$zipHash = (Get-FileHash -Algorithm SHA256 $zipPath).Hash
@"
$zipHash  $pkgName.zip
$exeHash  mi-hyperconnect.exe
"@ | Set-Content -Path $sumPath -Encoding ASCII

Get-Item $zipPath, $sumPath | Select-Object Name, Length
Get-Content $sumPath
