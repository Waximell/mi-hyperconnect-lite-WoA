param([switch]$Remove)
$ErrorActionPreference = "Stop"
$exe = Join-Path (Split-Path $PSScriptRoot -Parent) "mi-hyperconnect.exe"
$ruleInTcp = "MiHyperConnectLite-Rust-TCP"
$ruleInUdp = "MiHyperConnectLite-Rust-UDP"
$ruleInP2pTcp = "MiHyperConnectLite-Rust-P2P-TCP"
$ruleInP2pUdp = "MiHyperConnectLite-Rust-P2P-UDP"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "需要管理员权限仅用于添加/移除 mi-hyperconnect.exe 的入站规则（专用/公用网络均仅限本地子网，兼容 Wi-Fi 直连与手机个人热点）。" -ForegroundColor Yellow
    $arg = if ($Remove) { "-Remove" } else { "" }
    Start-Process powershell -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" $arg"
    exit 0
}

if (-not $Remove -and -not (Test-Path $exe)) {
    throw "未找到 $exe"
}

Remove-NetFirewallRule -DisplayName $ruleInTcp -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName $ruleInUdp -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName $ruleInP2pTcp -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName $ruleInP2pUdp -ErrorAction SilentlyContinue

if (-not $Remove) {
    New-NetFirewallRule -DisplayName $ruleInTcp -Direction Inbound -Action Allow -Protocol TCP -Program $exe -Profile Private -RemoteAddress LocalSubnet | Out-Null
    New-NetFirewallRule -DisplayName $ruleInUdp -Direction Inbound -Action Allow -Protocol UDP -Program $exe -Profile Private -RemoteAddress LocalSubnet | Out-Null
    New-NetFirewallRule -DisplayName $ruleInP2pTcp -Direction Inbound -Action Allow -Protocol TCP -Program $exe -Profile Public -RemoteAddress LocalSubnet | Out-Null
    New-NetFirewallRule -DisplayName $ruleInP2pUdp -Direction Inbound -Action Allow -Protocol UDP -Program $exe -Profile Public -RemoteAddress LocalSubnet | Out-Null
    Write-Host "已仅对 mi-hyperconnect.exe 添加专用网络/本地子网 TCP+UDP 入站放行规则，以及公用网络/本地子网（兼容 Wi-Fi 直连与手机个人热点）TCP+UDP 放行规则。" -ForegroundColor Green
} else {
    Write-Host "已移除 mi-hyperconnect.exe 防火墙规则。" -ForegroundColor Green
}
Read-Host "按回车键退出"
