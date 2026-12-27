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
    try {
        $proc = Start-Process powershell -Verb RunAs -Wait -PassThru -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" $arg"
        exit $proc.ExitCode
    } catch {
        Write-Host "已取消管理员授权或提权失败：$($_.Exception.Message)" -ForegroundColor Red
        exit 1
    }
}

if (-not $Remove -and -not (Test-Path $exe)) {
    throw "未找到 $exe"
}

foreach ($r in @($ruleInTcp, $ruleInUdp, $ruleInP2pTcp, $ruleInP2pUdp)) {
    Get-NetFirewallRule -DisplayName $r -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop
}

if (-not $Remove) {
    New-NetFirewallRule -DisplayName $ruleInTcp -Direction Inbound -Action Allow -Protocol TCP -Program $exe -Profile Domain,Private,Public -RemoteAddress LocalSubnet | Out-Null
    New-NetFirewallRule -DisplayName $ruleInUdp -Direction Inbound -Action Allow -Protocol UDP -Program $exe -Profile Domain,Private,Public -RemoteAddress LocalSubnet | Out-Null
    $blocks = Get-NetFirewallApplicationFilter -Program $exe -ErrorAction SilentlyContinue |
        Get-NetFirewallRule -ErrorAction SilentlyContinue |
        Where-Object {
            $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' -and $_.Action -eq 'Block' -and (
                ($pf = $_ | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue) -and
                ($pf.Protocol -in @('TCP', 'UDP', 'Any'))
            )
        }
    if ($blocks) {
        $names = ($blocks | Select-Object -ExpandProperty DisplayName -Unique) -join ', '
        Write-Host "警告：已写入放行规则，但检测到更高优先级的入站阻止规则（$names），请在高级安全防火墙中禁用或删除对应阻止规则。" -ForegroundColor Red
        Read-Host "按回车键退出"
        exit 2
    }
    Write-Host "已为 mi-hyperconnect.exe 添加本地子网 TCP+UDP 入站放行规则（覆盖域/专用/公用网络，兼容局域网、Wi-Fi 直连与手机个人热点）。" -ForegroundColor Green
} else {
    Write-Host "已移除 mi-hyperconnect.exe 防火墙规则。" -ForegroundColor Green
}
Read-Host "按回车键退出"
