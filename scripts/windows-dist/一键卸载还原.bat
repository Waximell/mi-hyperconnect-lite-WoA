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
if errorlevel 1 (
    echo 警告：防火墙规则移除未完成或已取消，可稍后以管理员身份运行 scripts\config-firewall.ps1 -Remove。
) else (
    echo 防火墙规则已移除。
)
:after_firewall_remove
echo.
echo 卸载还原流程已结束，请确认上方无警告提示。
pause
