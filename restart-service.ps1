# 一键更新并重启 RemoteConsoleMcp 服务（自动提权为管理员）
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Start-Process powershell -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    exit
}

$ErrorActionPreference = "Stop"
$src = "I:\mcp\remote-console-mcp\target_new\release\remote-console-mcp.exe"
$dst = "I:\mcp\remote-console-mcp\target\release\remote-console-mcp.exe"

Write-Host "[1/4] 停止 RemoteConsoleMcp 服务..."
Stop-Service -Name "RemoteConsoleMcp" -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1

Write-Host "[2/4] 清理残留 remote-console-mcp 进程..."
Get-Process -Name "remote-console-mcp*" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500

Write-Host "[3/4] 覆盖新版可执行文件..."
Copy-Item -Path $src -Destination $dst -Force

Write-Host "[4/4] 启动 RemoteConsoleMcp 服务..."
Start-Service -Name "RemoteConsoleMcp"
Get-Service -Name "RemoteConsoleMcp" | Format-Table Name, Status, StartType

Write-Host "完成！后续编译到 target_new\release\remote-console-mcp.exe 后服务将自动热重启。"
Pause
