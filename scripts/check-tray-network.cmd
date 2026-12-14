@echo off
setlocal
chcp 65001 >nul
echo 请在网页打不开时运行，先让 LayNet 保持后台。
echo 本工具会通过 LayNet 请求其内置测速网址，并在窗口中显示结果。
echo.
echo ===== 点托盘图标之前 =====
call :snapshot
echo.
echo 现在点一下 LayNet 托盘图标，再刷新刚才打不开的网页。
echo 回到这里按任意键，比较两次结果。
pause >nul
echo ===== 点托盘图标之后 =====
call :snapshot
echo.
echo 可以截图保留这两组结果。按任意键关闭。
pause >nul
exit /b 0

:snapshot
echo %date% %time%
powershell.exe -NoProfile -Command "$core = @(Get-Process -Name 'laynet-core','laynet-core-x86_64-pc-windows-msvc' -ErrorAction SilentlyContinue); if ($core) { 'Core PID: ' + ($core.Id -join ', ') } else { 'Core PID: not found' }; $proxy = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'; if ($proxy.ProxyEnable -ne 1) { 'Windows manual proxy: off' } elseif ($proxy.ProxyServer -eq '127.0.0.1:7890') { 'Windows manual proxy: LayNet' } else { 'Windows manual proxy: other' }; $tun = Get-NetAdapter -Name 'LayTun' -ErrorAction SilentlyContinue; if ($tun) { 'LayTun: ' + $tun.Status } else { 'LayTun: absent' }"
curl.exe -q --silent --show-error --noproxy "*" --max-time 3 --output NUL --write-out "Local API (9090, 401=running with secret): HTTP %%{http_code}\n" http://127.0.0.1:9090/version
curl.exe -q --silent --show-error --noproxy "" --proxy http://127.0.0.1:7890 --connect-timeout 4 --max-time 10 --output NUL --write-out "HTTPS via 7890: CONNECT %%{http_connect}, HTTP %%{http_code} (%%{time_total}s)\n" https://www.gstatic.com/generate_204
exit /b
