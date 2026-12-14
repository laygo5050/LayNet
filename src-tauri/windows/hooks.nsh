; LayNet NSIS hooks.
;
; Tauri CLI 2.12.6 template order, confirmed in the generated installer after build:
;   Section Install:
;     NSIS_HOOK_PREINSTALL
;     CheckIfAppIsRunning "$INSTDIR\laynet.exe"   ; Restart Manager, main exe only
;     copy files
;     NSIS_HOOK_POSTINSTALL
;   Section Uninstall:
;     NSIS_HOOK_PREUNINSTALL
;     CheckIfAppIsRunning "$INSTDIR\laynet.exe"
;     delete files
;
; PREINSTALL therefore runs first and must stop laynet-core.exe before the built-in
; check. That check only registers laynet.exe, so an orphaned core keeps the file locked.
; Processes are filtered by full path under $INSTDIR. No global taskkill by image name.
;
; Known limit: if the installer is elevated as a different Windows account than the
; logged-in user, HKCU is not that user's hive and --release-proxy cannot reset their
; proxy. The next launch of LayNet still runs cold_start_cleanup as the logged-in user.
; Hooks use nsExec only. Silent (/S) and passive installs do not show an extra dialog.

!macro LayNet_StopInstDirProcesses
  DetailPrint "Stopping LayNet processes under $INSTDIR"
  System::Call 'Kernel32::SetEnvironmentVariable(t "LAYNET_INSTDIR", t "$INSTDIR")'
  StrCpy $0 "$TEMP\laynet-stop-instdir.ps1"
  FileOpen $1 "$0" w
  FileWrite $1 "$$dir = [Environment]::GetEnvironmentVariable('LAYNET_INSTDIR')$\r$\n"
  FileWrite $1 "if ([string]::IsNullOrWhiteSpace($$dir)) { exit 0 }$\r$\n"
  FileWrite $1 "$$prefix = $$dir.TrimEnd('\') + '\'$\r$\n"
  FileWrite $1 "$$names = @('laynet','laynet-core')$\r$\n"
  FileWrite $1 "$$deadline = (Get-Date).AddSeconds(5)$\r$\n"
  FileWrite $1 "do {$\r$\n"
  FileWrite $1 "  $$found = $$false$\r$\n"
  FileWrite $1 "  $$procs = @(Get-Process -Name $$names -ErrorAction SilentlyContinue)$\r$\n"
  FileWrite $1 "  foreach ($$p in $$procs) {$\r$\n"
  FileWrite $1 "    $$path = $$null$\r$\n"
  FileWrite $1 "    try { $$path = $$p.Path } catch { $$path = $$null }$\r$\n"
  FileWrite $1 "    if ($$path -and $$path.StartsWith($$prefix, [StringComparison]::OrdinalIgnoreCase)) {$\r$\n"
  FileWrite $1 "      $$found = $$true$\r$\n"
  FileWrite $1 "      Stop-Process -Id $$p.Id -Force -ErrorAction SilentlyContinue$\r$\n"
  FileWrite $1 "    }$\r$\n"
  FileWrite $1 "  }$\r$\n"
  FileWrite $1 "  if (-not $$found) { break }$\r$\n"
  FileWrite $1 "  Start-Sleep -Milliseconds 200$\r$\n"
  FileWrite $1 "} while ((Get-Date) -lt $$deadline)$\r$\n"
  FileWrite $1 "foreach ($$name in @('laynet.exe','laynet-core.exe','wintun.dll')) {$\r$\n"
  FileWrite $1 "  $$file = $$prefix + $$name$\r$\n"
  FileWrite $1 "  if (-not (Test-Path -LiteralPath $$file)) { continue }$\r$\n"
  FileWrite $1 "  $$until = (Get-Date).AddSeconds(5)$\r$\n"
  FileWrite $1 "  while ((Get-Date) -lt $$until) {$\r$\n"
  FileWrite $1 "    try {$\r$\n"
  FileWrite $1 "      $$stream = [System.IO.File]::Open($$file, 'Open', 'ReadWrite', 'None')$\r$\n"
  FileWrite $1 "      $$stream.Dispose()$\r$\n"
  FileWrite $1 "      break$\r$\n"
  FileWrite $1 "    } catch {$\r$\n"
  FileWrite $1 "      Start-Sleep -Milliseconds 200$\r$\n"
  FileWrite $1 "    }$\r$\n"
  FileWrite $1 "  }$\r$\n"
  FileWrite $1 "}$\r$\n"
  FileWrite $1 "exit 0$\r$\n"
  FileClose $1
  nsExec::ExecToLog 'powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "$0"'
  Pop $2
  Delete "$0"
!macroend

!macro LayNet_ReleaseInstalledProxy
  ${If} ${FileExists} "$INSTDIR\laynet.exe"
    nsExec::ExecToLog '"$INSTDIR\laynet.exe" --release-proxy'
    Pop $2
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREINSTALL
  ; Old laynet.exe may not understand --release-proxy. Stop processes only.
  !insertmacro LayNet_StopInstDirProcesses
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; Files on disk are the new build, which implements --release-proxy.
  !insertmacro LayNet_ReleaseInstalledProxy
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro LayNet_StopInstDirProcesses
  !insertmacro LayNet_ReleaseInstalledProxy
  ; 卸载删除登录提权计划任务。升级安装不走这个宏，任务保留。
  nsExec::ExecToLog 'schtasks.exe /Delete /TN "LayNetService" /F'
  Pop $2
  ; --release-proxy is a short-lived laynet.exe. Wait until it has released the file.
  !insertmacro LayNet_StopInstDirProcesses
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
!macroend
