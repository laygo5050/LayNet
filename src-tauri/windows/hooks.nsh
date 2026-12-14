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
  StrCpy $0 "$INSTDIR"
  System::Call 'Kernel32::SetEnvironmentVariable(t "LAYNET_INSTDIR", t r0)'
  nsExec::ExecToLog `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -Command "$$dir = [Environment]::GetEnvironmentVariable('LAYNET_INSTDIR'); if ([string]::IsNullOrWhiteSpace($$dir)) { exit 0 }; $$sep = [string][char]92; $$prefix = $$dir.TrimEnd($$sep) + $$sep; $$names = @('laynet','laynet-core'); $$deadline = (Get-Date).AddSeconds(5); do { $$found = $$false; $$procs = @(Get-Process -Name $$names -ErrorAction SilentlyContinue); foreach ($$p in $$procs) { $$path = $$null; try { $$path = $$p.Path } catch { $$path = $$null }; if ($$path -and $$path.StartsWith($$prefix, [StringComparison]::OrdinalIgnoreCase)) { $$found = $$true; Stop-Process -Id $$p.Id -Force -ErrorAction SilentlyContinue } }; if (-not $$found) { break }; Start-Sleep -Milliseconds 200 } while ((Get-Date) -lt $$deadline); foreach ($$name in @('laynet.exe','laynet-core.exe','wintun.dll')) { $$file = $$prefix + $$name; if (-not (Test-Path -LiteralPath $$file)) { continue }; $$until = (Get-Date).AddSeconds(5); while ((Get-Date) -lt $$until) { try { $$stream = [System.IO.File]::Open($$file, 'Open', 'ReadWrite', 'None'); $$stream.Dispose(); break } catch { Start-Sleep -Milliseconds 200 } } }; exit 0"`
  Pop $2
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
  ; 卸载删除登录提权计划任务；/UPDATE 模式下保留任务。
  ${If} $UpdateMode <> 1
    nsExec::ExecToLog '"$SYSDIR\schtasks.exe" /Delete /TN "LayNetService" /F'
    Pop $2
  ${EndIf}
  ; --release-proxy is a short-lived laynet.exe. Wait until it has released the file.
  !insertmacro LayNet_StopInstDirProcesses
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
!macroend
