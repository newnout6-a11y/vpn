; Microsoft Edge WebView2 runtime: the app's window needs it. Windows 11 has it; a clean Windows 10 or Windows
; Sandbox does not (sandbox lab, 14.11.2026). Found: nothing to do. Missing: Microsoft's Evergreen bootstrapper,
; installed with the app (resources\, pinned in resources/engines.toml), installs it. Run unelevated it installs
; for this user only and asks nothing (Microsoft's distribution docs; `/silent /install`, in this order: the reverse
; fails). It downloads the runtime, so offline it fails: then one calm line on the finish page says what to do and
; setup completes; the app offers the same install at its next start. An exit 0 that leaves the runtime unregistered
; gets one more run (lab live-12 L12-8), then its own calm line.
; Detection as Microsoft documents it for 64-bit Windows: `pv` under the machine key (the 32-bit view) or under the
; user key, anything but empty or 0.0.0.0. The keys and the program are defines so that xtask's test can point
; them at a throw-away key and a stand-in.

!ifndef WV2_MACHINE_ROOT
  !define WV2_MACHINE_ROOT HKLM
!endif
!ifndef WV2_MACHINE_KEY
  !define WV2_MACHINE_KEY "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
!endif
!ifndef WV2_USER_KEY
  !define WV2_USER_KEY "Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
!endif
!ifndef WV2_RUN
  !define WV2_RUN '"$INSTDIR\resources\MicrosoftEdgeWebview2Setup.exe" /silent /install'
!endif
; Bound setup even if the updater never exits. A timeout only drops our handle:
; the Microsoft updater may finish asynchronously; never kill or start a second copy.
!ifndef WV2_PROCESS_TIMEOUT_MS
  !define WV2_PROCESS_TIMEOUT_MS 180000
!endif
; Seconds to wait for the registration after a successful exit (see EnsureWebView2), and after its one retry.
!ifndef WV2_SETTLE_SECONDS
  !define WV2_SETTLE_SECONDS 120
!endif
!ifndef WV2_RETRY_SECONDS
  !define WV2_RETRY_SECONDS 60
!endif

Var WebView2Note ; "" or the finish page's extra line when the runtime could not be installed

; $R0 = the installed runtime's version, or "" when there is none.
Function WebView2Version
  ReadRegStr $R0 ${WV2_MACHINE_ROOT} "${WV2_MACHINE_KEY}" "pv"
  ${If} $R0 == "0.0.0.0"
    StrCpy $R0 ""
  ${EndIf}
  ${If} $R0 == ""
    ReadRegStr $R0 HKCU "${WV2_USER_KEY}" "pv"
    ${If} $R0 == "0.0.0.0"
      StrCpy $R0 ""
    ${EndIf}
  ${EndIf}
FunctionEnd

; Lab live-9 L9-9: on a clean Windows the bootstrapper takes ~95 s (it downloads the runtime), so it runs beside
; the rest of setup: StartWebView2 right after the files are in place, EnsureWebView2 at the end waits for it.
Var WebView2Process ; the running bootstrapper's process handle, "" when none runs
Var WebView2Exit    ; "" = not run (the runtime was there), "error" = could not be started
Var WebView2Started ; 1 once StartWebView2 ran

; Starts the bootstrapper when the runtime is missing and returns at once. CreateProcess, as ExecWait does: a
; program that asked for elevation would fail here, never prompt. Not nsExec: Edge Update leaves a process
; behind that would keep nsExec's output pipe open until its timeout.
Function StartWebView2
  StrCpy $WebView2Started 1
  StrCpy $WebView2Process ""
  StrCpy $WebView2Exit ""
  Call WebView2Version
  ${If} $R0 != ""
    DetailPrint "WebView2 runtime $R0 found"
    Return
  ${EndIf}
  DetailPrint "$(WebView2Installing)"
  Push $R3
  Push $R4
  Push $R5
  Push $R6
  StrCpy $R3 '${WV2_RUN}'
  ; STARTUPINFOW (cb filled in by &l4) and PROCESS_INFORMATION of this 32-bit installer. CREATE_NO_WINDOW
  ; (0x08000000): no console window if the program is a console one; the bootstrapper shows nothing anyway.
  System::Call '*(&l4,i,i,i,i,i,i,i,i,i,i,i,&i2,&i2,i,i,i,i) p .R4'
  System::Call '*(p,p,i,i) p .R5'
  System::Call 'kernel32::CreateProcessW(p 0, t R3, p 0, p 0, i 0, i 0x08000000, p 0, p 0, p R4, p R5) i .R6'
  ${If} $R6 == 0
    StrCpy $WebView2Exit "error"
  ${Else}
    System::Call '*$R5(p .R6, p .R3)'
    System::Call 'kernel32::CloseHandle(p R3)'
    StrCpy $WebView2Process $R6
  ${EndIf}
  System::Free $R4
  System::Free $R5
  Pop $R6
  Pop $R5
  Pop $R4
  Pop $R3
FunctionEnd

; Waits for the bootstrapper StartWebView2 started (started here when it was not) and leaves $R0 = the runtime's
; version ("" = still missing) and $R1 = the bootstrapper's exit code ("" = not run, "error" = could not be
; started/read, "timeout" = still running when our wait elapsed). Never aborts.
Function EnsureWebView2
  ${If} $WebView2Started != 1
    Call StartWebView2
  ${EndIf}
  StrCpy $WebView2Note ""
  StrCpy $R2 ${WV2_SETTLE_SECONDS}
  Call WaitWebView2
  ${If} $R1 == ""
    Return
  ${EndIf}
  ; Lab live-12 L12-8: an exit 0 and still nothing registered after the wait. The app's own offer, which runs the
  ; same program later, worked; one more run here costs about a minute and asks nothing.
  ${If} $R0 == ""
  ${AndIf} $R1 == 0
    DetailPrint "WebView2 runtime not registered after the bootstrapper: running it once more"
    Call StartWebView2
    StrCpy $R2 ${WV2_RETRY_SECONDS}
    Call WaitWebView2
    ; It ran fine once: not ready yet, whatever the second run says (no internet advice).
    StrCpy $WebView2Note "$\r$\n$\r$\n$(WebView2NotReady)"
  ${ElseIf} $R1 == "timeout"
    StrCpy $WebView2Note "$\r$\n$\r$\n$(WebView2NotReady)"
  ${Else}
    StrCpy $WebView2Note "$\r$\n$\r$\n$(WebView2Later)"
  ${EndIf}
  ${If} $R0 != ""
    DetailPrint "WebView2 runtime $R0 installed"
    StrCpy $WebView2Note ""
    Return
  ${EndIf}
  ; Microsoft documents no exit code but 0: the code goes to the log, the user gets what to do.
  DetailPrint "WebView2 runtime not installed (bootstrapper exit code $R1)"
FunctionEnd

; Waits for the bootstrapper StartWebView2 started, then (exit 0) up to $R2 seconds for its registration; leaves
; $R0 and $R1 as EnsureWebView2 describes them.
Function WaitWebView2
  StrCpy $R1 $WebView2Exit
  ${If} $WebView2Process != ""
    System::Call 'kernel32::WaitForSingleObject(p $WebView2Process, i ${WV2_PROCESS_TIMEOUT_MS}) i .R0'
    ${If} $R0 == 0 ; WAIT_OBJECT_0
      System::Call 'kernel32::GetExitCodeProcess(p $WebView2Process, *i .R1) i .R0'
      ${If} $R0 == 0
        StrCpy $R1 "error"
      ${EndIf}
    ${ElseIf} $R0 == 258 ; WAIT_TIMEOUT
      StrCpy $R1 "timeout"
    ${Else}
      StrCpy $R1 "error"
    ${EndIf}
    System::Call 'kernel32::CloseHandle(p $WebView2Process)'
    StrCpy $WebView2Process ""
  ${EndIf}
  Call WebView2Version
  ; The bootstrapper can exit 0 before the runtime is registered (WebView2Feedback #1349, still open in 2026):
  ; Microsoft's advice is to wait for the registry value.
  ${If} $R1 == 0
    ${DoWhile} $R0 == ""
      ${If} $R2 <= 0
        ${Break}
      ${EndIf}
      Sleep 1000
      IntOp $R2 $R2 - 1
      Call WebView2Version
    ${Loop}
  ${EndIf}
FunctionEnd
