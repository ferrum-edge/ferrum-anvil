; Hooks of the NSIS template (windows/installer.nsi), set in tauri.conf.json.
;
; The template checks once whether something has the installed executable open,
; tries to end it, and gives up if it cannot. Then it writes the new
; executable, and stops at an Abort/Retry/Ignore message if it cannot. An
; in-app update (/UPDATE) gets there while the app that started it has only
; just exited: a Windows service or a scanner may still be reading the
; executable, or Windows may not have released it yet although no process is
; left. So an update waits twice, at most 15 seconds each time: here until no
; process has the executable open, and in ANVIL_COPY_MAIN_BINARY until the new
; one could be written. The template's own steps run afterwards either way.
Var ReleaseSession
Var ReleaseInUse
Var ReleaseTries

!macro NSIS_HOOK_PREINSTALL
  ${If} $UpdateMode = 1
  ${AndIf} ${FileExists} "$INSTDIR\${MAINBINARYNAME}.exe"
    StrCpy $ReleaseTries 0
    ${Do}
      StrCpy $ReleaseInUse 0
      !insertmacro RestartManager_StartSession $ReleaseSession
      ${If} $ReleaseSession != ""
        !insertmacro RestartManager_RegisterFile $ReleaseSession "$INSTDIR\${MAINBINARYNAME}.exe"
        ${If} $0 = 0
          System::Call 'RSTRTMGR::RmGetList(p $ReleaseSession, *i .r1, *i .r2, p 0, *i .r3) i .r0'
          ; ERROR_MORE_DATA: at least one process has it open.
          ${If} $0 = 234
            StrCpy $ReleaseInUse 1
          ${EndIf}
        ${EndIf}
        !insertmacro RestartManager_EndSession $ReleaseSession
      ${EndIf}
      ${If} $ReleaseInUse = 0
        ${ExitDo}
      ${EndIf}
      IntOp $ReleaseTries $ReleaseTries + 1
      Sleep 250
    ${LoopUntil} $ReleaseTries >= 60
  ${EndIf}
!macroend

; Writes the main executable; the template calls it in place of its own `File`.
; An update repeats the write itself while Windows refuses it. Testing the file
; first is not enough: the test can pass and the write still fail a moment
; later. With `SetOverwrite try` a refused write changes nothing and sets the
; error flag instead of asking the user. If it is still refused at the end, and
; in every other install, the plain `File` asks as the template does.
!macro ANVIL_COPY_MAIN_BINARY
  StrCpy $ReleaseInUse 1
  ${If} $UpdateMode = 1
    StrCpy $ReleaseTries 0
    SetOverwrite try
    ${Do}
      ClearErrors
      File "${MAINBINARYSRCPATH}"
      ${IfNot} ${Errors}
        StrCpy $ReleaseInUse 0
        ${ExitDo}
      ${EndIf}
      IntOp $ReleaseTries $ReleaseTries + 1
      Sleep 250
    ${LoopUntil} $ReleaseTries >= 60
    SetOverwrite on
    ClearErrors
  ${EndIf}
  ${If} $ReleaseInUse = 1
    File "${MAINBINARYSRCPATH}"
  ${EndIf}
!macroend

; Anvil 1.7.0 and earlier installed a commercial license file. Installing over
; one of them replaces only the files this version ships, and the uninstaller
; removes only those, so the old terms would stay beside the Apache license.
!macro NSIS_HOOK_POSTINSTALL
  Delete "$INSTDIR\licenses\LICENSE-COMMERCIAL.md"
!macroend
