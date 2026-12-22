; Hooks of the NSIS template (windows/installer.nsi), set in tauri.conf.json.
;
; The template checks once whether something has the installed executable open,
; tries to end it, and gives up if it cannot. An in-app update (/UPDATE) runs
; that check while the app that started it has only just exited, and a Windows
; service or a scanner may still be reading the executable. The installer then
; stops with a message instead of updating. So an update first waits, at most
; 15 seconds, until nothing has the executable open. The template's own check
; runs afterwards either way.
Var ReleaseSession
Var ReleaseTries

!macro NSIS_HOOK_PREINSTALL
  ${If} $UpdateMode = 1
    StrCpy $ReleaseTries 0
    ${Do}
      !insertmacro RestartManager_StartSession $ReleaseSession
      ${If} $ReleaseSession == ""
        ${ExitDo}
      ${EndIf}
      !insertmacro RestartManager_RegisterFile $ReleaseSession "$INSTDIR\${MAINBINARYNAME}.exe"
      ${If} $0 = 0
        System::Call 'RSTRTMGR::RmGetList(p $ReleaseSession, *i .r1, *i .r2, p 0, *i .r3) i .r0'
      ${EndIf}
      !insertmacro RestartManager_EndSession $ReleaseSession
      ; ERROR_MORE_DATA: at least one process has it open.
      ${If} $0 <> 234
        ${ExitDo}
      ${EndIf}
      IntOp $ReleaseTries $ReleaseTries + 1
      Sleep 250
    ${LoopUntil} $ReleaseTries >= 60
  ${EndIf}
!macroend
