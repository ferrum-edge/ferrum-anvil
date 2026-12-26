; Hooks of the NSIS template (windows/installer.nsi), set in tauri.conf.json.
;
; The template checks once whether something has the installed executable open,
; tries to end it, and gives up if it cannot. Then it writes the new
; executable, and stops at an Abort/Retry/Ignore message if it cannot open the
; file. An in-app update (/UPDATE) gets there while the app that started it has
; only just exited: a Windows service or a scanner may still be reading the
; executable, or Windows may not have released it yet although no process is
; left. So an update first waits, at most 15 seconds, until no process has the
; executable open and it can be opened for writing, as the template will do.
; The template's own steps run afterwards either way.
Var ReleaseSession
Var ReleaseFile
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
        ; Mode "a" opens an existing file for writing and changes nothing in it.
        ClearErrors
        FileOpen $ReleaseFile "$INSTDIR\${MAINBINARYNAME}.exe" a
        ${If} ${Errors}
          StrCpy $ReleaseInUse 1
        ${Else}
          FileClose $ReleaseFile
        ${EndIf}
      ${EndIf}
      ${If} $ReleaseInUse = 0
        ${ExitDo}
      ${EndIf}
      IntOp $ReleaseTries $ReleaseTries + 1
      Sleep 250
    ${LoopUntil} $ReleaseTries >= 60
  ${EndIf}
!macroend
