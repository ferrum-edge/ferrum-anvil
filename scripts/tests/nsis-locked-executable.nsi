; Test of ANVIL_COPY_MAIN_BINARY (apps/desktop/src-tauri/windows/installer-hooks.nsh),
; compiled and run on Windows by .github/workflows/updater-e2e.yml: an in-app
; update must write the executable once whatever holds it lets go. Run it with
; /S, so that a refused plain `File` skips the file instead of asking.
Unicode true
RequestExecutionLevel user
Name "locked executable test"
OutFile "${OUTFILE}"
!include LogicLib.nsh
; The template sets it from /UPDATE.
Var UpdateMode
!include "..\..\apps\desktop\src-tauri\windows\installer-hooks.nsh"

Section
  StrCpy $UpdateMode 1
  SetOutPath $INSTDIR
  !insertmacro ANVIL_COPY_MAIN_BINARY
SectionEnd
