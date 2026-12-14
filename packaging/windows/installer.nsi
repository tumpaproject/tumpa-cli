; Compile from the staging directory with makensis -NOCD.
Target amd64-unicode
Unicode true
RequestExecutionLevel user
AllowSkipFiles off
SetCompressor /SOLID lzma
!include "MUI2.nsh"
!include "Sections.nsh"
!include "WordFunc.nsh"

!define APPKEY "Software\Tumpa\CLI"
!define ARP "Software\Microsoft\Windows\CurrentVersion\Uninstall\TumpaCLI"
Name "Tumpa CLI"
BrandingText "Tumpa CLI v${VERSION}  |  The Tumpa Project"
OutFile "Tumpa-CLI-${VERSION}-x64-Setup.exe"
InstallDir "$LOCALAPPDATA\Programs\Tumpa"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "Tumpa CLI"
VIAddVersionKey "FileDescription" "Tumpa CLI Setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Tumpa CLI contributors"
!ifndef TEST_BUILD
  !uninstfinalize 'python3 "${SIGN_SCRIPT}" "%1"' = 0
!endif

Var WelcomeText
Var RuntimeHint
!define STOP_AGENT "If you started the agent in a terminal, press Ctrl+C in that window.$\r$\n$\r$\nIf it starts at sign-in, open Task Scheduler > Task Scheduler Library. Right-click your running Tumpa CLI Agent task and choose End."
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TEXT "$WelcomeText"
!define MUI_FINISHPAGE_TEXT_LARGE
!define MUI_FINISHPAGE_TEXT "Tumpa CLI and windows.md are in:$\r$\n$INSTDIR$\r$\n$\r$\n$RuntimeHint"
!define MUI_FINISHPAGE_LINK "Download Microsoft Visual C++ (x64)"
!define MUI_FINISHPAGE_LINK_LOCATION "https://aka.ms/vc14/vc_redist.x64.exe"
!define MUI_FINISHPAGE_SHOWREADME "$INSTDIR\windows.md"
!define MUI_FINISHPAGE_SHOWREADME_TEXT "Open the Git and WSL guide in Notepad"
!define MUI_FINISHPAGE_SHOWREADME_NOTCHECKED
!define MUI_FINISHPAGE_SHOWREADME_FUNCTION OpenWindowsGuide
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "LICENSE"
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Function OpenWindowsGuide
  ExecShell "open" "$SYSDIR\notepad.exe" '"$INSTDIR\windows.md"'
FunctionEnd

!macro Fail message
  MessageBox MB_ICONSTOP|MB_OK "${message}" /SD IDOK
  SetErrorLevel 1
  Abort
!macroend

!macro Configure mode args
  InitPluginsDir
  File /oname=$PLUGINSDIR\configure.ps1 "${CONFIG_SCRIPT}"
  !if "${mode}" == "Check"
    checkFiles:
  !endif
  nsExec::ExecToLog '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "$PLUGINSDIR\configure.ps1" ${mode} ${args}'
  Pop $0
  !if "${mode}" == "Check"
    ${If} $0 == 32
      MessageBox MB_ICONEXCLAMATION|MB_RETRYCANCEL "Close any running Tumpa programs, then click Retry.$\r$\n$\r$\n${STOP_AGENT}" /SD IDCANCEL IDRETRY checkFiles
      SetErrorLevel 1
      Abort
    ${EndIf}
  !endif
  ${If} $0 != 0
    !insertmacro Fail "Could not ${mode} Tumpa CLI. See Details for the error."
  ${EndIf}
!macroend

Section "Tumpa CLI (required)" Core
  SectionIn RO
  !insertmacro Configure Check ""
  SetOutPath "$INSTDIR"
  File "tcli.exe"
  File "tclig.exe"
  File "tumpa-pinentry.exe"
  File "tumpa-wsl"
  File "windows.md"
  File "LICENSE"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKCU "${ARP}" "DisplayName" "Tumpa CLI"
  WriteRegStr HKCU "${ARP}" "Publisher" "Tumpa Project"
  WriteRegStr HKCU "${ARP}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${ARP}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${ARP}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKCU "${ARP}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKCU "${ARP}" "NoModify" 1
  WriteRegDWORD HKCU "${ARP}" "NoRepair" 1
SectionEnd

Section "Add to my PATH" PathOption
SectionEnd
Section /o "Start the SSH agent at sign-in" AgentOption
SectionEnd

Section -Settings
  SectionGetFlags ${PathOption} $1
  IntOp $1 $1 & ${SF_SELECTED}
  SectionGetFlags ${AgentOption} $2
  IntOp $2 $2 & ${SF_SELECTED}
  !insertmacro Configure Configure "$1 $2"
  SendMessage ${HWND_BROADCAST} ${WM_SETTINGCHANGE} 0 "STR:Environment" /TIMEOUT=3000
  WriteRegDWORD HKCU "${APPKEY}" "PathSelected" $1
  WriteRegDWORD HKCU "${APPKEY}" "AgentSelected" $2
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${Core} "Install tcli, tclig, the PIN dialog and WSL wrapper for your account."
  !insertmacro MUI_DESCRIPTION_TEXT ${PathOption} "Use tcli and tclig from new terminals."
  !insertmacro MUI_DESCRIPTION_TEXT ${AgentOption} "Run tcli agent --ssh at interactive sign-in, with your user permissions."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Function .onInit
  StrCpy $INSTDIR "$LOCALAPPDATA\Programs\Tumpa"
  ; This native x64 installer sees the 64-bit Windows system directory.
  ${If} ${FileExists} "$SYSDIR\vcruntime140.dll"
    StrCpy $RuntimeHint "Open a new terminal to use tcli and tclig."
  ${Else}
    StrCpy $RuntimeHint "Before using Tumpa, click the Microsoft link below and run vc_redist.x64.exe to install the required runtime."
  ${EndIf}
  StrCpy $WelcomeText "Install Tumpa CLI for your Windows account in:$\r$\n$INSTDIR$\r$\n$\r$\nClick Next to continue."
  ReadRegStr $0 HKCU "${ARP}" "DisplayVersion"
  ${If} $0 != ""
    StrCpy $WelcomeText "Close any running Tumpa programs before continuing.$\r$\n$\r$\n${STOP_AGENT}"
    ${VersionCompare} $0 "${VERSION}" $1
    ${If} $1 == 1
      !insertmacro Fail "A newer version of Tumpa CLI is installed."
    ${EndIf}
    ReadRegDWORD $0 HKCU "${APPKEY}" "PathSelected"
    ${If} $0 == "0"
      !insertmacro UnselectSection ${PathOption}
    ${EndIf}
    ReadRegDWORD $0 HKCU "${APPKEY}" "AgentSelected"
    ${If} $0 == "1"
      !insertmacro SelectSection ${AgentOption}
    ${EndIf}
  ${ElseIf} ${FileExists} "$INSTDIR\*.*"
    !insertmacro Fail "Move the existing Tumpa directory in LocalAppData\Programs before installing."
  ${EndIf}
FunctionEnd

Section "Uninstall"
  StrCpy $INSTDIR "$LOCALAPPDATA\Programs\Tumpa"
  ReadRegStr $0 HKCU "${ARP}" "InstallLocation"
  ${If} $0 != $INSTDIR
    !insertmacro Fail "No matching Tumpa CLI installation was found for this account."
  ${EndIf}
  !insertmacro Configure Check ""
  !insertmacro Configure Remove ""
  SendMessage ${HWND_BROADCAST} ${WM_SETTINGCHANGE} 0 "STR:Environment" /TIMEOUT=3000
  ClearErrors
  Delete "$INSTDIR\tcli.exe"
  Delete "$INSTDIR\tclig.exe"
  Delete "$INSTDIR\tumpa-pinentry.exe"
  Delete "$INSTDIR\tumpa-wsl"
  Delete "$INSTDIR\windows.md"
  Delete "$INSTDIR\LICENSE"
  ${If} ${Errors}
    !insertmacro Fail "Some Tumpa files could not be removed. Close any running Tumpa programs and retry."
  ${EndIf}
  ; Keep the registered uninstaller available for retries until the payload is gone.
  Delete "$INSTDIR\uninstall.exe"
  ${If} ${Errors}
    !insertmacro Fail "Could not remove uninstall.exe. Close any other uninstallers and retry."
  ${EndIf}
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "${ARP}"
  DeleteRegKey HKCU "${APPKEY}"
SectionEnd
