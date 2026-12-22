; Ashwire Endpoint Agent — Windows Installer (NSIS)
; Produces a standalone zero-dependency AshwireAgentSetup.exe that installs
; the native System Tray client without requiring Admin UAC or any runtime DLLs.

Unicode true
!include "MUI2.nsh"

Name "Ashwire Agent"
!ifndef OUTFILE
  !define OUTFILE "AshwireAgentSetup.exe"
!endif
!ifndef AGENT_EXE
  !define AGENT_EXE "ashwire-agent.exe"
!endif
!ifndef AGENT_ICO
  !define AGENT_ICO "ashwire_agent.ico"
!endif

OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\Ashwire Agent"
InstallDirRegKey HKCU "Software\Ashwire\Agent" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma

!define MUI_ICON "${AGENT_ICO}"
!define MUI_UNICON "${AGENT_ICO}"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\ashwire-agent.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch Ashwire Agent now"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Section "Ashwire Endpoint Agent" SecMain
    SectionIn RO
    SetOutPath "$INSTDIR"

    ; Stop any running older instance cleanly before upgrading
    nsExec::ExecToLog 'taskkill /IM ashwire-agent.exe /F'
    Sleep 400

    File "/oname=ashwire-agent.exe" "${AGENT_EXE}"
    File "/oname=ashwire_agent.ico" "${AGENT_ICO}"

    WriteUninstaller "$INSTDIR\Uninstall.exe"

    ; Start Menu shortcuts
    CreateDirectory "$SMPROGRAMS\Ashwire Agent"
    CreateShortcut "$SMPROGRAMS\Ashwire Agent\Ashwire Agent.lnk" "$INSTDIR\ashwire-agent.exe" "" "$INSTDIR\ashwire_agent.ico"
    CreateShortcut "$SMPROGRAMS\Ashwire Agent\Uninstall Ashwire Agent.lnk" "$INSTDIR\Uninstall.exe"

    ; Add/Remove Programs metadata (per-user HKCU)
    WriteRegStr HKCU "Software\Ashwire\Agent" "InstallDir" "$INSTDIR"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AshwireAgent" "DisplayName" "Ashwire Endpoint Agent"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AshwireAgent" "DisplayVersion" "1.0.0"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AshwireAgent" "Publisher" "Ashwire Security"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AshwireAgent" "DisplayIcon" "$INSTDIR\ashwire_agent.ico"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AshwireAgent" "UninstallString" '"$INSTDIR\Uninstall.exe"'
    WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AshwireAgent" "NoModify" 1
    WriteRegDWORD HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AshwireAgent" "NoRepair" 1
SectionEnd

Section "Uninstall"
    nsExec::ExecToLog 'taskkill /IM ashwire-agent.exe /F'
    Sleep 400

    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "AshwireAgent"
    DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\AshwireAgent"
    DeleteRegKey HKCU "Software\Ashwire\Agent"

    Delete "$SMPROGRAMS\Ashwire Agent\Ashwire Agent.lnk"
    Delete "$SMPROGRAMS\Ashwire Agent\Uninstall Ashwire Agent.lnk"
    RMDir "$SMPROGRAMS\Ashwire Agent"

    Delete "$INSTDIR\ashwire-agent.exe"
    Delete "$INSTDIR\ashwire_agent.ico"
    Delete "$INSTDIR\Uninstall.exe"
    RMDir "$INSTDIR"
SectionEnd
