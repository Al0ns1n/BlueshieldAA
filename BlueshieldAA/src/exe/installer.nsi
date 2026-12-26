; Instalador de BlueShieldAA (NSIS, Unicode)
Unicode true
SetCompressor /SOLID lzma
SetCompressorDictSize 32
ManifestDPIAware true
!include "MUI2.nsh"
!include "x64.nsh"

Name "BlueShieldAA ${VERSION}"
OutFile "${OUT}"
InstallDir "$PROGRAMFILES64\BlueShieldAA"
RequestExecutionLevel admin
BrandingText "BlueShieldAA ${VERSION}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=3082 "ProductName" "BlueShieldAA"
VIAddVersionKey /LANG=3082 "FileDescription" "Instalador de BlueShieldAA"
VIAddVersionKey /LANG=3082 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=3082 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=3082 "CompanyName" "BlueShieldAA"
VIAddVersionKey /LANG=3082 "LegalCopyright" "BlueShieldAA"

!define MUI_ICON "${ICON}"
!define MUI_UNICON "${ICON}"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\BlueShieldAA.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Abrir BlueShieldAA"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "Spanish"

!define UNINST "Software\Microsoft\Windows\CurrentVersion\Uninstall\BlueShieldAA"

; Las tareas programadas son archivos: solo se llama a schtasks (lento) si la tarea existe.
; Sysnative = la carpeta System32 de verdad vista desde un instalador de 32 bits.
!define TAREAS "$WINDIR\Sysnative\Tasks\BlueShieldAA"
!macro QuitarTarea NOMBRE
  ${If} ${FileExists} "${TAREAS}\${NOMBRE}"
    nsExec::Exec '"$SYSDIR\schtasks.exe" /Delete /TN "\BlueShieldAA\${NOMBRE}" /F'
  ${EndIf}
!macroend

!macro ArrancarGuardian
  ${If} $2 == 1
    nsExec::Exec '"$SYSDIR\schtasks.exe" /Run /TN "\BlueShieldAA\Guardian"'
  ${EndIf}
!macroend

Function CerrarApp
  StrCpy $1 0
  bucle:
    FindWindow $0 "webview" "BlueShieldAA"
    StrCmp $0 0 fin
    SendMessage $0 0x0010 0 0 /TIMEOUT=2000
    Sleep 500
    IntOp $1 $1 + 1
    IntCmp $1 20 0 bucle 0
    MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "BlueShieldAA sigue abierto (puede que esté terminando una tarea). Ciérralo y pulsa Reintentar." IDRETRY bucle
    Abort
  fin:
FunctionEnd

Function un.CerrarApp
  StrCpy $1 0
  bucle:
    FindWindow $0 "webview" "BlueShieldAA"
    StrCmp $0 0 fin
    SendMessage $0 0x0010 0 0 /TIMEOUT=2000
    Sleep 500
    IntOp $1 $1 + 1
    IntCmp $1 20 0 bucle 0
    MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "BlueShieldAA sigue abierto. Ciérralo y pulsa Reintentar." IDRETRY bucle
    Abort
  fin:
FunctionEnd

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "BlueShieldAA necesita Windows 10 u 11 de 64 bits."
    Abort
  ${EndIf}
  SetRegView 64
FunctionEnd

Section "BlueShieldAA" SecMain
  SetShellVarContext all
  ; Si BlueShieldAA está abierto se le pide que se cierre (mensaje normal de Windows)
  Call CerrarApp
  ; Quita las tareas programadas conocidas de la 3.x (la 4.x no las usa). Solo este equipo.
  !insertmacro QuitarTarea "Senuelos"
  !insertmacro QuitarTarea "Vigilancia"
  !insertmacro QuitarTarea "Ventana"
  !insertmacro QuitarTarea "Ordenes"
  !insertmacro QuitarTarea "Sincronizar"
  !insertmacro QuitarTarea "Agente"
  !insertmacro QuitarTarea "Nocturna"

  ; El guardián anti-ransomware (si está activado) se para para poder sustituir el programa
  StrCpy $2 0
  ${If} ${FileExists} "${TAREAS}\Guardian"
    StrCpy $2 1
    nsExec::Exec '"$SYSDIR\schtasks.exe" /End /TN "\BlueShieldAA\Guardian"'
  ${EndIf}

  ; Se espera justo lo necesario a que Windows suelte el programa anterior. Se aparta en vez de
  ; borrarlo: si algo fallara al copiar, se vuelve a poner y no queda una instalación a medias.
  StrCpy $1 0
  Delete "$INSTDIR\BlueShieldAA.antes"
  ${If} ${FileExists} "$INSTDIR\BlueShieldAA.exe"
    soltar:
      ClearErrors
      Rename "$INSTDIR\BlueShieldAA.exe" "$INSTDIR\BlueShieldAA.antes"
      IfErrors 0 suelto
      Sleep 150
      IntOp $1 $1 + 1
      IntCmp $1 80 0 soltar 0
      MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "Windows todavía está usando BlueShieldAA.exe. Espera unos segundos y pulsa Reintentar." /SD IDCANCEL IDRETRY otra
      !insertmacro ArrancarGuardian
      SetErrorLevel 2
      Abort "No se ha podido sustituir el programa. No se ha cambiado nada."
    otra:
      StrCpy $1 0
      Goto soltar
    suelto:
  ${EndIf}

  SetOutPath "$INSTDIR"
  ClearErrors
  File "/oname=BlueShieldAA.exe" "${EXE}"
  File "/oname=WebView2Loader.dll" "${DLL}"
  File "/oname=reglas-analisis.json" "${RULES}"
  File "/oname=sandbox-monitor.ps1" "${MONITOR}"
  File "/oname=sandbox-arranque.cmd" "${SBSTART}"
  File "/oname=desbloquear.cmd" "${UNLOCK}"
  WriteUninstaller "$INSTDIR\Desinstalar.exe"
  ${If} ${Errors}
    ${If} ${FileExists} "$INSTDIR\BlueShieldAA.antes"
      Delete "$INSTDIR\BlueShieldAA.exe"
      Rename "$INSTDIR\BlueShieldAA.antes" "$INSTDIR\BlueShieldAA.exe"
    ${EndIf}
    !insertmacro ArrancarGuardian
    SetErrorLevel 2
    MessageBox MB_OK|MB_ICONSTOP "No se han podido copiar todos los archivos (¿disco lleno o un antivirus?). Se ha dejado la versión que había." /SD IDOK
    Abort "La instalación no ha terminado."
  ${EndIf}
  ; en cuanto se puede borrar el anterior es que ya ha terminado (el guardián nuevo no arranca si no)
  StrCpy $1 0
  viejo:
    ClearErrors
    Delete "$INSTDIR\BlueShieldAA.antes"
    IfErrors 0 limpio
    Sleep 150
    IntOp $1 $1 + 1
    IntCmp $1 40 limpio viejo limpio
  limpio:

  CreateShortcut "$SMPROGRAMS\BlueShieldAA.lnk" "$INSTDIR\BlueShieldAA.exe"
  CreateShortcut "$DESKTOP\BlueShieldAA.lnk" "$INSTDIR\BlueShieldAA.exe"

  WriteRegStr HKLM "${UNINST}" "DisplayName" "BlueShieldAA"
  WriteRegStr HKLM "${UNINST}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINST}" "Publisher" "BlueShieldAA"
  WriteRegStr HKLM "${UNINST}" "DisplayIcon" "$INSTDIR\BlueShieldAA.exe"
  WriteRegStr HKLM "${UNINST}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST}" "UninstallString" '"$INSTDIR\Desinstalar.exe"'
  WriteRegStr HKLM "${UNINST}" "QuietUninstallString" '"$INSTDIR\Desinstalar.exe" /S'
  WriteRegDWORD HKLM "${UNINST}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST}" "NoRepair" 1
  SectionGetSize ${SecMain} $0
  WriteRegDWORD HKLM "${UNINST}" "EstimatedSize" $0
  ; Si el guardián estaba activado vuelve a arrancar con la versión nueva (si no existe, no hace nada)
  !insertmacro ArrancarGuardian
SectionEnd

Section "Uninstall"
  SetShellVarContext all
  SetRegView 64
  Call un.CerrarApp
  ; Anti-ransomware: quita la tarea del guardián, la contención (si la hubiera) y los documentos trampa
  ExecWait '"$INSTDIR\BlueShieldAA.exe" --desinstalar'
  Delete "$INSTDIR\BlueShieldAA.exe"
  Delete "$INSTDIR\WebView2Loader.dll"
  Delete "$INSTDIR\reglas-analisis.json"
  Delete "$INSTDIR\sandbox-monitor.ps1"
  Delete "$INSTDIR\sandbox-arranque.cmd"
  Delete "$INSTDIR\desbloquear.cmd"
  Delete "$INSTDIR\Desinstalar.exe"
  Delete "$INSTDIR\BlueShieldAA.antes"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\BlueShieldAA.lnk"
  Delete "$DESKTOP\BlueShieldAA.lnk"
  DeleteRegKey HKLM "${UNINST}"
  ; Los datos (C:\ProgramData\BlueShieldAA) se conservan: historial, cuarentena e informes.
SectionEnd
