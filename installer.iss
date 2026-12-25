; Установщик "Лёгкий диспетчер задач" (Inno Setup 6.3 или новее)
; Сборка: сначала  cargo build --release,  затем откройте этот файл в Inno Setup и нажмите Compile
; (или просто запустите build_installer.bat).

#define AppName "Лёгкий диспетчер задач"
#define AppVersion "0.3.0"
#define AppExe "lite_taskmgr.exe"

[Setup]
AppId={{6F3A9C2E-7B41-4D58-9E0A-2C5B8D1F4A73}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=LiteTaskMgr
DefaultDirName={autopf}\LiteTaskMgr
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
OutputDir=installer_output
OutputBaseFilename=LiteTaskMgr_Setup_{#AppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
; права администратора нужны для замены диспетчера Windows и установки в Program Files
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
russian.TaskReplace=Заменить стандартный «Диспетчер задач» Windows этой программой (Ctrl+Shift+Esc)
russian.TaskReplaceGroup=Интеграция с Windows:
russian.TaskAutostart=Запускать вместе с Windows
russian.RunApp=Запустить «{#AppName}»
russian.DeleteData=Удалить также настройки, чёрный список и базу хэшей?
english.TaskReplace=Replace the standard Windows Task Manager with this program (Ctrl+Shift+Esc)
english.TaskReplaceGroup=Windows integration:
english.TaskAutostart=Start with Windows
english.RunApp=Run {#AppName}
english.DeleteData=Also delete settings, blacklist and hash database?

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "autostart"; Description: "{cm:TaskAutostart}"; GroupDescription: "{cm:TaskReplaceGroup}"; Flags: unchecked
Name: "replacetm"; Description: "{cm:TaskReplace}"; GroupDescription: "{cm:TaskReplaceGroup}"; Flags: unchecked

[Files]
Source: "target\release\{#AppExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Registry]
; Замена диспетчера: Windows запускает нашу программу вместо taskmgr.exe
Root: HKLM; Subkey: "SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe"; ValueType: string; ValueName: "Debugger"; ValueData: """{app}\{#AppExe}"""; Tasks: replacetm; Flags: uninsdeletevalue uninsdeletekeyifempty
; Автозапуск
Root: HKLM; Subkey: "SOFTWARE\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "LiteTaskMgr"; ValueData: """{app}\{#AppExe}"""; Tasks: autostart; Flags: uninsdeletevalue

[Run]
Filename: "{app}\{#AppExe}"; Description: "{cm:RunApp}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/im {#AppExe} /f"; Flags: runhidden; RunOnceId: "KillLiteTaskMgr"

[Code]
const
  IfeoKey = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe';

procedure CurrentUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Dbg: String;
begin
  if CurUninstallStep = usUninstall then
  begin
    { Возвращаем стандартный диспетчер, даже если замену включили из настроек самой программы }
    if RegQueryStringValue(HKLM, IfeoKey, 'Debugger', Dbg) then
    begin
      if Pos(Lowercase(ExpandConstant('{app}')), Lowercase(Dbg)) > 0 then
      begin
        RegDeleteValue(HKLM, IfeoKey, 'Debugger');
        RegDeleteKeyIfEmpty(HKLM, IfeoKey);
      end;
    end;
  end;

  if CurUninstallStep = usPostUninstall then
  begin
    if MsgBox(CustomMessage('DeleteData'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
    begin
      DeleteFile(ExpandConstant('{userappdata}\lite_taskmgr.cfg'));
      DeleteFile(ExpandConstant('{userappdata}\lite_taskmgr_hashes.txt'));
    end;
  end;
end;
