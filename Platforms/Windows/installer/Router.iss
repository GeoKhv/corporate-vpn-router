; Per-user installer: no administrator rights, nothing outside the user's profile.
; Built by scripts/package-windows.py with /DSourceDir and /DAppVersion.

#ifndef SourceDir
  #error SourceDir is required
#endif
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{6C1E2D5A-7B39-4D53-9C55-0E2F3B9A7E41}
AppName=Corporate VPN Router
AppVersion={#AppVersion}
AppPublisher=Corporate VPN Router
DefaultDirName={localappdata}\Programs\Corporate VPN Router
DefaultGroupName=Corporate VPN Router
DisableProgramGroupPage=yes
DisableDirPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
OutputBaseFilename=CorporateVPNRouter-{#AppVersion}-Setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
; Router is closed by [Code] below. The Restart Manager waits forever at «Закрытие приложений…»
; when Router shows a dialog, and cannot close a copy that lives only in the tray.
CloseApplications=no
RestartApplications=no
UninstallDisplayIcon={app}\Router.exe
LicenseFile={#SourceDir}\Licenses\GPL-3.txt

[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"

[Tasks]
Name: "autostart"; Description: "Запускать Router при входе в Windows"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{userprograms}\Corporate VPN Router"; Filename: "{app}\Router.exe"

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Corporate VPN Router"; ValueData: """{app}\Router.exe"" --login"; Flags: uninsdeletevalue; Tasks: autostart

[InstallDelete]
; A previous version's engine files must not mix with the new ones.
Type: filesandordirs; Name: "{app}\Engine"
Type: filesandordirs; Name: "{app}\Runtime"

[Run]
Filename: "{app}\Router.exe"; Description: "Запустить Router"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Puts the user's own browser proxy setting back if Router was stopped while connected.
Filename: "{app}\Router.exe"; Parameters: "--restore-proxy"; Flags: runhidden waituntilterminated; RunOnceId: "RestoreProxy"

[UninstallDelete]
Type: filesandordirs; Name: "{app}\Engine"
Type: filesandordirs; Name: "{app}\Runtime"

[Code]
// Router stays in the tray after its window is closed, so an update or removal would meet its
// files in use («DeleteFile: код 5»). Setup asks the running copy to disconnect and exit, as
// «Завершить» does; a copy that cannot be asked (0.2.12 and older) or does not answer is
// stopped, together with the engine processes started from the program folder.
const
  EVENT_MODIFY_STATE = $0002;
  RouterMutex = 'Local\Corporate VPN Router';
  QuitEvent = 'Local\Corporate VPN Router quit';

function OpenEvent(Access: Cardinal; Inherit: Boolean; Name: String): THandle;
  external 'OpenEventW@kernel32.dll stdcall';
function SetEvent(Handle: THandle): Boolean;
  external 'SetEvent@kernel32.dll stdcall';
function CloseHandle(Handle: THandle): Boolean;
  external 'CloseHandle@kernel32.dll stdcall';

function WaitForRouterExit(Seconds: Integer): Boolean;
var
  Waited: Integer;
begin
  Waited := 0;
  while CheckForMutexes(RouterMutex) and (Waited < Seconds * 10) do
  begin
    Sleep(100);
    Waited := Waited + 1;
  end;
  Result := not CheckForMutexes(RouterMutex);
end;

procedure StopProgramFolderProcesses(Folder: String);
var
  Code: Integer;
  Command: String;
begin
  StringChangeEx(Folder, '''', '''''', True);
  Command := '-NoProfile -NonInteractive -Command "$f = ''' + Folder + '\''; ' +
    'Get-Process | Where-Object { $_.Path -and $_.Name -notlike ''unins*'' -and $_.Path.StartsWith($f, [StringComparison]::OrdinalIgnoreCase) } | ' +
    'Stop-Process -Force -ErrorAction SilentlyContinue"';
  Exec(ExpandConstant('{sysnative}\WindowsPowerShell\v1.0\powershell.exe'), Command, '', SW_HIDE, ewWaitUntilTerminated, Code);
end;

procedure CloseRouter(Folder: String);
var
  Quit: THandle;
begin
  if CheckForMutexes(RouterMutex) then
  begin
    Quit := OpenEvent(EVENT_MODIFY_STATE, False, QuitEvent);
    if Quit <> 0 then
    begin
      SetEvent(Quit);
      CloseHandle(Quit);
      WaitForRouterExit(15);
    end;
  end;
  // Whatever is still running from the folder: an older Router, a stuck one, the engine.
  StopProgramFolderProcesses(Folder);
  WaitForRouterExit(5);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  CloseRouter(ExpandConstant('{app}'));
  Result := '';
end;

// After «Удалить?» is confirmed and before [UninstallRun] puts the proxy setting back.
procedure CurUninstallStepChanged(Step: TUninstallStep);
begin
  if Step = usUninstall then
    CloseRouter(ExpandConstant('{app}'));
end;
