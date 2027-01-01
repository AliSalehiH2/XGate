#ifndef MyAppVersion
  #define MyAppVersion "1.6.0"
#endif
#ifndef PubDir
  #define PubDir "..\publish\app_v160"
#endif

[Setup]
AppId={{9A6B2D3C-4E5F-4A8B-8C1D-3E9F0123B002}
AppName=XGate
AppVersion={#MyAppVersion}
AppPublisher=XGate
DefaultDirName={autopf}\XGate
DefaultGroupName=XGate
AllowNoIcons=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
SetupIconFile=..\assets\xgate.ico
UninstallDisplayIcon={app}\XGate.exe
OutputDir=..\dist
OutputBaseFilename=XGate-Setup-{#MyAppVersion}
Compression=lzma2/fast
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "{#PubDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\XGate"; Filename: "{app}\XGate.exe"
Name: "{group}\{cm:UninstallProgram,XGate}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\XGate"; Filename: "{app}\XGate.exe"; Tasks: desktopicon

[Run]
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""XGate App"""; Flags: runhidden waituntilterminated
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""XGate Xray"""; Flags: runhidden waituntilterminated
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""XGate Tun2Socks"""; Flags: runhidden waituntilterminated
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""XGate App"" dir=out action=allow program=""{app}\XGate.exe"" enable=yes"; Flags: runhidden waituntilterminated
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""XGate Xray"" dir=out action=allow program=""{app}\xray.exe"" enable=yes"; Flags: runhidden waituntilterminated
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""XGate Tun2Socks"" dir=out action=allow program=""{app}\tun2socks.exe"" enable=yes"; Flags: runhidden waituntilterminated

[UninstallRun]
Filename: "{app}\XGate.exe"; Parameters: "--cleanup-uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "RestoreNetBackup"
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -NonInteractive -Command ""$roots=@('{app}\','$env:ProgramData\XGate\'); Get-CimInstance Win32_Process -Filter \""Name='XGate.exe' OR Name='xray.exe' OR Name='tun2socks.exe'\"" | Where-Object {{ $p=$_.ExecutablePath; $p -and ($roots | Where-Object {{ $p.StartsWith($_,[System.StringComparison]::OrdinalIgnoreCase) }}) }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }}"""; Flags: runhidden waituntilterminated; RunOnceId: "KillXGateOwned"
Filename: "{sys}\route.exe"; Parameters: "delete 0.0.0.0 mask 128.0.0.0 198.18.0.2"; Flags: runhidden waituntilterminated; RunOnceId: "DelRt1"
Filename: "{sys}\route.exe"; Parameters: "delete 128.0.0.0 mask 128.0.0.0 198.18.0.2"; Flags: runhidden waituntilterminated; RunOnceId: "DelRt2"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""XGate App"""; Flags: runhidden waituntilterminated; RunOnceId: "DelFw1"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""XGate Xray"""; Flags: runhidden waituntilterminated; RunOnceId: "DelFw2"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""XGate Tun2Socks"""; Flags: runhidden waituntilterminated; RunOnceId: "DelFw3"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""XGate-IPv6-Block"""; Flags: runhidden waituntilterminated; RunOnceId: "DelFwV6"
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -NonInteractive -Command ""Get-NetFirewallRule -Name 'XGate-Strict-*','XGate-KillSwitch-*','XGate-IPv6-Block' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue"""; Flags: runhidden waituntilterminated; RunOnceId: "DelFwStrict"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
  AppDir: String;
  PsCmd: String;
begin
  AppDir := ExpandConstant('{app}');
  PsCmd := '-NoProfile -NonInteractive -Command "$roots=@(''' + AppDir + '\'',''$env:ProgramData\XGate\''); Get-CimInstance Win32_Process -Filter \"Name=''XGate.exe'' OR Name=''xray.exe'' OR Name=''tun2socks.exe''\" | Where-Object { $p=$_.ExecutablePath; $p -and ($roots | Where-Object { $p.StartsWith($_,[System.StringComparison]::OrdinalIgnoreCase) }) } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"';
  Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), PsCmd, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(500);
  Result := '';
end;
