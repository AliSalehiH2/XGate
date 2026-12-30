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
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""XGate App"""; Flags: runhidden waituntilterminated
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""XGate Xray"""; Flags: runhidden waituntilterminated
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""XGate Tun2Socks"""; Flags: runhidden waituntilterminated
Filename: "netsh.exe"; Parameters: "advfirewall firewall add rule name=""XGate App"" dir=out action=allow program=""{app}\XGate.exe"" enable=yes"; Flags: runhidden waituntilterminated
Filename: "netsh.exe"; Parameters: "advfirewall firewall add rule name=""XGate Xray"" dir=out action=allow program=""{app}\xray.exe"" enable=yes"; Flags: runhidden waituntilterminated
Filename: "netsh.exe"; Parameters: "advfirewall firewall add rule name=""XGate Tun2Socks"" dir=in action=allow program=""{app}\tun2socks.exe"" enable=yes"; Flags: runhidden waituntilterminated
Filename: "netsh.exe"; Parameters: "advfirewall firewall add rule name=""XGate Tun2Socks"" dir=out action=allow program=""{app}\tun2socks.exe"" enable=yes"; Flags: runhidden waituntilterminated

[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/F /IM XGate.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillApp"
Filename: "taskkill.exe"; Parameters: "/F /IM tun2socks.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillTun"
Filename: "taskkill.exe"; Parameters: "/F /IM xray.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillXray"
Filename: "{app}\XGate.exe"; Parameters: "--cleanup-uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "RestoreNetBackup"
Filename: "route.exe"; Parameters: "delete 0.0.0.0 mask 128.0.0.0 198.18.0.2"; Flags: runhidden waituntilterminated; RunOnceId: "DelRt1"
Filename: "route.exe"; Parameters: "delete 128.0.0.0 mask 128.0.0.0 198.18.0.2"; Flags: runhidden waituntilterminated; RunOnceId: "DelRt2"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""XGate App"""; Flags: runhidden waituntilterminated; RunOnceId: "DelFw1"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""XGate Xray"""; Flags: runhidden waituntilterminated; RunOnceId: "DelFw2"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""XGate Tun2Socks"""; Flags: runhidden waituntilterminated; RunOnceId: "DelFw3"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""XGate-IPv6-Block"""; Flags: runhidden waituntilterminated; RunOnceId: "DelFwV6"
Filename: "powershell.exe"; Parameters: "-NoProfile -NonInteractive -Command ""Get-NetFirewallRule -Name 'XGate-Strict-*','XGate-KillSwitch-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue"""; Flags: runhidden waituntilterminated; RunOnceId: "DelFwStrict"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Exec('taskkill.exe', '/F /IM XGate.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM tun2socks.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/F /IM xray.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(500);
  Result := '';
end;
