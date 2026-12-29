; SPDX-License-Identifier: AGPL-3.0-or-later
; Copyright (C) 2026 Tyler Hatfield
#ifndef AppVersion
  #define AppVersion GetEnv("APP_VERSION")
#endif
#if AppVersion == ""
  #define AppVersion "1.1.0"
#endif

[Setup]
AppName=Turnbuckle VPN Agent
AppVersion={#AppVersion}
DefaultDirName={autopf}\Turnbuckle
DefaultGroupName=Turnbuckle
OutputBaseFilename=Turnbuckle-Setup-{#AppVersion}-x64
Compression=lzma2
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin

[Files]
Source: "{#BinDir}\turnbuckle-agent.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\turnbuckle-tray.exe"; DestDir: "{app}"; Flags: ignoreversion

[Registry]
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "TurnbuckleTray"; ValueData: """{app}\turnbuckle-tray.exe"""; Flags: uninsdeletevalue

[Run]
Filename: "sc.exe"; Parameters: "create TurnbuckleAgent binPath= ""\""{app}\turnbuckle-agent.exe\"" service"" start= auto"; Flags: runhidden
Filename: "sc.exe"; Parameters: "start TurnbuckleAgent"; Flags: runhidden
Filename: "{app}\turnbuckle-tray.exe"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "sc.exe"; Parameters: "stop TurnbuckleAgent"; Flags: runhidden
Filename: "sc.exe"; Parameters: "delete TurnbuckleAgent"; Flags: runhidden
