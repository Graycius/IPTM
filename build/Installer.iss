[Setup]
AppId=UniversalPDFSign
AppName=Universal PDF Sign
AppVersion=0.8.0
DefaultDirName={localappdata}\Programs\UniversalPDFSign
DefaultGroupName=Universal PDF Sign
OutputDir=..\dist
OutputBaseFilename=UniversalPDFSign-0.8.0-Setup
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=lowest
UninstallDisplayIcon={app}\UniversalPDFSign\UniversalPDFSign.exe
ArchitecturesAllowed=x64compatible
[Languages]
Name: "italian"; MessagesFile: "compiler:Languages\Italian.isl"
[Files]
Source: "..\package\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
[Icons]
Name: "{group}\Universal PDF Sign"; Filename: "{app}\UniversalPDFSign\UniversalPDFSign.exe"
[Registry]
Root: HKCU; Subkey: "Software\Classes\SystemFileAssociations\.pdf\shell\UniversalPDFSign"; ValueType: string; ValueData: "Firma con Universal PDF Sign"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\SystemFileAssociations\.pdf\shell\UniversalPDFSign\command"; ValueType: string; ValueData: """{app}\UniversalPDFSign\UniversalPDFSign.exe"" ""%1"""

[Run]
Filename: "{app}\UniversalPDFSign\UniversalPDFSign.exe"; Description: "Avvia Universal PDF Sign e importa automaticamente i middleware"; Flags: nowait postinstall skipifsilent runasoriginaluser
