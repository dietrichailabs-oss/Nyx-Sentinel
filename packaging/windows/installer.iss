; Engineering preview only. Build with Inno Setup 6.3+ (6.x) on native Windows.
#if Ver < EncodeVer(6,3,0,0) || Ver >= EncodeVer(7,0,0,0)
  #error Inno Setup 6.3 or later in the 6.x series is required.
#endif
#include "version.iss"
[Setup]
AppId=DietrichAILabs.NyxSentinel.EngineeringPreview
AppName=Nyx Sentinel Engineering Preview (Monitor Only)
AppVersion={#AppVersion}
AppPublisher=Dietrich AI Labs
DefaultDirName={localappdata}\Programs\Dietrich AI Labs\Nyx Sentinel Preview
DefaultGroupName=Nyx Sentinel Preview
PrivilegesRequired=lowest
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
DisableProgramGroupPage=yes
OutputDir=installer
OutputBaseFilename=NyxSentinelPreview-{#AppVersion}-Windows-x64-Setup
SetupIconFile=nyx_sentinel\assets\sentinel_icon.ico
UninstallDisplayIcon={app}\NyxSentinelPreview.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
LicenseFile=EULA.txt
CloseApplications=yes
RestartApplications=no
UsePreviousAppDir=no
[Files]
Source: "bundle\NyxSentinelPreview\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion
[Icons]
Name: "{group}\Nyx Sentinel Preview"; Filename: "{app}\NyxSentinelPreview.exe"
Name: "{group}\Nyx Sentinel User Guide"; Filename: "{app}\README.txt"
; No Run, Registry, Services, scheduled tasks, auto-start or uninstall data deletion.
