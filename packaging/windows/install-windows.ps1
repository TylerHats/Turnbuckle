#Requires -RunAsAdministrator
param(
    [string]$InstallDir = "$env:ProgramFiles\Turnbuckle",
    [string]$DataDir = "$env:ProgramData\Turnbuckle"
)

New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir | Out-Null
if (Test-Path ".\turnbuckle-agent.exe") {
    Copy-Item ".\turnbuckle-agent.exe" "$InstallDir\turnbuckle-agent.exe" -Force
}
if (Test-Path ".\turnbuckle-tray.exe") {
    Copy-Item ".\turnbuckle-tray.exe" "$InstallDir\turnbuckle-tray.exe" -Force
}

$svcName = "TurnbuckleAgent"
if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
    sc.exe delete $svcName | Out-Null
}
New-Service -Name $svcName -BinaryPathName "`"$InstallDir\turnbuckle-agent.exe`" service --headless" -DisplayName "Turnbuckle WireGuard Agent" -StartupType Automatic | Out-Null
Start-Service -Name $svcName

# Register Tray Autostart for interactive desktop sessions
$runKey = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"
Set-ItemProperty -Path $runKey -Name "TurnbuckleTray" -Value "`"$InstallDir\turnbuckle-tray.exe`""
Write-Host "Turnbuckle Windows endpoint installed successfully."
