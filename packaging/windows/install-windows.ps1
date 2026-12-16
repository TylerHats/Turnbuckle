#Requires -RunAsAdministrator
param(
    [string]$InstallDir = "$env:ProgramFiles\Turnbuckle",
    [string]$DataDir = "$env:ProgramData\Turnbuckle"
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir | Out-Null

# Remove legacy SCM service if present
$svcName = "TurnbuckleAgent"
if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
    sc.exe delete $svcName | Out-Null
}

# Stop existing agent/tray before replacing binaries
Get-Process -Name "turnbuckle-tray","turnbuckle-agent" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300

if (Test-Path ".\turnbuckle-agent.exe") {
    Copy-Item ".\turnbuckle-agent.exe" "$InstallDir\turnbuckle-agent.exe" -Force
}
if (Test-Path ".\turnbuckle-tray.exe") {
    Copy-Item ".\turnbuckle-tray.exe" "$InstallDir\turnbuckle-tray.exe" -Force
}

$taskName = "TurnbuckleAgent"
if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
}

$action = New-ScheduledTaskAction -Execute "$InstallDir\turnbuckle-agent.exe" -Argument "service --headless --state-dir `"$DataDir`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $taskName

# Register Tray Autostart for interactive desktop sessions
$runKey = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"
Set-ItemProperty -Path $runKey -Name "TurnbuckleTray" -Value "`"$InstallDir\turnbuckle-tray.exe`""
Write-Host "Turnbuckle Windows endpoint installed successfully."
