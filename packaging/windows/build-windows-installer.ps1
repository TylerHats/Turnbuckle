param(
  [string]$Version = "0.1.0",
  [string]$BinDir = "target\x86_64-pc-windows-gnu\release",
  [string]$OutDir = "dist-windows"
)
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

if (Get-Command wix -ErrorAction SilentlyContinue) {
  wix build "$PSScriptRoot\turnbuckle.wxs" -d AppVersion=$Version -d BinDir=$BinDir -o "$OutDir\Turnbuckle-$Version-x64.msi"
  Write-Host "Built MSI: $OutDir\Turnbuckle-$Version-x64.msi"
}
if (Get-Command iscc -ErrorAction SilentlyContinue) {
  iscc "/DAppVersion=$Version" "/DBinDir=$BinDir" "/O$OutDir" "$PSScriptRoot\turnbuckle.iss"
  Write-Host "Built Inno Setup EXE in $OutDir"
}
