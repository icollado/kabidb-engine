# Construye el instalador .msi de KabiDB con los binarios ya compilados (WiX 3).
#   pwsh packaging/build/msi.ps1 -Bin <carpeta de binarios> -Out <carpeta de salida>
param(
    [Parameter(Mandatory = $true)][string]$Bin,
    [Parameter(Mandatory = $true)][string]$Out
)
$ErrorActionPreference = 'Stop'

$Version = (Select-String -Path Cargo.toml -Pattern '^version = "(.*)"' | Select-Object -First 1).Matches[0].Groups[1].Value
if (-not $env:WIX) { throw 'No está WiX 3 (falta la variable WIX).' }
$Candle = Join-Path $env:WIX 'bin\candle.exe'
$Light = Join-Path $env:WIX 'bin\light.exe'

New-Item -ItemType Directory -Force $Out | Out-Null
$Obj = Join-Path $Out 'kabidb.wixobj'
$Msi = Join-Path $Out "kabidb-$Version-windows-x64.msi"
& $Candle -nologo -arch x64 "-dVersion=$Version" "-dBin=$Bin" -out $Obj packaging\windows\kabidb.wxs
if ($LASTEXITCODE -ne 0) { throw "candle falló con código $LASTEXITCODE" }
& $Light -nologo -sw1076 -out $Msi $Obj
if ($LASTEXITCODE -ne 0) { throw "light falló con código $LASTEXITCODE" }
Remove-Item $Obj
Remove-Item (Join-Path $Out '*.wixpdb') -ErrorAction SilentlyContinue
Write-Host "Instalador: $Msi"
