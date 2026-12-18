# Instala kabid como servicio de Windows, igual que lo hará el instalador, y comprueba
# que arranca, que atiende por TLS, que corre con su cuenta y que se para de forma
# ordenada. Se ejecuta como administrador, en una máquina de usar y tirar:
#   pwsh windows.ps1 <carpeta de binarios>
param([Parameter(Mandatory = $true)][string]$Bin)
$ErrorActionPreference = 'Stop'
$Port = 33906
$Dir = 'C:\ProgramData\KabiDB'
$Log = "$Dir\kabid.log"
$Zeros = 'SHA256:' + ('0' * 64)

function Check([string]$What) {
    if ($LASTEXITCODE -ne 0) { throw "$What falló con código $LASTEXITCODE" }
}

function Wait-For([string]$Text) {
    for ($i = 0; $i -lt 60; $i++) {
        if ((Test-Path $Log) -and (Select-String -Path $Log -SimpleMatch $Text -Quiet)) { return }
        Start-Sleep -Milliseconds 500
    }
    if (Test-Path $Log) { Get-Content $Log | Write-Host }
    sc.exe query KabiDB | Write-Host
    throw "no apareció «$Text» en el registro"
}

New-Item -ItemType Directory -Force 'C:\Program Files\KabiDB' | Out-Null
Copy-Item "$Bin\kabid.exe" 'C:\Program Files\KabiDB\kabid.exe' -Force
$Kabid = 'C:\Program Files\KabiDB\kabid.exe'

Write-Host '== Se inicializa el nodo'
$Pw = 'clave de prueba ' + [guid]::NewGuid().ToString('N')
$PwFile = New-TemporaryFile
Set-Content -Path $PwFile -Value $Pw -Encoding ascii
& $Kabid init --dir $Dir --root-password-file $PwFile
Check 'kabid init'
Remove-Item $PwFile
Add-Content -Path "$Dir\kabid.conf" -Value "listen = 127.0.0.1:$Port" -Encoding ascii

Write-Host '== Se registra el servicio con su cuenta'
& $Kabid service install --dir $Dir
Check 'kabid service install'
$Account = (Get-CimInstance Win32_Service -Filter "Name='KabiDB'").StartName
if ($Account -ne 'NT SERVICE\KabiDB') { throw "el servicio corre como $Account" }
icacls.exe $Dir | Write-Host

Write-Host '== Arranca y atiende por TLS'
sc.exe start KabiDB | Out-Null
Check 'sc start'
Wait-For 'kabid escucha'
$Fp = (Select-String -Path $Log -Pattern 'SHA256:[0-9a-f]{64}' | Select-Object -Last 1).Matches[0].Value
$env:KABI_PASSWORD = $Pw
& "$Bin\examples\ping.exe" 127.0.0.1 $Port root $Fp
Check 'ping'
& "$Bin\examples\ping.exe" 127.0.0.1 $Port root $Zeros
if ($LASTEXITCODE -eq 0) { throw 'se conectó con una huella que no es la suya' }

Write-Host '== Se para de forma ordenada'
sc.exe stop KabiDB | Out-Null
Wait-For 'kabid parado'
for ($i = 0; $i -lt 60; $i++) {
    if ((Get-Service KabiDB).Status -eq 'Stopped') { break }
    Start-Sleep -Milliseconds 500
}
if ((Get-Service KabiDB).Status -ne 'Stopped') { throw 'el servicio no llegó a pararse' }

Write-Host '== Se elimina el servicio y el nodo sigue ahí'
& $Kabid service uninstall
Check 'kabid service uninstall'
if (-not (Test-Path "$Dir\data\control.kdb")) { throw 'se borró el nodo' }
$global:LASTEXITCODE = 0
Write-Host '== Bien'
