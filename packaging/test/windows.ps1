# Instala el .msi y comprueba que el servicio se registra con su cuenta, que arranca,
# que atiende por TLS, que se para de forma ordenada y que desinstalar quita el servicio
# sin tocar los datos. Se ejecuta como administrador, en una máquina de usar y tirar:
#   pwsh windows.ps1 -Bin <carpeta de binarios> -Msi <instalador>
param(
    [Parameter(Mandatory = $true)][string]$Bin,
    [Parameter(Mandatory = $true)][string]$Msi
)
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

function Run-Msi([string[]]$Arguments, [string]$What) {
    $p = Start-Process msiexec.exe -ArgumentList $Arguments -Wait -PassThru
    if ($p.ExitCode -ne 0) {
        if (Test-Path "$env:TEMP\kabidb-msi.log") { Get-Content "$env:TEMP\kabidb-msi.log" -Tail 60 | Write-Host }
        throw "$What falló con código $($p.ExitCode)"
    }
}

Write-Host '== Se instala el .msi'
$Msi = (Resolve-Path $Msi).Path
Run-Msi @('/i', "`"$Msi`"", '/qn', '/norestart', '/l*v', "`"$env:TEMP\kabidb-msi.log`"") 'la instalación'
$Kabid = 'C:\Program Files\KabiDB\kabid.exe'
if (-not (Test-Path $Kabid)) { throw 'el instalador no dejó kabid.exe' }
$MachinePath = [Environment]::GetEnvironmentVariable('PATH', 'Machine')
if ($MachinePath -notlike '*KabiDB*') { throw 'el instalador no puso kabid en el PATH' }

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

Write-Host '== Con la contraseña de root perdida, un administrador la restablece'
# Como lo hace el cliente de escritorio: para el servicio y, sin esperarle, restablece.
# El nodo es de la cuenta del servicio, no de quien ejecuta esto.
sc.exe start KabiDB | Out-Null
Check 'sc start'
Start-Sleep -Seconds 3
sc.exe stop KabiDB | Out-Null
$Out = & $Kabid reset-root --dir $Dir
Check 'kabid reset-root'
# Sin letras con tilde: la consola puede leerlas con otra codificación.
$New = ($Out | Select-String -Pattern 'a mostrar\): (\S+)\s*$' | Select-Object -Last 1).Matches.Groups[1].Value
if (-not $New) { throw 'reset-root no dio la contraseña nueva' }
sc.exe start KabiDB | Out-Null
Check 'sc start'
$env:KABI_PASSWORD = $New
$Entered = $false
for ($i = 0; $i -lt 60 -and -not $Entered; $i++) {
    Start-Sleep -Milliseconds 500
    & "$Bin\examples\ping.exe" 127.0.0.1 $Port root $Fp
    $Entered = ($LASTEXITCODE -eq 0)
}
if (-not $Entered) { throw 'no se entra con la contraseña nueva' }
$env:KABI_PASSWORD = $Pw
& "$Bin\examples\ping.exe" 127.0.0.1 $Port root $Fp
if ($LASTEXITCODE -eq 0) { throw 'la contraseña perdida sigue valiendo' }
sc.exe stop KabiDB | Out-Null
for ($i = 0; $i -lt 60; $i++) {
    if ((Get-Service KabiDB).Status -eq 'Stopped') { break }
    Start-Sleep -Milliseconds 500
}

Write-Host '== Se desinstala: el servicio desaparece y el nodo sigue ahí'
sc.exe start KabiDB | Out-Null
Check 'sc start'
Start-Sleep -Seconds 3
Run-Msi @('/x', "`"$Msi`"", '/qn', '/norestart', '/l*v', "`"$env:TEMP\kabidb-msi.log`"") 'la desinstalación'
if (Test-Path $Kabid) { throw 'queda kabid.exe' }
if (Get-Service KabiDB -ErrorAction SilentlyContinue) { throw 'queda el servicio' }
if (-not (Test-Path "$Dir\data\control.kdb")) { throw 'se borró el nodo' }
$global:LASTEXITCODE = 0
Write-Host '== Bien'
