# BlueShieldAA - observador del entorno aislado (Windows Sandbox)
#
# Este script SOLO se ejecuta dentro de Windows Sandbox, una máquina desechable sin red que
# Windows borra entera al cerrarse. Abre el archivo que se quiere analizar y apunta lo que
# pasa: procesos, archivos, inicio automático, documentos señuelo y capturas de pantalla.
# Escribe el resultado en la carpeta compartida con BlueShieldAA (bs-out: C:\bs\bs-out en Windows 11,
# en el Escritorio del entorno en Windows 10) y apaga el entorno.

param([string]$In = 'C:\bs\bs-in', [string]$Out = 'C:\bs\bs-out')
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$in = $In.TrimEnd('\'); $out = $Out.TrimEnd('\')
$cfg = Get-Content "$in\config.json" -Raw | ConvertFrom-Json
function Paso($s) { Add-Content -Path "$out\progreso.txt" -Value $s -Encoding UTF8 }
Paso 'arrancado'

Add-Type -AssemblyName System.Windows.Forms, System.Drawing

# --- Documentos señuelo: si algo los cifra, borra o renombra, es ransomware ---
$docs = [Environment]::GetFolderPath('MyDocuments')
$pics = [Environment]::GetFolderPath('MyPictures')
1..10 | ForEach-Object {
    Set-Content -Path "$docs\Presupuesto_$_.docx" -Value ("Documento de prueba de BlueShieldAA $_ " + ('lorem ipsum ' * 40))
    Set-Content -Path "$pics\Vacaciones_$_.jpg" -Value ('x' * 4096)
}
$senuelos = @{}
Get-ChildItem $docs, $pics -File | ForEach-Object { $senuelos[$_.FullName] = (Get-FileHash $_.FullName -Algorithm MD5).Hash }

# --- Registros de Windows que normalmente están apagados (solo dentro del entorno) ---
#   procesos con su línea de órdenes, conexiones de red (también las bloqueadas), consultas DNS
#   y lo que ejecuta PowerShell
auditpol /set /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null
auditpol /set /subcategory:'{0CCE9226-69AE-11D9-BED3-505054503030}' /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:'{0CCE9225-69AE-11D9-BED3-505054503030}' /failure:enable | Out-Null
New-Item 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Force | Out-Null
Set-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit' ProcessCreationIncludeCmdLine_Enabled 1 -Type DWord
New-Item 'HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Force | Out-Null
Set-ItemProperty 'HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' EnableScriptBlockLogging 1 -Type DWord
wevtutil sl Microsoft-Windows-DNS-Client/Operational /e:true | Out-Null
wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true | Out-Null
$serv0estado = @{}; Get-Service | ForEach-Object { $serv0estado[$_.Name] = [string]$_.Status }

# --- Foto inicial ---
$base = @{}; Get-CimInstance Win32_Process | ForEach-Object { $base[[int]$_.ProcessId] = 1 }
$runKeys = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
           'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
           'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
function ValoresRun {
    $r = @{}
    foreach ($k in $runKeys) {
        $p = Get-ItemProperty $k
        if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $r["$k\$($_.Name)"] = [string]$_.Value } }
    }
    $r
}
$run0 = ValoresRun
$tareas0 = @{}; Get-ScheduledTask | ForEach-Object { $tareas0[$_.TaskPath + $_.TaskName] = 1 }
$serv0 = @{}; Get-Service | ForEach-Object { $serv0[$_.Name] = 1 }
$startup = [Environment]::GetFolderPath('Startup')

# --- El archivo, en el Escritorio con su nombre original ---
$muestra = Join-Path ([Environment]::GetFolderPath('Desktop')) $cfg.name
Copy-Item "$in\muestra.bin" $muestra -Force
Start-Sleep -Milliseconds 500
$t0 = Get-Date

$procs = @{}
Register-CimIndicationEvent -ClassName Win32_ProcessStartTrace -SourceIdentifier bsInicio
$conns = @{}
function Conexiones {
    $ahora = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1)
    Get-NetTCPConnection | Where-Object { -not $base[[int]$_.OwningProcess] } | ForEach-Object {
        $k = 'tcp|' + $_.OwningProcess + '|' + $_.RemoteAddress + '|' + $_.RemotePort + '|' + $_.State
        if (-not $conns[$k]) { $conns[$k] = @{ src = 'tabla'; proto = 'TCP'; pid = [int]$_.OwningProcess; remote = [string]$_.RemoteAddress; rport = [int]$_.RemotePort; lport = [int]$_.LocalPort; state = [string]$_.State; t = $ahora } }
    }
    Get-NetUDPEndpoint | Where-Object { -not $base[[int]$_.OwningProcess] } | ForEach-Object {
        $k = 'udp|' + $_.OwningProcess + '|' + $_.LocalPort
        if (-not $conns[$k]) { $conns[$k] = @{ src = 'tabla'; proto = 'UDP'; pid = [int]$_.OwningProcess; remote = ''; rport = 0; lport = [int]$_.LocalPort; state = 'Abierto'; t = $ahora } }
    }
}
function Vigilar {
    Conexiones
    Get-CimInstance Win32_Process | ForEach-Object {
        $id = [int]$_.ProcessId
        if (-not $base[$id]) {
            if (-not $procs[$id]) {
                $procs[$id] = @{ pid = $id; ppid = [int]$_.ParentProcessId; name = [string]$_.Name; cmd = [string]$_.CommandLine; path = [string]$_.ExecutablePath; t = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1) }
            } elseif (-not $procs[$id].cmd -and $_.CommandLine) {
                $procs[$id].cmd = [string]$_.CommandLine; $procs[$id].path = [string]$_.ExecutablePath
            }
        }
    }
    Get-Event -SourceIdentifier bsInicio | ForEach-Object {
        $e = $_.SourceEventArgs.NewEvent; $id = [int]$e.ProcessID
        if (-not $base[$id] -and -not $procs[$id]) {
            $procs[$id] = @{ pid = $id; ppid = [int]$e.ParentProcessID; name = [string]$e.ProcessName; cmd = ''; path = ''; t = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1) }
        }
        Remove-Event -EventIdentifier $_.EventIdentifier
    }
}

$jpeg = [System.Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object { $_.MimeType -eq 'image/jpeg' }
$ep = New-Object System.Drawing.Imaging.EncoderParameters 1
$ep.Param[0] = New-Object System.Drawing.Imaging.EncoderParameter ([System.Drawing.Imaging.Encoder]::Quality), 72L
function Captura($n) {
    $b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
    $w = 1100; $h = [int]($b.Height * $w / $b.Width)
    $s = New-Object System.Drawing.Bitmap $bmp, $w, $h
    $f = "$out\captura_{0:D2}.jpg" -f $n
    $s.Save("$f.tmp", $jpeg, $ep); Move-Item "$f.tmp" $f -Force
    $g.Dispose(); $bmp.Dispose(); $s.Dispose()
}

# --- Abrir el archivo como con doble clic ---
Captura 0
$abierto = $true; $errorAbrir = ''
Paso 'abriendo'
try { Start-Process -FilePath $muestra -ErrorAction Stop } catch { $abierto = $false; $errorAbrir = $_.Exception.Message }

$n = 1
while (((Get-Date) - $t0).TotalSeconds -lt [int]$cfg.seconds) {
    Start-Sleep -Milliseconds 600
    Vigilar
    if (((Get-Date) - $t0).TotalSeconds -ge $n * 4) { Captura $n; $n++; Paso ('observando ' + [int]((Get-Date) - $t0).TotalSeconds) }
}
Vigilar
Captura $n
Paso 'recogiendo'

# --- Qué ha cambiado ---
$archivos = @()
$carpetas = [Environment]::GetFolderPath('UserProfile'), $env:ProgramData, "$env:windir\Temp", 'C:\Users\Public', "$env:windir\System32\Tasks"
foreach ($d in $carpetas) {
    Get-ChildItem $d -Recurse -File -Force | Where-Object { $_.LastWriteTime -gt $t0 -and $_.FullName -ne $muestra -and -not $senuelos.ContainsKey($_.FullName) } |
        Where-Object { -not $_.FullName.StartsWith($in, 'OrdinalIgnoreCase') -and -not $_.FullName.StartsWith($out, 'OrdinalIgnoreCase') -and $_.FullName -notlike '*\bs-monitor.ps1' } |
        Select-Object -First 500 | ForEach-Object { $archivos += @{ p = $_.FullName; s = [int64]$_.Length } }
}
$cambiados = 0; $borrados = 0
foreach ($k in $senuelos.Keys) {
    if (-not (Test-Path $k)) { $borrados++ } elseif ((Get-FileHash $k -Algorithm MD5).Hash -ne $senuelos[$k]) { $cambiados++ }
}
$nuevosDocs = @(Get-ChildItem $docs, $pics -File | Where-Object { -not $senuelos.ContainsKey($_.FullName) } | ForEach-Object { $_.Name })
$run1 = ValoresRun; $runNuevos = @()
foreach ($k in $run1.Keys) { if (-not $run0.ContainsKey($k) -or $run0[$k] -ne $run1[$k]) { $runNuevos += @{ k = $k; v = $run1[$k] } } }
$tareasNuevas = @(Get-ScheduledTask | Where-Object { -not $tareas0[$_.TaskPath + $_.TaskName] } | ForEach-Object { $_.TaskPath + $_.TaskName + ' → ' + (($_.Actions | ForEach-Object { ([string]$_.Execute + ' ' + [string]$_.Arguments).Trim() }) -join ' ; ') })
$servNuevos = @(Get-CimInstance Win32_Service | Where-Object { -not $serv0[$_.Name] } | ForEach-Object { $_.Name + ' → ' + $_.PathName })
$inicio = @(Get-ChildItem $startup -File | ForEach-Object { $_.Name })
$defender = @(Get-MpThreatDetection | ForEach-Object { $t = Get-MpThreat -ThreatID $_.ThreatID; [string]$t.ThreatName + ' · ' + (($_.Resources) -join ', ') })

# --- Registros de Windows desde que se abrió el archivo ---
function Datos($e) { $h = @{}; try { ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $h[[string]$_.Name] = [string]$_.'#text' } } catch {}; $h }
function Seg($e) { [math]::Round(($e.TimeCreated - $t0).TotalSeconds, 1) }
function Corto($s, $n) { $s = [string]$s; if ($s.Length -gt $n) { $s.Substring(0, $n) + '…' } else { $s } }
$dns = @(); $eventos = @()
Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-DNS-Client/Operational'; Id = 3006, 3008; StartTime = $t0 } -MaxEvents 3000 | ForEach-Object {
    $d = Datos $_
    if ($_.Id -eq 3006) { $dns += @{ name = $d['QueryName']; pid = [int]$_.ProcessId; t = (Seg $_); status = '' } }
    elseif ($_.Id -eq 3008) { $dns += @{ name = $d['QueryName']; pid = [int]$_.ProcessId; t = (Seg $_); status = [string]$d['QueryStatus']; result = (Corto $d['QueryResults'] 200) } }
}
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688, 5156, 5157, 5152, 4720, 4732, 4697; StartTime = $t0 } -MaxEvents 5000 | ForEach-Object {
    $ev = $_; $d = Datos $ev
    switch ($ev.Id) {
        4688 {
            if ((Seg $ev) -gt ([int]$cfg.seconds + 120) -or (Seg $ev) -lt -5) { break }  # reloj del entorno ajustándose
            $id = [Convert]::ToInt32(($d['NewProcessId'] -replace '^0x', ''), 16); $pp = [Convert]::ToInt32(($d['ProcessId'] -replace '^0x', ''), 16)
            if (-not $base[$id]) {
                if (-not $procs[$id]) { $procs[$id] = @{ pid = $id; ppid = $pp; name = [IO.Path]::GetFileName($d['NewProcessName']); cmd = [string]$d['CommandLine']; path = [string]$d['NewProcessName']; t = (Seg $ev) } }
                elseif (-not $procs[$id].cmd) { $procs[$id].cmd = [string]$d['CommandLine'] }
            }
        }
        { $_ -in 5156, 5157, 5152 } {
            if ($base[[int]$d['ProcessID']]) { break }  # conexiones de Windows que ya estaban: no son del archivo
            $proto = switch ([string]$d['Protocol']) { '6' { 'TCP' } '17' { 'UDP' } '1' { 'ICMP' } default { [string]$d['Protocol'] } }
            $conns['wfp|' + $ev.RecordId] = @{ src = 'registro'; proto = $proto; pid = [int]$d['ProcessID']; app = [string]$d['Application']; remote = [string]$d['DestAddress']; rport = [int]$d['DestPort']; lport = [int]$d['SourcePort']; dir = [string]$d['Direction']; state = $(if ($ev.Id -eq 5156) { 'Permitida' } else { 'Bloqueada' }); t = (Seg $ev) }
        }
        default {
            # lo que hace el propio Windows Sandbox al preparar su usuario (como SYSTEM) no cuenta
            if ($d['SubjectUserSid'] -eq 'S-1-5-18' -or $d['TargetUserName'] -eq 'WDAGUtilityAccount' -or [string]$d['MemberName'] -like '*WDAGUtilityAccount*') { break }
            $quien = if ($d['SubjectUserName']) { ' (lo hizo ' + $d['SubjectUserName'] + ')' } else { '' }
            $eventos += @{ t = (Seg $ev); log = 'Seguridad'; id = $ev.Id; msg = (Corto ((($ev.Message -split "`n")[0]) + ' ' + [string]$d['TargetUserName'] + $quien) 300) }
        }
    }
}
$fuentes = @(
    @{ LogName = 'System'; Id = 7045, 7040, 104, 1102 },
    @{ LogName = 'Microsoft-Windows-TaskScheduler/Operational'; Id = 106, 140, 141, 200 },
    @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104 },
    @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117, 5001 },
    @{ LogName = 'Application'; Id = 1000, 1002, 11707, 11724 }
)
foreach ($f in $fuentes) {
    $f.StartTime = $t0
    Get-WinEvent -FilterHashtable $f -MaxEvents 200 | ForEach-Object {
        $msg = if ($_.Id -eq 4104) { $d = Datos $_; 'Script de PowerShell: ' + (Corto $d['ScriptBlockText'] 1500) } else { Corto ($_.Message -replace '\s+', ' ') 400 }
        if ($_.Id -eq 4104 -and ($_.ProcessId -eq $PID -or $msg -like '*bs-monitor*')) { return }  # el propio observador
        $eventos += @{ t = (Seg $_); log = ($f.LogName -replace '^Microsoft-Windows-', '' -replace '/Operational$', ''); id = $_.Id; msg = $msg; pid = [int]$_.ProcessId }
    }
}
$servCambios = @(Get-Service | Where-Object { $serv0estado[$_.Name] -and $serv0estado[$_.Name] -ne [string]$_.Status } | ForEach-Object { @{ name = $_.Name; display = $_.DisplayName; before = $serv0estado[$_.Name]; after = [string]$_.Status } })
$nombres = @{}; foreach ($p in $procs.Values) { $nombres[[int]$p.pid] = $p.name }
foreach ($c in $conns.Values) { if (-not $c.proc) { $c.proc = $(if ($nombres[$c.pid]) { $nombres[$c.pid] } elseif ($c.app) { [IO.Path]::GetFileName($c.app) } else { '' }) } }
foreach ($q in $dns) { $q.proc = $(if ($nombres[$q.pid]) { $nombres[$q.pid] } else { (Get-Process -Id $q.pid).ProcessName }) ; $q.mine = [bool]$nombres[$q.pid] }

$informe = @{
    name = $cfg.name; seconds = [int]$cfg.seconds; opened = $abierto; openErr = $errorAbrir
    procs = @($procs.Values); files = $archivos; runNew = $runNuevos; tasksNew = $tareasNuevas; svcNew = $servNuevos; startup = $inicio
    decoysChanged = $cambiados; decoysDeleted = $borrados; decoysTotal = $senuelos.Count; newInDocs = $nuevosDocs; defender = $defender; shots = $n + 1
    conns = @($conns.Values); dns = $dns; events = $eventos; svcChanged = $servCambios
}
$informe | ConvertTo-Json -Depth 5 -Compress | Set-Content -Path "$out\informe.json.tmp" -Encoding UTF8
Move-Item "$out\informe.json.tmp" "$out\informe.json" -Force
Paso 'fin'
Start-Sleep -Seconds 1
Stop-Computer -Force
