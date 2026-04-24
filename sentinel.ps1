<#
.SYNOPSIS
    Sentinel V5 "Apex" - Motor de Mantenimiento Unificado.
.DESCRIPTION
    Combinación de streaming de bajo consumo, progreso optimizado por bloques,
    manejo de concurrencia de logs y auditoría de seguridad real.
#>

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [int]$MinFileAgeMinutes = 15,
    [switch]$DetailedLog,
    [switch]$Force,
    [switch]$AuditServices,
    [switch]$AuditNetwork,
    [switch]$ExportHtml,
    [switch]$OpenReport,
    [string[]]$ExcludeServices = @('sppsvc', 'edgeupdate', 'WaaSMedicSvc')
)

# --- 1. Configuración de Entorno (Optimización Inicial) ---
$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$LogDir = Join-Path $env:SystemDrive "Logs\Sentinel"
$LogFile = Join-Path $LogDir "Sentinel_$Timestamp.log"
$Targets = @($env:TEMP, "C:\Windows\Temp")

# Exclusiones Optimizadas (Regex Unificado)
$ExclusionRegex = '(\.log$|\.etl$|\.evtx$|\.dat$|\.tmp$|\.cache$|\.bak$|-lock-)'

# Inicialización de Contadores y Arrays HTML
$Script:DeletedCount = 0
$Script:LockedCount = 0
$Script:TotalAnalyzed = 0
$Script:ServiceAnomalies = 0
$Script:CriticalEvents = 0
$Script:SuspiciousConnections = 0
$Script:ReportServices = @()
$Script:ReportEvents = @()
$Script:ReportNetwork = @()
$DiskBefore = (Get-PSDrive C).Free

# Pre-validación del Directorio de Logs (Fuera de la función para ganar velocidad)
if (-not (Test-Path $LogDir)) {
    try { New-Item $LogDir -ItemType Directory -Force | Out-Null } catch {}
}

# Configuración de Confirmación (Tu mejora de automatización)
if ($Force) { $ConfirmPreference = 'None' }

# --- 2. Logger de Alto Rendimiento ---
function Write-SentinelLog {
    param([string]$Message, [string]$Level = "INFO")
    $Time = Get-Date -Format "HH:mm:ss"
    $Entry = "[$Time] [$Level] $Message"
    
    $Color = switch ($Level) { "ERROR" { "Red" }; "WARN" { "Yellow" }; "SUCCESS" { "Green" }; Default { "Gray" } }
    Write-Host $Entry -ForegroundColor $Color

    # Escritura directa sin validaciones redundantes de carpeta
    try { $Entry | Add-Content $LogFile -ErrorAction SilentlyContinue } catch {}
}

# --- 3. Validación de Privilegios ---
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "CRÍTICO: Debes ejecutar como Administrador."
    return
}

Write-SentinelLog "SENTINEL V5 APEX - INICIANDO" "SUCCESS"

# --- 4. Motor de Limpieza (Streaming de 2 Etapas) ---
foreach ($Path in $Targets) {
    if (Test-Path $Path) {
        Write-SentinelLog "Analizando: $Path" "WARN"
        $PathCounter = 0

        # Pipeline Optimizado: Get -> ForEach (Evitamos el pipe extra de Where-Object)
        Get-ChildItem -Path $Path -Recurse -Force -Attributes !ReparsePoint -ErrorAction SilentlyContinue | ForEach-Object {
            $PathCounter++
            $Script:TotalAnalyzed++

            # Progreso optimizado: Actualiza la UI cada 100 archivos para ahorrar CPU
            if ($PathCounter % 100 -eq 0) {
                Write-Progress -Activity "Limpiando $Path" -Status "Procesados: $PathCounter archivos"
            }

            # Lógica de Filtrado Interna (Más rápida que un pipe extra)
            $IsOld = $_.LastWriteTime -lt (Get-Date).AddMinutes(-$MinFileAgeMinutes)
            $IsExcluded = $_.Name -match $ExclusionRegex

            if (-not $_.PSIsContainer -and $IsOld -and -not $IsExcluded) {
                try {
                    $ItemPath = $_.FullName
                    if ($PSCmdlet.ShouldProcess($ItemPath, "Eliminar archivo")) {
                        Remove-Item $ItemPath -Force -ErrorAction Stop
                        $Script:DeletedCount++
                        if ($DetailedLog) { Write-SentinelLog "OK: $($_.Name)" "INFO" }
                    }
                }
                catch {
                    $Script:LockedCount++
                }
            }
        }
    }
}

# --- 5. Auditoría de Seguridad ---
Write-SentinelLog "Verificando Seguridad de Red..." "INFO"
try {
    Get-NetFirewallProfile -ErrorAction SilentlyContinue | ForEach-Object {
        $Status = if ($_.Enabled) { "ACTIVO" } else { "VULNERABLE (OFF)" }
        $Lvl = if ($_.Enabled) { "INFO" } else { "ERROR" }
        Write-SentinelLog "Firewall [$($_.Name)]: $Status" $Lvl
    }
}
catch { Write-SentinelLog "Error en auditoría de red" "WARN" }

# --- 6. Auditoria de Servicios de Sistema ---
if ($AuditServices) {
    Write-SentinelLog "Iniciando Auditoria de Servicios..." "INFO"
    $ServicesLogFile = Join-Path $LogDir "ServicesAudit_$Timestamp.log"
    "--- DETALLE DE AUDITORIA DE SERVICIOS $Timestamp ---" | Out-File $ServicesLogFile -Encoding UTF8

    try {
        # 1. Analizar estado anomalo vs configuracion automatica
        Get-CimInstance Win32_Service | Where-Object { $_.StartMode -eq 'Auto' -and $_.State -ne 'Running' -and $_.Name -notin $ExcludeServices } | ForEach-Object {
            $Script:ServiceAnomalies++
            $Msg = "CONFLICTO: Servicio automatico detenido - $($_.Name) ($($_.DisplayName))"
            Write-SentinelLog $Msg "WARN"
            $Msg | Out-File $ServicesLogFile -Append -Encoding UTF8
        
            try {
                Start-Service -Name $_.Name -ErrorAction Stop
                $RecMsg = "  -> RECUPERADO: Servicio reiniciado exitosamente."
                Write-SentinelLog $RecMsg "SUCCESS"
                $RecMsg | Out-File $ServicesLogFile -Append -Encoding UTF8
                $Script:ReportServices += [PSCustomObject]@{ Servicio = $_.Name; DisplayName = $_.DisplayName; Estado = $_.State; Problema = "Detenido siendo Auto"; Accion = "Recuperado" }
            }
            catch {
                $ErrMsg = "  -> FALLO RECUPERACION: $($_.Exception.Message)"
                Write-SentinelLog $ErrMsg "ERROR"
                $ErrMsg | Out-File $ServicesLogFile -Append -Encoding UTF8
                $Script:ReportServices += [PSCustomObject]@{ Servicio = $_.Name; DisplayName = $_.DisplayName; Estado = $_.State; Problema = "Detenido siendo Auto"; Accion = "Fallo: $($_.Exception.Message)" }
            }
        }

        # 2. Analizar bloqueos ("Pending")
        Get-Service -Exclude $ExcludeServices | Where-Object { $_.Status -match 'Pending' } | ForEach-Object {
            $Script:ServiceAnomalies++
            $Msg = "ANOMALIA: Servicio atascado en estado $($_.Status) - $($_.Name) ($($_.DisplayName))"
            Write-SentinelLog $Msg "ERROR"
            $Msg | Out-File $ServicesLogFile -Append -Encoding UTF8
            $Script:ReportServices += [PSCustomObject]@{ Servicio = $_.Name; DisplayName = $_.DisplayName; Estado = $_.Status; Problema = "Atascado en Pending"; Accion = "Requiere atención manual" }
        }
    }
    catch {
        Write-SentinelLog "Error ejecutando Auditoria de Servicios: $($_.Exception.Message)" "ERROR"
    }
}

# --- 7. Auditoria de Eventos del Sistema ---
# Verificando los logs críticos de Event Viewer
Write-SentinelLog "Chequeando errores críticos en EventLog (Últimas 4h)..." "INFO"
$EventsLogFile = Join-Path $LogDir "EventsAudit_$Timestamp.log"
"--- EVENTOS CRITICOS DEL SISTEMA $Timestamp ---" | Out-File $EventsLogFile -Encoding UTF8

try {
    $TimeLimit = (Get-Date).AddHours(-4)
    # Buscamos Errores Críticos y Errores (Niveles 1 y 2) en System y Application
    $CriticalEvents = Get-WinEvent -FilterHashtable @{LogName = 'System', 'Application'; Level = 1, 2; StartTime = $TimeLimit } -ErrorAction SilentlyContinue
    if ($CriticalEvents) {
        $CriticalEvents | Select-Object -Unique Message -First 20 | ForEach-Object {
            $Script:CriticalEvents++
            $EvtMsg = "[$($_.TimeCreated.ToString('HH:mm:ss'))] [FUENTE: $($_.ProviderName)] EVENTLOG: $($_.Message.Replace("`n", ' ').Replace("`r", ''))"
            $EvtMsg | Out-File $EventsLogFile -Append -Encoding UTF8
            $Script:ReportEvents += [PSCustomObject]@{ Hora = $_.TimeCreated.ToString('HH:mm:ss'); Fuente = $_.ProviderName; Nivel = $_.LevelDisplayName; Mensaje = $_.Message -replace "`n|`r", " " }
        }
        Write-SentinelLog "Se encontraron $($Script:CriticalEvents) eventos críticos. Ver log detallado." "WARN"
    }
    else {
        $OkMsg = "Visor de Eventos limpio. 0 errores críticos recientes."
        Write-SentinelLog $OkMsg "SUCCESS"
        $OkMsg | Out-File $EventsLogFile -Append -Encoding UTF8
    }
}
catch {
    Write-SentinelLog "Error ejecutando Escáner de Eventos: $($_.Exception.Message)" "ERROR"
}

# --- 8. Auditoria Inteligente de Red (TCP) ---
if ($AuditNetwork) {
    Write-SentinelLog "Iniciando Cazador de Conexiones Sospechosas (TCP)..." "INFO"
    $NetLogFile = Join-Path $LogDir "NetworkAudit_$Timestamp.log"
    "--- REPORTE DE CONEXIONES TCP SOSPECHOSAS $Timestamp ---" | Out-File $NetLogFile -Encoding UTF8

    try {
        $SuspiciousPorts = @(1337, 31337, 4444, 4445, 666, 21, 23, 6667)
        $Connections = @(Get-NetTCPConnection -State Established, Listen -ErrorAction SilentlyContinue | Where-Object {
                $_.LocalPort -in $SuspiciousPorts -or $_.RemotePort -in $SuspiciousPorts
            })

        if ($Connections.Count -gt 0) {
            $Script:SuspiciousConnections = $Connections.Count
            Write-SentinelLog "ALERTA: Se detectaron $($Connections.Count) conexiones en puertos de riesgo." "ERROR"
            
            $Connections | ForEach-Object {
                $ProcName = "Desconocido"
                try {
                    if ($_.OwningProcess -ne 0) {
                        $ProcName = (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName
                    }
                }
                catch {}

                $LogLine = "[ESTADO: $($_.State)] [PROCESO: $ProcName (PID: $($_.OwningProcess))] IP Local: $($_.LocalAddress):$($_.LocalPort) -> IP Remota: $($_.RemoteAddress):$($_.RemotePort)"
                $LogLine | Out-File $NetLogFile -Append -Encoding UTF8
                
                $Script:ReportNetwork += [PSCustomObject]@{ Estado = $_.State; Proceso = $ProcName; PID = $_.OwningProcess; IP_Local = "$($_.LocalAddress):$($_.LocalPort)"; IP_Remota = "$($_.RemoteAddress):$($_.RemotePort)" }
            }
            Write-SentinelLog "Evidencia de red exportada para analisis forense." "WARN"
        }
        else {
            $OkMsg = "Auditoria de Red limpia. 0 conexiones en puertos de riesgo."
            Write-SentinelLog $OkMsg "SUCCESS"
            $OkMsg | Out-File $NetLogFile -Append -Encoding UTF8
        }
    }
    catch {
        Write-SentinelLog "Error ejecutando Auditoria de Red: $($_.Exception.Message)" "ERROR"
    }
}

# --- 9. Exportación HTML ---
function Export-SentinelHtmlReport {
    $HtmlPath = Join-Path $LogDir "Sentinel_Report_$Timestamp.html"
    
    $CSS = @"
    <style>
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #121212; color: #E0E0E0; margin: 0; padding: 20px; }
        h1, h2, h3 { color: #FFFFFF; }
        .header { border-bottom: 2px solid #00ADB5; padding-bottom: 10px; margin-bottom: 20px; }
        .summary-container { display: flex; gap: 15px; margin-bottom: 30px; flex-wrap: wrap; }
        .card { background-color: #1E1E1E; padding: 10px 15px; border-radius: 8px; border-left: 4px solid #393E46; flex: 1; min-width: 100px; box-shadow: 0 4px 6px rgba(0,0,0,0.3); word-wrap: break-word; overflow: hidden; }
        .card h3 { margin-top: 0; font-size: 12px; color: #AAAAAA; text-transform: uppercase; word-wrap: break-word; hyphens: auto; }
        .card .value { font-size: 20px; font-weight: bold; color: #00ADB5; word-wrap: break-word; }
        .card.success { border-left-color: #00C851; }
        .card.warning { border-left-color: #ffbb33; }
        .card.danger { border-left-color: #ff4444; }
        table { width: 100%; border-collapse: collapse; margin-top: 10px; margin-bottom: 30px; background-color: #1E1E1E; border-radius: 8px; overflow: hidden; box-shadow: 0 4px 6px rgba(0,0,0,0.3); }
        th, td { padding: 12px 15px; text-align: left; border-bottom: 1px solid #333; word-wrap: break-word; overflow-wrap: break-word; max-width: 250px; white-space: normal; }
        th { background-color: #2D2D2D; color: #00ADB5; text-transform: uppercase; font-size: 13px; }
        tr:hover { background-color: #252525; }
        .no-data { padding: 20px; text-align: center; color: #00C851; font-style: italic; background-color: #1E1E1E; border-radius: 8px; }
    </style>
"@

    $ServicesTable = if ($Script:ReportServices.Count -gt 0) { $Script:ReportServices | ConvertTo-Html -Fragment } else { "<div class='no-data'>&#9989; No se detectaron anomal&iacute;as en los servicios.</div>" }
    $EventsTable = if ($Script:ReportEvents.Count -gt 0) { $Script:ReportEvents | ConvertTo-Html -Fragment } else { "<div class='no-data'>&#9989; No se detectaron eventos cr&iacute;ticos recientes.</div>" }
    $NetworkTable = if ($Script:ReportNetwork.Count -gt 0) { $Script:ReportNetwork | ConvertTo-Html -Fragment } else { "<div class='no-data'>&#9989; No se detectaron conexiones de red sospechosas.</div>" }

    $SvcsCardClass = if ($Script:ServiceAnomalies -gt 0) { "warning" } else { "success" }
    $EvtsCardClass = if ($Script:CriticalEvents -gt 10) { "danger" } elseif ($Script:CriticalEvents -gt 0) { "warning" } else { "success" }
    $NetCardClass = if ($Script:SuspiciousConnections -gt 0) { "danger" } else { "success" }

    $Html = @"
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <title>Reporte de Sentinel Apex - $($env:COMPUTERNAME)</title>
    $CSS
</head>
<body>
    <div class="header">
        <h1>&#128302; Sentinel V5 "Apex" - Reporte de Auditor&iacute;a</h1>
        <p><strong>Equipo:</strong> $($env:COMPUTERNAME) | <strong>Fecha:</strong> $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')</p>
    </div>

    <h2>Resumen Ejecutivo</h2>
    <div class="summary-container">
        <div class="card">
            <h3>Archivos Analizados</h3>
            <div class="value">$Script:TotalAnalyzed</div>
        </div>
        <div class="card">
            <h3>Archivos Eliminados</h3>
            <div class="value">$Script:DeletedCount</div>
        </div>
        <div class="card success">
            <h3>Espacio Recuperado</h3>
            <div class="value">$SavedMB MB</div>
        </div>
        <div class="card $SvcsCardClass">
            <h3>Fallas de Servicios</h3>
            <div class="value">$Script:ServiceAnomalies</div>
        </div>
        <div class="card $NetCardClass">
            <h3>Conexiones de Riesgo</h3>
            <div class="value">$Script:SuspiciousConnections</div>
        </div>
    </div>

    <h2>Auditor&iacute;a de Servicios</h2>
    $ServicesTable

    <h2>Eventos Cr&iacute;ticos del Sistema (&Uacute;ltimas 4h)</h2>
    $EventsTable

    <h2>Auditor&iacute;a de Red (TCP)</h2>
    $NetworkTable

</body>
</html>
"@

    $Html | Out-File $HtmlPath -Encoding UTF8
    return $HtmlPath
}


# --- 10. Metricas y Resumen Final ---
$DiskAfter = (Get-PSDrive C).Free
$SavedMB = [Math]::Round(($DiskAfter - $DiskBefore) / 1MB, 2)
if ($SavedMB -lt 0) { $SavedMB = 0 }

Write-Host "`n" + ("=" * 50) -ForegroundColor Cyan
Write-SentinelLog "RESUMEN EJECUTIVO" "SUCCESS"
Write-SentinelLog "Total Analizados:  $Script:TotalAnalyzed"
Write-SentinelLog "Total Eliminados:  $Script:DeletedCount"
Write-SentinelLog "Espacio Recuperado: $SavedMB MB" "SUCCESS"

if ($AuditServices) {
    Write-SentinelLog "Anomalias (Svcs):  $Script:ServiceAnomalies"
}
Write-SentinelLog "Eventos Criticos:  $Script:CriticalEvents"

if ($AuditNetwork) {
    Write-SentinelLog "Alerta Red (TCP):  $Script:SuspiciousConnections"
}

Write-SentinelLog "Evidencia General: $LogFile"

if ($AuditServices -and $Script:ServiceAnomalies -gt 0) {
    Write-SentinelLog "Log Auditoria Svcs: $ServicesLogFile"
}
if ($Script:CriticalEvents -gt 0) {
    Write-SentinelLog "Log Auditoria Evts: $EventsLogFile"
}
if ($AuditNetwork -and $Script:SuspiciousConnections -gt 0) {
    Write-SentinelLog "Log Auditoria Red:  $NetLogFile"
}

if ($ExportHtml) {
    $ReportPath = Export-SentinelHtmlReport
    Write-SentinelLog "Reporte HTML Gen:  $ReportPath" "SUCCESS"
    if ($OpenReport) {
        Invoke-Item $ReportPath
    }
}

Write-Host ("=" * 50) -ForegroundColor Cyan