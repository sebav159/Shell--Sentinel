<#
.SYNOPSIS
    Sentinel V5 "Apex" - Motor de Mantenimiento Unificado.
.DESCRIPTION
    Combinación de streaming de bajo consumo, progreso optimizado por bloques,
    manejo de concurrencia de logs y auditoría de seguridad real.
#>

[CmdletBinding(SupportsShouldProcess, ConfirmImpact='Medium')]
param(
    [int]$MinFileAgeMinutes = 15,
    [switch]$DetailedLog,
    [switch]$Force,
    [switch]$AuditServices,
    [switch]$AuditNetwork,
    [string[]]$ExcludeServices = @('sppsvc', 'edgeupdate', 'WaaSMedicSvc')
)

# --- 1. Configuración de Entorno (Optimización Inicial) ---
$Timestamp  = Get-Date -Format "yyyyMMdd_HHmmss"
$LogDir     = Join-Path $env:SystemDrive "Logs\Sentinel"
$LogFile    = Join-Path $LogDir "Sentinel_$Timestamp.log"
$Targets    = @($env:TEMP, "C:\Windows\Temp")

# Exclusiones Optimizadas (Regex Unificado)
$ExclusionRegex = '(\.log$|\.etl$|\.evtx$|\.dat$|\.tmp$|\.cache$|\.bak$|-lock-)'

# Inicialización de Contadores
$Script:DeletedCount = 0
$Script:LockedCount  = 0
$Script:TotalAnalyzed = 0
$Script:ServiceAnomalies = 0
$Script:CriticalEvents = 0
$Script:SuspiciousConnections = 0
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
    
    $Color = switch($Level){ "ERROR"{"Red"}; "WARN"{"Yellow"}; "SUCCESS"{"Green"}; Default{"Gray"} }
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

if (-not $AuditNetwork) {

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
                } catch {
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
} catch { Write-SentinelLog "Error en auditoría de red" "WARN" }

# --- 6. Auditoria de Servicios de Sistema ---
if ($AuditServices) {
    Write-SentinelLog "Iniciando Auditoria de Servicios..." "INFO"
    $ServicesLogFile = Join-Path $LogDir "ServicesAudit_$Timestamp.log"
    "--- DETALLE DE AUDITORIA DE SERVICIOS $Timestamp ---" | Out-File $ServicesLogFile -Encoding UTF8

    try {
        # 1. Analizar estado anomalo vs configuracion automatica
        $AnomalyFound = $false
        Get-CimInstance Win32_Service | Where-Object { $_.StartMode -eq 'Auto' -and $_.State -ne 'Running' -and $_.Name -notin $ExcludeServices } | ForEach-Object {
            $AnomalyFound = $true
            $Script:ServiceAnomalies++
            $Msg = "CONFLICTO: Servicio automatico detenido - $($_.Name) ($($_.DisplayName))"
            Write-SentinelLog $Msg "WARN"
            $Msg | Out-File $ServicesLogFile -Append -Encoding UTF8
            
            try {
                Start-Service -Name $_.Name -ErrorAction Stop
                $RecMsg = "  -> RECUPERADO: Servicio reiniciado exitosamente."
                Write-SentinelLog $RecMsg "SUCCESS"
                $RecMsg | Out-File $ServicesLogFile -Append -Encoding UTF8
            } catch {
                $ErrMsg = "  -> FALLO RECUPERACION: $($_.Exception.Message)"
                Write-SentinelLog $ErrMsg "ERROR"
                $ErrMsg | Out-File $ServicesLogFile -Append -Encoding UTF8
            }
        }

        # 2. Analizar bloqueos ("Pending")
        Get-Service -Exclude $ExcludeServices | Where-Object { $_.Status -match 'Pending' } | ForEach-Object {
            $AnomalyFound = $true
            $Script:ServiceAnomalies++
            $Msg = "ANOMALIA: Servicio atascado en estado $($_.Status) - $($_.Name) ($($_.DisplayName))"
            Write-SentinelLog $Msg "ERROR"
            $Msg | Out-File $ServicesLogFile -Append -Encoding UTF8
        }

        # 3. Analizar eventos recientes de fallos (EventLog)
        # 3. Analizar eventos recientes de fallos (EventLog) integrado por defecto
        Write-SentinelLog "Chequeando errores recientes de SCM en EventLog..." "INFO"
        $TimeLimit = (Get-Date).AddHours(-4) # Reducido a 4 horas para mostrar conflictos muy recientes
        $ScmErrors = Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'; Id=@(7000,7001,7002); StartTime=$TimeLimit} -ErrorAction SilentlyContinue
        if ($ScmErrors) {
            # Evitamos repetir errores del mismo servicio
            $ScmErrors | Select-Object -Unique Message | ForEach-Object {
                $AnomalyFound = $true
                $Script:ServiceAnomalies++
                $EvtMsg = "EVENTLOG CRITICO: $($_.Message.Replace("`n", ' ').Replace("`r", ''))"
                Write-SentinelLog "Registrado fallo de sistema en log (Ver detalle en log especifico)." "WARN"
                $EvtMsg | Out-File $ServicesLogFile -Append -Encoding UTF8
            }
        }

        if (-not $AnomalyFound) {
            $OkMsg = "Auditoria de servicios: Todo estable. 0 anomalias o conflictos detectados."
            Write-SentinelLog $OkMsg "SUCCESS"
            $OkMsg | Out-File $ServicesLogFile -Append -Encoding UTF8
        } else {
            Write-SentinelLog "Reporte de servicios completo exportado en log seguro." "WARN"
        }
    } catch {
        Write-SentinelLog "Error ejecutando Auditoria de Servicios: $($_.Exception.Message)" "ERROR"
    }
}

# --- 7. Auditoria Global Event Viewer ---
Write-SentinelLog "Iniciando Escaner de Eventos Criticos (24hs)..." "INFO"
$EventsLogFile = Join-Path $LogDir "EventViewerAudit_$Timestamp.log"
"--- REPORTE EVENT VIEWER (CRITICOS Y ERRORES) $Timestamp ---" | Out-File $EventsLogFile -Encoding UTF8

try {
    $TimeLimit = (Get-Date).AddHours(-24)
    $EventsFound = Get-WinEvent -FilterHashtable @{LogName=@('System','Application'); Level=@(1,2); StartTime=$TimeLimit} -ErrorAction SilentlyContinue

    if ($EventsFound) {
        $Script:CriticalEvents = $EventsFound.Count
        Write-SentinelLog "Se encontraron $($EventsFound.Count) eventos criticos/errores en logs (24h)." "WARN"
        
        $EventsFound | ForEach-Object {
            $LogLine = "[$($_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'))] [FUENTE: $($_.ProviderName)] [NIVEL: $($_.LevelDisplayName)]`nMENSAJE: $($_.Message.Replace("`n", ' ').Replace("`r", ''))`n--------------------------------------------------"
            $LogLine | Out-File $EventsLogFile -Append -Encoding UTF8
        }
        Write-SentinelLog "Eventos exportados al log especifico." "INFO"
    } else {
        $OkMsg = "Visor de Eventos limpio. 0 errores criticos en las ultimas 24hs."
        Write-SentinelLog $OkMsg "SUCCESS"
        $OkMsg | Out-File $EventsLogFile -Append -Encoding UTF8
    }
} catch {
    Write-SentinelLog "Error ejecutando Escaner de Eventos: $($_.Exception.Message)" "ERROR"
}

} # Fin del bloque base no-red

# --- 8. Auditoria Inteligente de Red (TCP) ---
if ($AuditNetwork) {
    Write-SentinelLog "Iniciando Cazador de Conexiones Sospechosas (TCP)..." "INFO"
    $NetLogFile = Join-Path $LogDir "NetworkAudit_$Timestamp.log"
    "--- REPORTE DE CONEXIONES TCP SOSPECHOSAS $Timestamp ---" | Out-File $NetLogFile -Encoding UTF8

    try {
        $SuspiciousPorts = @(1337, 31337, 4444, 4445, 666, 21, 23, 6667)
        $Connections = @(Get-NetTCPConnection -State Established,Listen -ErrorAction SilentlyContinue | Where-Object {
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
                } catch {}

                $LogLine = "[ESTADO: $($_.State)] [PROCESO: $ProcName (PID: $($_.OwningProcess))]`n  -> IP Local: $($_.LocalAddress):$($_.LocalPort)`n  -> IP Remota: $($_.RemoteAddress):$($_.RemotePort)`n--------------------------------------------------"
                $LogLine | Out-File $NetLogFile -Append -Encoding UTF8
            }
            Write-SentinelLog "Evidencia de red exportada para analisis forense." "WARN"
        } else {
            $OkMsg = "Auditoria de Red limpia. 0 conexiones en puertos de riesgo."
            Write-SentinelLog $OkMsg "SUCCESS"
            $OkMsg | Out-File $NetLogFile -Append -Encoding UTF8
        }
    } catch {
        Write-SentinelLog "Error ejecutando Auditoria de Red: $($_.Exception.Message)" "ERROR"
    }
}

# --- 9. Metricas y Resumen Final ---
$DiskAfter = (Get-PSDrive C).Free
$SavedMB = [Math]::Round(($DiskAfter - $DiskBefore) / 1MB, 2)
if ($SavedMB -lt 0) { $SavedMB = 0 }

Write-Host "`n" + ("="*50) -ForegroundColor Cyan
Write-SentinelLog "RESUMEN EJECUTIVO" "SUCCESS"
if (-not $AuditNetwork) {
    Write-SentinelLog "Total Analizados:  $Script:TotalAnalyzed"
    Write-SentinelLog "Total Eliminados:  $Script:DeletedCount"
    Write-SentinelLog "Bloqueados/Uso:    $Script:LockedCount"
    if ($AuditServices) {
        Write-SentinelLog "Anomalias (Svcs):  $Script:ServiceAnomalies"
    }
    Write-SentinelLog "Eventos Criticos:  $Script:CriticalEvents"
}
if ($AuditNetwork) {
    Write-SentinelLog "Alerta Red (TCP):  $Script:SuspiciousConnections"
}
if (-not $AuditNetwork) {
    Write-SentinelLog "Espacio Recuperado: $SavedMB MB" "SUCCESS"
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
Write-Host ("="*50) -ForegroundColor Cyan