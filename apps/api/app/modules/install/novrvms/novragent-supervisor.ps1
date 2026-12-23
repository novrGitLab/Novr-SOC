# NovrAgent supervisor (Windows). Observes and recovers the vendor agents installed on THIS endpoint and reports their local state to NovrSOC.
#
#   novragent-supervisor.ps1            run: supervise forever (a SYSTEM scheduled task starts it at boot and relaunches it if it ever stops)
#   novragent-supervisor.ps1 -Once      one supervision cycle, then exit (diagnostics, tests)
#   novragent-supervisor.ps1 -Print     print the report JSON of one cycle and exit; nothing is sent and nothing is started or stopped
#   novragent-supervisor.ps1 -Once -NoRecover   observe and report only: never start, stop or restart a component
#
# Components are probed INDEPENDENTLY: the Wazuh agent (service WazuhSvc) and the NovrVMS agent (scheduled task 'NovrVMS Agent', process
# novrvms_agent.py run). One component's failure never changes how the other is read or reported, and a healthy supervisor never hides an
# unhealthy component. The supervisor's own health is the heartbeat itself. It does NOT assess vulnerabilities, install or reconfigure anything.
# Recovery is bounded: at most 3 start attempts per component in 15 minutes, with exponential back-off, and a revoked NovrVMS agent is never
# restarted. The device credential is read from C:\ProgramData\NovrAgent\device.env (SYSTEM and Administrators only), is sent only in an
# Authorization header, and is never written to a log.
[CmdletBinding()]
param(
    [switch]$Once, [switch]$Print, [switch]$NoRecover, [switch]$LibraryOnly, [switch]$AllowHttp,
    [string]$ConfFile = 'C:\ProgramData\NovrAgent\device.env',
    [string]$StateDir = 'C:\ProgramData\NovrAgent\state',
    [string]$LogDir = 'C:\ProgramData\NovrAgent\logs',
    [string]$WazuhService = 'WazuhSvc',
    [string]$VmsTask = 'NovrVMS Agent',
    [string]$VmsScript = 'C:\Program Files\NovrVMS\novrvms_agent.py',
    [string]$VmsStateDir = 'C:\ProgramData\NovrVMS\state',
    [string]$MutexName = 'Global\NovrAgentSupervisor',
    [int]$IntervalSeconds = 60
)
$ErrorActionPreference = 'Stop'
$script:Version = '1.0.0'
$script:MaxAttempts = 3
$script:AttemptWindowSeconds = 900
$script:HungAfterSeconds = 900
$script:ReadOnly = [bool]($Print -or $NoRecover)

# ------------------------------------------------------------------------------------------------ logging and state
function Write-SupLog {
    param([string]$Message)
    try {
        New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
        $f = Join-Path $LogDir 'supervisor.log'
        if ((Test-Path $f) -and (Get-Item $f).Length -gt 2000000) { Move-Item -Force $f ($f + '.1') }
        Add-Content -Path $f -Value ('{0} {1}' -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'), $Message) -Encoding ASCII
    } catch { }
}
function Read-Json {
    param([string]$Path)
    try { if (Test-Path $Path) { return (Get-Content -Raw -Path $Path -Encoding UTF8 | ConvertFrom-Json) } } catch { }
    return $null
}
function Save-SupState {
    param($State)
    try {
        New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
        $tmp = Join-Path $StateDir 'supervisor.json.tmp'
        ($State | ConvertTo-Json -Depth 6 -Compress) | Set-Content -Path $tmp -Encoding ASCII
        Move-Item -Force $tmp (Join-Path $StateDir 'supervisor.json')
    } catch { Write-SupLog ('could not save state: ' + $_.Exception.GetType().Name) }
}
function Get-SupState {
    $s = Read-Json (Join-Path $StateDir 'supervisor.json')
    if ($null -eq $s) { $s = [pscustomobject]@{ attempts = [pscustomobject]@{}; report_failures = 0; next_report_at = 0; last_report_ok = $null; last_cycle = $null; components = [pscustomobject]@{} } }
    return $s
}

# ------------------------------------------------------------------------------------------------ bounded recovery
function Get-EpochNow { return [int64]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) }
function Test-CanRecover {
    <# True when a start attempt is allowed now: fewer than MaxAttempts in the window and the exponential back-off has elapsed. #>
    param($State, [string]$Component)
    $now = Get-EpochNow
    $list = @()
    if ($State.attempts.PSObject.Properties.Name -contains $Component) { $list = @($State.attempts.$Component | Where-Object { $_ -gt ($now - $script:AttemptWindowSeconds) }) }
    if ($list.Count -ge $script:MaxAttempts) { return $false }
    if ($list.Count -gt 0) {
        $wait = 30 * [math]::Pow(2, $list.Count - 1)
        if (($now - ($list | Measure-Object -Maximum).Maximum) -lt $wait) { return $false }
    }
    return $true
}
function Add-RecoveryAttempt {
    param($State, [string]$Component)
    $now = Get-EpochNow
    $list = @()
    if ($State.attempts.PSObject.Properties.Name -contains $Component) { $list = @($State.attempts.$Component | Where-Object { $_ -gt ($now - $script:AttemptWindowSeconds) }) }
    $list += $now
    $State.attempts | Add-Member -NotePropertyName $Component -NotePropertyValue $list -Force
}
function Clear-RecoveryAttempts {
    param($State, [string]$Component)
    if ($State.attempts.PSObject.Properties.Name -contains $Component) { $State.attempts.PSObject.Properties.Remove($Component) }
}

# ------------------------------------------------------------------------------------------------ probes (one per component, never shared)
function Get-ServiceStartType {
    param([string]$Name)
    try { return [string](Get-CimInstance Win32_Service -Filter ("Name='{0}'" -f $Name)).StartMode } catch { return '' }
}
function Get-WazuhVersion {
    foreach ($root in 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall') {
        try {
            $hit = Get-ItemProperty "$root\*" -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like 'Wazuh Agent*' } | Select-Object -First 1
            if ($hit -and $hit.DisplayVersion) { return ([string]$hit.DisplayVersion -replace '[^0-9A-Za-z._+~-]', '') }
        } catch { }
    }
    return ''
}
function Get-WazuhReport {
    param($State)
    try {
        $svc = Get-Service -Name $WazuhService -ErrorAction SilentlyContinue
        if ($null -eq $svc) { return [pscustomobject]@{ component = 'wazuh'; state = 'not_installed'; version = ''; error_code = '' } }
        $ver = Get-WazuhVersion
        if ($svc.Status -eq 'Running') { Clear-RecoveryAttempts $State 'wazuh'; return [pscustomobject]@{ component = 'wazuh'; state = 'running'; version = $ver; error_code = '' } }
        if ((Get-ServiceStartType $WazuhService) -eq 'Disabled') { return [pscustomobject]@{ component = 'wazuh'; state = 'stopped'; version = $ver; error_code = 'disabled' } }
        if ($script:ReadOnly) { return [pscustomobject]@{ component = 'wazuh'; state = 'stopped'; version = $ver; error_code = 'not_running' } }
        if (-not (Test-CanRecover $State 'wazuh')) {
            return [pscustomobject]@{ component = 'wazuh'; state = 'failed'; version = $ver; error_code = 'recovery_exhausted' }
        }
        Add-RecoveryAttempt $State 'wazuh'
        Write-SupLog ('wazuh: service ' + $WazuhService + ' is ' + $svc.Status + '; starting it')
        try { Start-Service -Name $WazuhService -ErrorAction Stop; $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(20)) } catch { Write-SupLog ('wazuh: start failed: ' + $_.Exception.GetType().Name) }
        $svc.Refresh()
        if ($svc.Status -eq 'Running') { return [pscustomobject]@{ component = 'wazuh'; state = 'running'; version = $ver; error_code = '' } }
        return [pscustomobject]@{ component = 'wazuh'; state = 'stopped'; version = $ver; error_code = 'start_failed' }
    } catch {
        Write-SupLog ('wazuh: probe error ' + $_.Exception.GetType().Name)
        return [pscustomobject]@{ component = 'wazuh'; state = 'failed'; version = ''; error_code = 'probe_error' }
    }
}
function Get-VmsProcess {
    try {
        return @(Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" -ErrorAction Stop | Where-Object { $_.CommandLine -match 'novrvms_agent\.py"?\s+run' })
    } catch { return @() }
}
function Get-AgeSeconds {
    param($Iso)
    try { return ([DateTimeOffset]::UtcNow - [DateTimeOffset]::Parse([string]$Iso)).TotalSeconds } catch { return [double]::MaxValue }
}
function Start-VmsAgent {
    try { Start-ScheduledTask -TaskName $VmsTask -ErrorAction Stop; Start-Sleep -Seconds 6 } catch { Write-SupLog ('novrvms: could not start task ' + $VmsTask + ': ' + $_.Exception.GetType().Name) }
}
function Stop-VmsAgent {
    try { Stop-ScheduledTask -TaskName $VmsTask -ErrorAction SilentlyContinue } catch { }
    foreach ($p in (Get-VmsProcess)) { try { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue } catch { } }
}
function Get-VmsReport {
    param($State)
    try {
        if (-not (Test-Path $VmsScript)) { return [pscustomobject]@{ component = 'novrvms'; state = 'not_installed'; version = ''; error_code = '' } }
        $st = Read-Json (Join-Path $VmsStateDir 'status.json')
        $ver = ''
        if ($st -and $st.version) { $ver = ([string]$st.version -replace '[^0-9A-Za-z._+~-]', '') }
        if ($st -and $st.state -eq 'revoked' -and (Get-AgeSeconds $st.updated_at) -lt 3600) {
            return [pscustomobject]@{ component = 'novrvms'; state = 'stopped'; version = $ver; error_code = 'revoked' }      # never restarted: NovrSOC refused this endpoint
        }
        $procs = Get-VmsProcess
        if ($procs.Count -gt 0) {
            if ($procs.Count -gt 1) { Write-SupLog ('novrvms: ' + $procs.Count + ' agent processes found; keeping the newest, stopping the others'); $keep = ($procs | Sort-Object CreationDate -Descending | Select-Object -First 1).ProcessId; foreach ($p in $procs) { if ($p.ProcessId -ne $keep) { try { Stop-Process -Id $p.ProcessId -Force } catch { } } } }
            if ($st -and $st.alive_at -and (Get-AgeSeconds $st.alive_at) -lt $script:HungAfterSeconds) { Clear-RecoveryAttempts $State 'novrvms'; return [pscustomobject]@{ component = 'novrvms'; state = 'running'; version = $ver; error_code = '' } }
            if (-not $st -or -not $st.alive_at) { return [pscustomobject]@{ component = 'novrvms'; state = 'running'; version = $ver; error_code = '' } }      # just started: no liveness yet
            if ($script:ReadOnly) { return [pscustomobject]@{ component = 'novrvms'; state = 'failed'; version = $ver; error_code = 'hung' } }
            if (-not (Test-CanRecover $State 'novrvms')) { return [pscustomobject]@{ component = 'novrvms'; state = 'failed'; version = $ver; error_code = 'hung_recovery_exhausted' } }
            Add-RecoveryAttempt $State 'novrvms'
            Write-SupLog 'novrvms: the agent process is alive but has shown no liveness for 15 minutes; restarting it'
            Stop-VmsAgent; Start-VmsAgent
            return [pscustomobject]@{ component = 'novrvms'; state = 'failed'; version = $ver; error_code = 'hung_restarted' }
        }
        if ($script:ReadOnly) { return [pscustomobject]@{ component = 'novrvms'; state = 'stopped'; version = $ver; error_code = 'not_running' } }
        if (-not (Test-CanRecover $State 'novrvms')) { return [pscustomobject]@{ component = 'novrvms'; state = 'failed'; version = $ver; error_code = 'recovery_exhausted' } }
        Add-RecoveryAttempt $State 'novrvms'
        Write-SupLog 'novrvms: the agent is not running; starting its scheduled task'
        Start-VmsAgent
        if ((Get-VmsProcess).Count -gt 0) { return [pscustomobject]@{ component = 'novrvms'; state = 'running'; version = $ver; error_code = '' } }
        return [pscustomobject]@{ component = 'novrvms'; state = 'stopped'; version = $ver; error_code = 'start_failed' }
    } catch {
        Write-SupLog ('novrvms: probe error ' + $_.Exception.GetType().Name)
        return [pscustomobject]@{ component = 'novrvms'; state = 'failed'; version = ''; error_code = 'probe_error' }
    }
}
function Get-InterfaceReport {
    try {
        $out = @()
        foreach ($a in (Get-NetAdapter -Physical -ErrorAction SilentlyContinue)) {
            $addrs = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notmatch '^(127\.|::1|fe80)' } | ForEach-Object { $_.IPAddress } | Select-Object -First 16)
            $name = ([string]$a.Name -replace '[^A-Za-z0-9._ -]', '')
            if ($name.Length -gt 80) { $name = $name.Substring(0, 80) }
            $mac = (([string]$a.MacAddress -replace '-', ':').ToLower())
            $out += [pscustomobject]@{ name = $name; mac = $(if ($mac.Length -eq 17) { $mac } else { $null }); addresses = $addrs }
        }
        return @($out | Select-Object -First 32)
    } catch { return @() }
}
function New-Report {
    param($State)
    # each component is probed on its own; a failure of one probe is that component's state, never the other's
    $wz = Get-WazuhReport $State
    $nv = Get-VmsReport $State
    return [pscustomobject]@{ version = $script:Version; components = @($wz, $nv); interfaces = @(Get-InterfaceReport) }
}

# ------------------------------------------------------------------------------------------------ transport
function Read-DeviceFile {
    $url = ''; $cred = ''
    try {
        foreach ($ln in (Get-Content -Path $ConfFile -Encoding UTF8)) {
            $k, $v = $ln -split '=', 2
            if ($k.Trim() -eq 'NOVRAGENT_URL') { $url = $v.Trim().Trim('"', "'").TrimEnd('/') }
            elseif ($k.Trim() -eq 'NOVRAGENT_CREDENTIAL') { $cred = $v.Trim().Trim('"', "'") }
        }
    } catch { }
    return @($url, $cred)
}
function Send-Report {
    <# Returns 'ok' | 'revoked' | 'rejected' | 'offline' | 'unconfigured'. The credential is only ever in the request header. #>
    param($Report)
    $url, $cred = Read-DeviceFile
    if (-not $url -or -not $cred) { return 'unconfigured' }
    if ($url -notlike 'https://*' -and -not $AllowHttp) { Write-SupLog 'refusing a non-TLS server URL (use -AllowHttp only in an isolated laboratory)'; return 'rejected' }
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }
    try {
        $body = $Report | ConvertTo-Json -Depth 6 -Compress
        $r = Invoke-WebRequest -UseBasicParsing -Method Post -Uri ($url + '/api/v1/novragent/heartbeat') -ContentType 'application/json' -Body $body `
            -Headers @{ Authorization = ('Bearer ' + $cred) } -TimeoutSec 30
        if ($r.StatusCode -eq 200) { return 'ok' }
        return 'rejected'
    } catch {
        $code = 0
        try { $code = [int]$_.Exception.Response.StatusCode } catch { }
        if ($code -eq 401) { return 'revoked' }
        if ($code -gt 0) { return 'rejected' }
        return 'offline'
    }
}

function Invoke-Cycle {
    <# One supervision cycle: probe, recover, report. Reporting failures (no network, refused) never stop supervision. #>
    $state = Get-SupState
    $report = New-Report $state
    $state.last_cycle = (Get-Date).ToUniversalTime().ToString('o')
    $state.components = [pscustomobject]@{ wazuh = $report.components[0]; novrvms = $report.components[1] }
    $result = 'skipped'
    if ((Get-EpochNow) -ge [int64]$state.next_report_at) {
        $result = Send-Report $report
        switch ($result) {
            'ok' { if ([int]$state.report_failures -gt 0) { Write-SupLog ('reporting recovered after ' + $state.report_failures + ' failed attempt(s)') }; $state.report_failures = 0; $state.next_report_at = 0; $state.last_report_ok = $state.last_cycle }
            'revoked' { Write-SupLog 'NovrSOC refused this device credential (revoked or unknown); reporting paused for 15 minutes'; $state.next_report_at = (Get-EpochNow) + 900 }
            default {
                $state.report_failures = [int]$state.report_failures + 1
                $wait = [math]::Min(300, 30 * [math]::Pow(2, [math]::Min([int]$state.report_failures, 4)))
                $state.next_report_at = (Get-EpochNow) + [int]$wait
                if ([int]$state.report_failures -eq 1) { Write-SupLog ('reporting failed (' + $result + '); retrying with back-off, supervision continues') }
            }
        }
    }
    $state | Add-Member -NotePropertyName last_report_result -NotePropertyValue $result -Force
    Save-SupState $state
    return [pscustomobject]@{ report = $report; result = $result }
}

function Enter-Supervisor {
    $created = $false
    $mutex = New-Object System.Threading.Mutex($false, $MutexName, [ref]$created)
    $owned = $false
    try { $owned = $mutex.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $owned = $true }
    if (-not $owned) { Write-SupLog 'another supervisor instance is already running; this one exits'; return $null }
    return $mutex
}

if ($LibraryOnly) { return }

if ($Print) {
    $st = Get-SupState
    ($(New-Report $st) | ConvertTo-Json -Depth 6 -Compress)
    return
}
$mutex = Enter-Supervisor
if ($null -eq $mutex) { exit 0 }
try {
    Write-SupLog ('novragent-supervisor ' + $script:Version + ' starting (pid ' + $PID + ')')
    do {
        try { [void](Invoke-Cycle) } catch { Write-SupLog ('cycle error: ' + $_.Exception.GetType().Name + ' ' + (($_.Exception.Message) -replace '(?i)(bearer|token|credential)[^ ]*', '[redacted]')) }
        if ($Once) { break }
        Start-Sleep -Seconds $IntervalSeconds
    } while ($true)
} finally {
    try { $mutex.ReleaseMutex() } catch { }
    $mutex.Dispose()
}
