# NovrAgent endpoint components installer (Windows 10 / Server 2016 or newer): the NovrVMS assessment agent and the NovrAgent supervisor.
# Run in an ELEVATED PowerShell from the folder that holds novrvms_agent.py and novragent-supervisor.ps1 (the NovrAgent installer does this for you).
#
#   install-windows.ps1              install, or repair/upgrade an existing installation (safe to run again: nothing is duplicated)
#   install-windows.ps1 -Update      download the current agent files from NovrSOC (SHA-256 verified against its manifest), then install them
#   install-windows.ps1 -CheckOnly   change nothing; report the health of each component
#
# Requirements: a MACHINE-WIDE Python 3.8+ (python.exe that SYSTEM can run: not the Microsoft Store stub and not a per-user install) and the
# NovrAgent device file C:\ProgramData\NovrAgent\device.env written at enrollment. This installer does not touch the Wazuh agent.
# Two SYSTEM scheduled tasks are registered (a scheduled task, not a Windows service: see docs/public/NOVRAGENT_WINDOWS.md for why):
#   'NovrVMS Agent'        runs novrvms_agent.py run: boot trigger + a 10 minute repeat (a second copy exits at once), battery-safe, restarts on failure
#   'NovrAgent Supervisor' runs novragent-supervisor.ps1: boot trigger + a 5 minute repeat, watches Wazuh and NovrVMS independently
# Windows remediation is NOT supported: findings carry a manual remediation path.
[CmdletBinding()]
param(
    [switch]$Update, [switch]$CheckOnly, [switch]$NoStart, [switch]$LibraryOnly,
    [string]$SourceDir = '',
    [string]$VmsBin = 'C:\Program Files\NovrVMS',
    [string]$VmsConf = 'C:\ProgramData\NovrVMS',
    [string]$AgentBin = 'C:\Program Files\NovrAgent',
    [string]$AgentHome = 'C:\ProgramData\NovrAgent',
    [string]$TaskSuffix = '',
    [string]$PythonPath = ''
)
$ErrorActionPreference = 'Stop'
$VmsTaskName = 'NovrVMS Agent' + $TaskSuffix
$SupTaskName = 'NovrAgent Supervisor' + $TaskSuffix
$Files = 'novrvms_agent.py', 'novragent-supervisor.ps1', 'install-windows.ps1', 'uninstall-windows.ps1'

function Test-Admin { return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }

function Find-Python {
    <# A python.exe SYSTEM can run: >= 3.8, not the Microsoft Store stub, not under a user profile. Returns the full path or $null. #>
    $cands = @()
    foreach ($c in (Get-Command python.exe -All -ErrorAction SilentlyContinue)) { $cands += $c.Source }
    foreach ($key in 'HKLM:\SOFTWARE\Python\PythonCore', 'HKLM:\SOFTWARE\WOW6432Node\Python\PythonCore') {
        foreach ($v in (Get-ChildItem $key -ErrorAction SilentlyContinue)) {
            $ip = Get-ItemProperty (Join-Path $v.PSPath 'InstallPath') -ErrorAction SilentlyContinue
            if ($ip -and $ip.ExecutablePath) { $cands += $ip.ExecutablePath }
            elseif ($ip -and $ip.'(default)') { $cands += (Join-Path $ip.'(default)' 'python.exe') }
        }
    }
    foreach ($p in ($cands | Select-Object -Unique)) {
        if (-not $p -or -not (Test-Path $p)) { continue }
        if ($p -like '*\WindowsApps\*') { continue }
        if ($p -like "$env:SystemDrive\Users\*") { continue }
        try {
            $ok = & $p -c "import sys; print(1 if sys.version_info >= (3, 8) else 0)" 2>$null
            if ("$ok".Trim() -eq '1') { return $p }
        } catch { }
    }
    return $null
}

function Set-ProtectedAcl {
    <# SYSTEM and Administrators full control; optionally Users read and execute. Inheritance removed. Never any user-writable access to anything SYSTEM runs. #>
    param([string]$Path, [switch]$UsersRead)
    $grants = @('SYSTEM:(OI)(CI)F', 'BUILTIN\Administrators:(OI)(CI)F')
    if ($UsersRead) { $grants += 'BUILTIN\Users:(OI)(CI)RX' }
    & icacls.exe $Path /inheritance:r /grant:r @grants | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed for $Path" }
}
function Test-NoUserWrite {
    param([string]$Path)
    $bad = @()
    foreach ($ace in (Get-Acl $Path).Access) {
        if ($ace.AccessControlType -ne 'Allow') { continue }
        $who = [string]$ace.IdentityReference
        if ($who -match '^(NT AUTHORITY\\SYSTEM|BUILTIN\\Administrators|NT SERVICE\\TrustedInstaller)$') { continue }
        if ($ace.FileSystemRights -band ([Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership')) { $bad += $who }
    }
    return ($bad.Count -eq 0)
}

function New-RepeatTrigger {
    param([int]$Minutes)
    return (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes $Minutes) -RepetitionDuration (New-TimeSpan -Days 3650))
}
function New-AgentTaskSettings {
    # Battery-safe (a laptop must keep being assessed on battery), single instance, restart on failure, never time-limited.
    return New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew `
        -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -DontStopOnIdleEnd
}
function Register-AgentTask {
    <# Idempotent: Register-ScheduledTask -Force replaces an existing definition, so repair and upgrade never leave a duplicate or an obsolete one. #>
    param([string]$Name, [string]$Execute, [string]$Arguments, [int]$RepeatMinutes, [string]$Description)
    $action = New-ScheduledTaskAction -Execute $Execute -Argument $Arguments
    $triggers = @((New-ScheduledTaskTrigger -AtStartup), (New-RepeatTrigger $RepeatMinutes))
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $Name -Action $action -Trigger $triggers -Settings (New-AgentTaskSettings) -Principal $principal -Description $Description -Force | Out-Null
}

function Get-ComponentHealth {
    <# One line per component, each judged on its own evidence. Returns objects { Name; Ok; Detail }. #>
    $out = @()
    $wz = Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
    $out += [pscustomobject]@{ Name = 'Wazuh agent'; Ok = ($null -ne $wz -and $wz.Status -eq 'Running'); Detail = $(if ($null -eq $wz) { 'not installed (installed by the NovrAgent enrollment, not by this script)' } else { "service WazuhSvc is $($wz.Status)" }) }
    $vt = Get-ScheduledTask -TaskName $VmsTaskName -ErrorAction SilentlyContinue
    $vp = @(Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match 'novrvms_agent\.py"?\s+run' })
    $vs = $null; try { $vs = Get-Content -Raw (Join-Path $VmsConf 'state\status.json') -ErrorAction Stop | ConvertFrom-Json } catch { }
    $revoked = ($vs -and $vs.state -eq 'revoked')
    $out += [pscustomobject]@{ Name = 'NovrVMS agent'; Ok = ($vp.Count -ge 1 -and -not $revoked); Detail = $(if ($null -eq $vt) { 'scheduled task is not registered' } elseif ($revoked) { 'revoked by NovrSOC (re-enroll this endpoint)' } elseif ($vp.Count -ge 1) { "running (task state $($vt.State), $($vp.Count) process)" } else { "task state $($vt.State), no agent process" }) }
    $st = Get-ScheduledTask -TaskName $SupTaskName -ErrorAction SilentlyContinue
    $sup = $null; try { $sup = Get-Content -Raw (Join-Path $AgentHome 'state\supervisor.json') -ErrorAction Stop | ConvertFrom-Json } catch { }
    $fresh = $false; if ($sup -and $sup.last_cycle) { try { $fresh = (([DateTimeOffset]::UtcNow - [DateTimeOffset]::Parse([string]$sup.last_cycle)).TotalSeconds -lt 180) } catch { } }
    $out += [pscustomobject]@{ Name = 'NovrAgent supervisor'; Ok = ($null -ne $st -and $fresh); Detail = $(if ($null -eq $st) { 'scheduled task is not registered' } elseif ($fresh) { "running (task state $($st.State), last cycle $($sup.last_cycle))" } else { "task state $($st.State), no recent supervision cycle" }) }
    return $out
}
function Write-Health {
    $ok = $true
    foreach ($h in (Get-ComponentHealth)) {
        Write-Host ('[{0}] {1}: {2}' -f $(if ($h.Ok) { ' OK ' } else { 'FAIL' }), $h.Name, $h.Detail)
        if (-not $h.Ok -and $h.Name -ne 'Wazuh agent') { $ok = $false }
    }
    return $ok
}
function Wait-Healthy {
    param([int]$Seconds = 45)
    $until = (Get-Date).AddSeconds($Seconds)
    do {
        $bad = @(Get-ComponentHealth | Where-Object { -not $_.Ok -and $_.Name -ne 'Wazuh agent' })
        if ($bad.Count -eq 0) { return $true }
        Start-Sleep -Seconds 3
    } while ((Get-Date) -lt $until)
    return $false
}

function Invoke-Update {
    # Fetch the current files from the NovrSOC the device file names, verify every file against the manifest, then run the VERIFIED installer.
    $url = ''
    foreach ($ln in (Get-Content (Join-Path $AgentHome 'device.env') -Encoding UTF8)) { $k, $v = $ln -split '=', 2; if ($k.Trim() -eq 'NOVRAGENT_URL') { $url = $v.Trim().Trim('"', "'").TrimEnd('/') } }
    if (-not $url) { throw 'The device file has no NOVRAGENT_URL: enroll this endpoint first.' }
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }
    $work = Join-Path $env:TEMP ('novragent-update-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        $m = Invoke-RestMethod -Uri "$url/api/v1/install/novrvms/manifest"
        foreach ($f in $Files) {
            $dest = Join-Path $work $f
            Invoke-WebRequest -UseBasicParsing -Uri "$url/api/v1/install/novrvms/$f" -OutFile $dest
            if ((Get-FileHash $dest -Algorithm SHA256).Hash.ToLower() -ne $m.files.$f.sha256) { throw "Integrity check failed for ${f}: nothing was installed." }
        }
        Write-Host 'Downloaded files match the NovrSOC manifest (SHA-256).'
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $work 'install-windows.ps1') -SourceDir $work -VmsBin $VmsBin -VmsConf $VmsConf -AgentBin $AgentBin -AgentHome $AgentHome -TaskSuffix $TaskSuffix
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } finally { Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue }
}

function Install-Components {
    if (-not (Test-Admin)) { throw 'Run in an elevated (Administrator) PowerShell.' }
    $py = $PythonPath
    if (-not $py) { $py = Find-Python }
    if (-not $py) { throw 'A machine-wide Python 3.8 or newer is required (python.exe that the SYSTEM account can run: not the Microsoft Store alias and not a per-user install). Install it from python.org for all users, then run this again.' }
    if (-not (Test-Path (Join-Path $AgentHome 'device.env'))) { throw 'No NovrAgent device file: enroll with the NovrAgent installer first.' }
    $src = $SourceDir; if (-not $src) { $src = Split-Path -Parent $MyInvocation.MyCommand.Path }
    foreach ($f in 'novrvms_agent.py', 'novragent-supervisor.ps1') { if (-not (Test-Path (Join-Path $src $f))) { throw "Missing $f next to the installer." } }
    Write-Host "Python: $py"

    New-Item -ItemType Directory -Force -Path $VmsBin, $VmsConf, (Join-Path $VmsConf 'state'), $AgentBin, (Join-Path $AgentHome 'state'), (Join-Path $AgentHome 'logs') | Out-Null
    # stop the old copies before replacing files (upgrade and repair are the same path); the tasks are re-registered below
    foreach ($n in $VmsTaskName, $SupTaskName) { Stop-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue }
    foreach ($p in (Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match 'novrvms_agent\.py"?\s+run' })) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
    Copy-Item -Force (Join-Path $src 'novrvms_agent.py') (Join-Path $VmsBin 'novrvms_agent.py')
    Copy-Item -Force (Join-Path $src 'novragent-supervisor.ps1') (Join-Path $AgentBin 'novragent-supervisor.ps1')
    if (-not (Test-Path (Join-Path $VmsConf 'agent.json'))) { Set-Content -Path (Join-Path $VmsConf 'agent.json') -Value '{"remediation_enabled": false}' -Encoding ASCII }
    # Windows remediation is not supported: make sure no earlier configuration enables it
    try { $cfg = Get-Content -Raw (Join-Path $VmsConf 'agent.json') | ConvertFrom-Json; if ($cfg.remediation_enabled) { $cfg.remediation_enabled = $false; ($cfg | ConvertTo-Json -Compress) | Set-Content (Join-Path $VmsConf 'agent.json') -Encoding ASCII; Write-Warning 'remediation_enabled was true; Windows remediation is not supported, so it was set to false.' } } catch { }

    # Permissions: configuration, state, logs and the device credential are SYSTEM + Administrators only. Executables are read-only to Users
    # (SYSTEM runs them: they must never be user-writable). Verified below, not assumed.
    Set-ProtectedAcl $VmsConf
    Set-ProtectedAcl $AgentHome
    Set-ProtectedAcl $VmsBin -UsersRead
    Set-ProtectedAcl $AgentBin -UsersRead
    foreach ($p in $VmsBin, $AgentBin, $VmsConf, $AgentHome) { if (-not (Test-NoUserWrite $p)) { throw "Permissions check failed: $p is writable by a non-administrator." } }
    Write-Host '[ OK ] Permissions: configuration, state, logs and the device credential are SYSTEM/Administrators only; program folders are not user-writable.'

    $vmsArgs = '"' + (Join-Path $VmsBin 'novrvms_agent.py') + '" run'
    Register-AgentTask -Name $VmsTaskName -Execute $py -Arguments $vmsArgs -RepeatMinutes 10 -Description 'NovrVMS assessment agent (NovrAgent). Single instance; battery-safe.'
    $supArgs = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + (Join-Path $AgentBin 'novragent-supervisor.ps1') + '"'
    if ($TaskSuffix) {
        $supArgs += " -MutexName 'Global\NovrAgentSupervisor$TaskSuffix' -VmsTask '$VmsTaskName' -VmsScript '" + (Join-Path $VmsBin 'novrvms_agent.py') + "' -VmsStateDir '" + (Join-Path $VmsConf 'state') + "' -StateDir '" + (Join-Path $AgentHome 'state') + "' -LogDir '" + (Join-Path $AgentHome 'logs') + "' -ConfFile '" + (Join-Path $AgentHome 'device.env') + "'"
    }
    Register-AgentTask -Name $SupTaskName -Execute 'powershell.exe' -Arguments $supArgs -RepeatMinutes 5 -Description 'NovrAgent supervisor: watches the Wazuh and NovrVMS agents independently and reports to NovrSOC.'
    Set-Content -Path (Join-Path $AgentHome 'install.json') -Value (@{ python = $py; installed_at = (Get-Date).ToUniversalTime().ToString('o'); vms_task = $VmsTaskName; supervisor_task = $SupTaskName } | ConvertTo-Json -Compress) -Encoding ASCII
    Write-Host "[ OK ] Registered scheduled tasks '$VmsTaskName' and '$SupTaskName' (SYSTEM; start at boot; repeat; battery-safe; single instance)."

    if ($NoStart) { Write-Host 'Not started (-NoStart).'; return $true }
    Start-ScheduledTask -TaskName $VmsTaskName
    Start-ScheduledTask -TaskName $SupTaskName
    $healthy = Wait-Healthy 60
    [void](Write-Health)
    if ($healthy) { Write-Host 'NovrAgent components installed and healthy. Check the portal: the endpoint reports within a few minutes.' } else { Write-Warning 'Installed, but a component did not become healthy within 60 seconds. See the lines above and C:\ProgramData\NovrAgent\logs\supervisor.log.' }
    return $healthy
}

if ($LibraryOnly) { return }

if ($CheckOnly) { if (Write-Health) { exit 0 } else { exit 1 } }
if ($Update) { Invoke-Update; exit 0 }
try { if (Install-Components) { exit 0 } else { exit 1 } } catch { Write-Host ('[FAIL] ' + $_.Exception.Message); exit 1 }
