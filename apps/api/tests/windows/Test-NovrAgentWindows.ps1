# Real-host tests for the Windows NovrAgent supervisor, the NovrVMS agent single-instance lock and the installer/uninstaller.
# Run in an ELEVATED Windows PowerShell 5.1:   powershell -NoProfile -ExecutionPolicy Bypass -File Test-NovrAgentWindows.ps1
# SAFETY: every test uses a temporary directory tree and the task-name suffix '-NVTEST'. The real 'NovrVMS Agent' / 'NovrAgent Supervisor' tasks,
# C:\ProgramData\NovrAgent, C:\ProgramData\NovrVMS, the Wazuh agent and any enrollment are never touched. The installer is run with -NoStart.
# Only processes this script started (by PID) are stopped. Exit code 0 = all passed.
param([string]$Python = '')
$ErrorActionPreference = 'Stop'
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Pkg = Resolve-Path (Join-Path $Here '..\..\app\modules\install\novrvms')
$Sup = Join-Path $Pkg 'novragent-supervisor.ps1'
$Inst = Join-Path $Pkg 'install-windows.ps1'
$Uninst = Join-Path $Pkg 'uninstall-windows.ps1'
$Agent = Join-Path $Pkg 'novrvms_agent.py'
$Suffix = '-NVTEST'
$Root = Join-Path $env:TEMP ('novragent-wintest-' + [guid]::NewGuid().ToString('N'))
$script:Pass = 0; $script:Fail = 0; $script:Procs = @(); $script:Listener = $null

function Check { param([string]$Name, [bool]$Cond, [string]$Detail = '')
    if ($Cond) { $script:Pass++; Write-Host "[PASS] $Name" } else { $script:Fail++; Write-Host "[FAIL] $Name $Detail" } }

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated.' }
if (-not $Python) { $d = Get-Command python.exe -ErrorAction SilentlyContinue | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1; if ($d) { $Python = $d.Source } }
if (-not $Python) { throw 'No python.exe found; pass -Python.' }
New-Item -ItemType Directory -Force -Path $Root | Out-Null
$real0 = Get-ScheduledTask -TaskName 'NovrVMS Agent' -ErrorAction SilentlyContinue
$realInfo0 = if ($real0) { (Get-ScheduledTaskInfo -TaskName 'NovrVMS Agent').LastRunTime } else { $null }

# ---- fake NovrSOC heartbeat endpoint
$Port = Get-Random -Minimum 20000 -Maximum 40000
$Shared = [hashtable]::Synchronized(@{ Mode = 200; Requests = New-Object System.Collections.ArrayList; Stop = $false })
function Start-Fake {
    $script:Listener = New-Object System.Net.HttpListener
    $script:Listener.Prefixes.Add("http://127.0.0.1:$Port/")
    $script:Listener.Start()
    $rs = [runspacefactory]::CreateRunspace(); $rs.Open(); $rs.SessionStateProxy.SetVariable('L', $script:Listener); $rs.SessionStateProxy.SetVariable('S', $Shared)
    $ps = [powershell]::Create(); $ps.Runspace = $rs
    [void]$ps.AddScript({
        while ($L.IsListening) {
            try { $c = $L.GetContext() } catch { break }
            $body = (New-Object System.IO.StreamReader($c.Request.InputStream)).ReadToEnd()
            [void]$S.Requests.Add(@{ Path = $c.Request.Url.AbsolutePath; Auth = $c.Request.Headers['Authorization']; Body = $body })
            $c.Response.StatusCode = [int]$S.Mode
            $bytes = [Text.Encoding]::UTF8.GetBytes('{}'); $c.Response.OutputStream.Write($bytes, 0, $bytes.Length); $c.Response.Close()
        }
    })
    [void]$ps.BeginInvoke()
}
function Stop-Fake { try { $script:Listener.Stop(); $script:Listener.Close() } catch { } }
function New-Env {
    param([string]$Name)
    $d = Join-Path $Root $Name
    foreach ($s in 'state', 'logs', 'vms\state') { New-Item -ItemType Directory -Force -Path (Join-Path $d $s) | Out-Null }
    Set-Content (Join-Path $d 'device.env') -Value "NOVRAGENT_URL=http://127.0.0.1:$Port`nNOVRAGENT_CREDENTIAL=test-credential-abc" -Encoding ASCII
    return $d
}
function Run-Sup {
    param([string]$D, [string[]]$Extra = @(), [string]$Mutex = '')
    if (-not $Mutex) { $Mutex = 'Global\NovrAgentSupervisorTest' + [guid]::NewGuid().ToString('N') }
    $args2 = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $Sup, '-Once', '-AllowHttp', '-NoRecover', '-ConfFile', (Join-Path $D 'device.env'),
        '-StateDir', (Join-Path $D 'state'), '-LogDir', (Join-Path $D 'logs'), '-WazuhService', 'NoSuchWazuhService', '-VmsTask', ('NoSuchTask' + $Suffix),
        '-VmsScript', (Join-Path $D 'vms\novrvms_agent.py'), '-VmsStateDir', (Join-Path $D 'vms\state'), '-MutexName', $Mutex) + $Extra
    & powershell.exe @args2 | Out-Null
    return $LASTEXITCODE
}
function Get-State { param([string]$D) Get-Content -Raw (Join-Path $D 'state\supervisor.json') | ConvertFrom-Json }

try {
    Start-Fake

    # ===== supervisor: heartbeat contract, auth header, independence of components
    $d = New-Env 'sup1'
    Set-Content (Join-Path $d 'vms\novrvms_agent.py') -Value '# stand-in' -Encoding ASCII     # NovrVMS "installed" but not running
    [void](Run-Sup $d)
    $req = @($Shared.Requests | Where-Object { $_.Path -eq '/api/v1/novragent/heartbeat' })
    Check 'supervisor posts a heartbeat to /api/v1/novragent/heartbeat' ($req.Count -eq 1)
    Check 'heartbeat carries the Bearer device credential header only' ($req[0].Auth -eq 'Bearer test-credential-abc' -and $req[0].Body -notmatch 'test-credential-abc')
    $body = $req[0].Body | ConvertFrom-Json
    $wz = $body.components | Where-Object { $_.component -eq 'wazuh' }; $nv = $body.components | Where-Object { $_.component -eq 'novrvms' }
    Check 'wazuh and novrvms are reported as separate components' ($null -ne $wz -and $null -ne $nv)
    Check 'a missing Wazuh does not change the NovrVMS reading (independent probes)' ($wz.state -eq 'not_installed' -and $nv.state -eq 'stopped' -and $nv.error_code -eq 'not_running')
    Check 'component error codes match the contract pattern' (($body.components | Where-Object { $_.error_code -notmatch '^[a-z0-9_]*$' }).Count -eq 0)
    Check 'credential never written to the supervisor log' (-not ((Get-Content -Raw (Join-Path $d 'logs\supervisor.log') -ErrorAction SilentlyContinue) -match 'test-credential-abc'))
    Check 'supervisor state records the last report as ok' ((Get-State $d).last_report_result -eq 'ok')

    # ===== offline back-off, then recovery
    $d = New-Env 'sup2'
    Stop-Fake
    [void](Run-Sup $d)
    $s = Get-State $d
    Check 'network loss: report fails as offline, supervision completes' ($s.last_report_result -eq 'offline' -and [int]$s.report_failures -eq 1)
    Check 'network loss: next report is backed off into the future' ([int64]$s.next_report_at -gt [DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
    Start-Fake
    $s.next_report_at = 0; ($s | ConvertTo-Json -Depth 6 -Compress) | Set-Content (Join-Path $d 'state\supervisor.json') -Encoding ASCII
    [void](Run-Sup $d)
    $s = Get-State $d
    Check 'network restored: report succeeds and the failure counter resets' ($s.last_report_result -eq 'ok' -and [int]$s.report_failures -eq 0)

    # ===== revoked credential (401): reporting pauses, never a tight loop
    $d = New-Env 'sup3'
    $Shared.Mode = 401
    [void](Run-Sup $d)
    $s = Get-State $d
    $Shared.Mode = 200
    Check '401 is read as revoked and pauses reporting for ~15 minutes' ($s.last_report_result -eq 'revoked' -and ([int64]$s.next_report_at - [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) -gt 600)

    # ===== plain http is refused without -AllowHttp
    $d = New-Env 'sup4'
    $a = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $Sup, '-Once', '-NoRecover', '-ConfFile', (Join-Path $d 'device.env'), '-StateDir', (Join-Path $d 'state'), '-LogDir', (Join-Path $d 'logs'),
        '-WazuhService', 'NoSuchWazuhService', '-VmsScript', (Join-Path $d 'vms\x.py'), '-MutexName', ('Global\NovrAgentSupervisorTest' + [guid]::NewGuid().ToString('N')))
    $before = $Shared.Requests.Count
    & powershell.exe @a | Out-Null
    Check 'a non-TLS server URL is refused (credential never sent in clear)' ($Shared.Requests.Count -eq $before -and (Get-State $d).last_report_result -eq 'rejected')

    # ===== single supervisor instance (mutex)
    $d = New-Env 'sup5'
    $mx = 'Global\NovrAgentSupervisorTest' + [guid]::NewGuid().ToString('N')
    $held = New-Object System.Threading.Mutex($false, $mx); [void]$held.WaitOne(0)
    $n0 = $Shared.Requests.Count
    $code = Run-Sup $d -Mutex $mx
    $held.ReleaseMutex(); $held.Dispose()
    Check 'a second supervisor instance exits without probing or reporting' ($code -eq 0 -and $Shared.Requests.Count -eq $n0 -and ((Get-Content -Raw (Join-Path $d 'logs\supervisor.log')) -match 'already running'))

    # ===== bounded recovery (library functions)
    . $Sup -LibraryOnly
    $st = [pscustomobject]@{ attempts = [pscustomobject]@{} }
    Check 'recovery allowed initially' (Test-CanRecover $st 'novrvms')
    Add-RecoveryAttempt $st 'novrvms'
    Check 'recovery is backed off right after an attempt' (-not (Test-CanRecover $st 'novrvms'))
    $now = Get-EpochNow
    $st.attempts.novrvms = @(($now - 400), ($now - 300), ($now - 200))
    Check 'recovery stops after 3 attempts in the window (bounded)' (-not (Test-CanRecover $st 'novrvms'))
    $st.attempts.novrvms = @(($now - 5000), ($now - 4000), ($now - 3000))
    Check 'old attempts age out of the window' (Test-CanRecover $st 'novrvms')

    # ===== NovrVMS agent: single instance, killed-agent restart (isolated state; a copy of the agent in the temp tree)
    $ad = Join-Path $Root 'agent'; New-Item -ItemType Directory -Force -Path (Join-Path $ad 'state'), (Join-Path $ad 'home') | Out-Null
    $copy = Join-Path $ad 'novrvms_agent.py'; Copy-Item $Agent $copy
    Set-Content (Join-Path $ad 'device.env') -Value 'NOVRAGENT_URL=http://127.0.0.1:1
NOVRAGENT_CREDENTIAL=test-credential-abc' -Encoding ASCII
    Set-Content (Join-Path $ad 'home\agent.json') -Value '{"allow_insecure_http": true, "remediation_enabled": false}' -Encoding ASCII
    $env:NOVRVMS_HOME = (Join-Path $ad 'home'); $env:NOVRVMS_STATE = (Join-Path $ad 'state'); $env:NOVRAGENT_CONF = (Join-Path $ad 'device.env')
    $p1 = Start-Process $Python -ArgumentList @('-I', "`"$copy`"", 'run') -PassThru -WindowStyle Hidden; $script:Procs += $p1
    $until = (Get-Date).AddSeconds(30); while (-not (Test-Path (Join-Path $ad 'state\status.json')) -and (Get-Date) -lt $until) { Start-Sleep -Milliseconds 300 }
    Check 'agent writes liveness status.json (version, pid, alive_at)' ((Test-Path (Join-Path $ad 'state\status.json')) -and ((Get-Content -Raw (Join-Path $ad 'state\status.json') | ConvertFrom-Json).alive_at))
    $p2 = Start-Process $Python -ArgumentList @('-I', "`"$copy`"", 'run') -PassThru -WindowStyle Hidden; $script:Procs += $p2
    $null = $p2.WaitForExit(30000)
    Check 'a second agent instance exits immediately (single-instance lock)' ($p2.HasExited -and -not $p1.HasExited)
    Stop-Process -Id $p1.Id -Force; $null = $p1.WaitForExit(10000)
    $p3 = Start-Process $Python -ArgumentList @('-I', "`"$copy`"", 'run') -PassThru -WindowStyle Hidden; $script:Procs += $p3
    Start-Sleep -Seconds 4
    Check 'after the agent is killed the lock is released and a replacement runs' (-not $p3.HasExited)
    Stop-Process -Id $p3.Id -Force
    Remove-Item Env:\NOVRVMS_HOME, Env:\NOVRVMS_STATE, Env:\NOVRAGENT_CONF -ErrorAction SilentlyContinue

    # ===== installer: temp paths, task suffix, -NoStart
    $ib = Join-Path $Root 'inst\bin'; $ic = Join-Path $Root 'inst\conf'; $ab = Join-Path $Root 'inst\abin'; $ah = Join-Path $Root 'inst\ahome'
    New-Item -ItemType Directory -Force -Path $ah | Out-Null
    Set-Content (Join-Path $ah 'device.env') -Value "NOVRAGENT_URL=https://example.invalid`nNOVRAGENT_CREDENTIAL=test-credential-abc" -Encoding ASCII
    New-Item -ItemType Directory -Force -Path $ic | Out-Null; Set-Content (Join-Path $ic 'agent.json') -Value '{"remediation_enabled": true}' -Encoding ASCII
    $iargs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $Inst, '-NoStart', '-SourceDir', $Pkg, '-VmsBin', $ib, '-VmsConf', $ic, '-AgentBin', $ab, '-AgentHome', $ah, '-TaskSuffix', $Suffix, '-PythonPath', $Python)
    & powershell.exe @iargs | Out-Null
    Check 'installer exits 0' ($LASTEXITCODE -eq 0)
    $vt = Get-ScheduledTask -TaskName ('NovrVMS Agent' + $Suffix) -ErrorAction SilentlyContinue
    $stk = Get-ScheduledTask -TaskName ('NovrAgent Supervisor' + $Suffix) -ErrorAction SilentlyContinue
    Check 'both scheduled tasks are registered' ($null -ne $vt -and $null -ne $stk)
    Check 'task settings: runs on battery and is not stopped when going on battery' ($vt.Settings.DisallowStartIfOnBatteries -eq $false -and $vt.Settings.StopIfGoingOnBatteries -eq $false)
    Check 'task settings: single instance, no execution time limit, restart on failure' ($vt.Settings.MultipleInstances -eq 'IgnoreNew' -and $vt.Settings.ExecutionTimeLimit -eq 'PT0S' -and $vt.Settings.RestartCount -ge 1)
    Check 'task settings: start when available (missed run is caught up)' ($vt.Settings.StartWhenAvailable -eq $true)
    Check 'task triggers: a boot trigger and a repeating trigger' (@($vt.Triggers | Where-Object { $_.CimClass.CimClassName -match 'Boot' }).Count -eq 1 -and @($vt.Triggers | Where-Object { $_.Repetition.Interval }).Count -ge 1)
    Check 'task principal: SYSTEM, highest' ($vt.Principal.UserId -eq 'SYSTEM' -and $vt.Principal.RunLevel -eq 'Highest' -and $stk.Principal.UserId -eq 'SYSTEM')
    Check 'task actions use the discovered python and the installed script' ($vt.Actions[0].Execute -eq $Python -and $vt.Actions[0].Arguments -like "*$ib*novrvms_agent.py*run")
    Check 'files are installed and the configuration cannot enable Windows remediation' ((Test-Path (Join-Path $ib 'novrvms_agent.py')) -and (Test-Path (Join-Path $ab 'novragent-supervisor.ps1')) -and ((Get-Content -Raw (Join-Path $ic 'agent.json') | ConvertFrom-Json).remediation_enabled -eq $false))
    . $Inst -LibraryOnly -SourceDir $Pkg
    Check 'ACL: configuration, state and credential folders have no user-writable access' ((Test-NoUserWrite $ic) -and (Test-NoUserWrite $ah))
    Check 'ACL: program folders are not user-writable (SYSTEM runs them)' ((Test-NoUserWrite $ib) -and (Test-NoUserWrite $ab))
    $users = (Get-Acl $ic).Access | Where-Object { [string]$_.IdentityReference -eq 'BUILTIN\Users' }
    Check 'ACL: ordinary users have no access at all to the configuration folder' ($null -eq $users)

    & powershell.exe @iargs | Out-Null
    Check 'idempotent: running the installer again exits 0' ($LASTEXITCODE -eq 0)
    Check 'idempotent: still exactly one task of each kind (no duplicates)' (@(Get-ScheduledTask | Where-Object { $_.TaskName -eq ('NovrVMS Agent' + $Suffix) }).Count -eq 1 -and @(Get-ScheduledTask | Where-Object { $_.TaskName -eq ('NovrAgent Supervisor' + $Suffix) }).Count -eq 1)
    # repair: a deleted file and a hand-damaged task are put right
    Remove-Item (Join-Path $ib 'novrvms_agent.py'); $dmg = Get-ScheduledTask -TaskName ('NovrVMS Agent' + $Suffix); $dmg.Settings.DisallowStartIfOnBatteries = $true; $dmg.Settings.StopIfGoingOnBatteries = $true
    Register-ScheduledTask -TaskName ('NovrVMS Agent' + $Suffix) -InputObject $dmg -Force | Out-Null
    Check 'repair setup: the task was damaged (battery-unsafe) before repair' ((Get-ScheduledTask -TaskName ('NovrVMS Agent' + $Suffix)).Settings.DisallowStartIfOnBatteries -eq $true)
    & powershell.exe @iargs | Out-Null
    $vt = Get-ScheduledTask -TaskName ('NovrVMS Agent' + $Suffix)
    Check 'repair: missing agent file restored and battery-unsafe settings corrected' ((Test-Path (Join-Path $ib 'novrvms_agent.py')) -and $vt.Settings.DisallowStartIfOnBatteries -eq $false)
    $real1 = Get-ScheduledTask -TaskName 'NovrVMS Agent' -ErrorAction SilentlyContinue
    $realInfo1 = if ($real1) { (Get-ScheduledTaskInfo -TaskName 'NovrVMS Agent').LastRunTime } else { $null }
    Check 'the real (canary) NovrVMS task was not touched by the tests' (($null -eq $real0 -and $null -eq $real1) -or ($real1.State -eq $real0.State -and $realInfo1 -eq $realInfo0 -and $real1.Settings.DisallowStartIfOnBatteries -eq $real0.Settings.DisallowStartIfOnBatteries))

    # ===== uninstaller: removes only this install; keeps device credential; purge removes state
    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $Uninst -VmsBin $ib -VmsConf $ic -AgentBin $ab -AgentHome $ah -TaskSuffix $Suffix | Out-Null
    Check 'uninstall: tasks removed' ($null -eq (Get-ScheduledTask -TaskName ('NovrVMS Agent' + $Suffix) -ErrorAction SilentlyContinue) -and $null -eq (Get-ScheduledTask -TaskName ('NovrAgent Supervisor' + $Suffix) -ErrorAction SilentlyContinue))
    Check 'uninstall: program folders removed, device credential kept' (-not (Test-Path $ib) -and -not (Test-Path $ab) -and (Test-Path (Join-Path $ah 'device.env')))
    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $Uninst -Purge -VmsBin $ib -VmsConf $ic -AgentBin $ab -AgentHome $ah -TaskSuffix $Suffix | Out-Null
    Check 'uninstall twice is safe; -Purge removes configuration' ($LASTEXITCODE -eq 0 -and -not (Test-Path $ic))
} finally {
    Stop-Fake
    foreach ($p in $script:Procs) { try { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force } } catch { } }
    foreach ($n in 'NovrVMS Agent', 'NovrAgent Supervisor') { Unregister-ScheduledTask -TaskName ($n + $Suffix) -Confirm:$false -ErrorAction SilentlyContinue }
    Remove-Item -Recurse -Force $Root -ErrorAction SilentlyContinue
}
Write-Host ("`n{0} passed, {1} failed" -f $script:Pass, $script:Fail)
if ($script:Fail -gt 0) { exit 1 } else { exit 0 }
