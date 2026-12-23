# Remove the NovrVMS agent and the NovrAgent supervisor (run elevated). Safe to run twice.
#   uninstall-windows.ps1           remove tasks, processes and program files; keep configuration, logs and the device credential
#   uninstall-windows.ps1 -Purge    also remove NovrVMS state/configuration and the NovrAgent supervisor state and logs
# NOT removed: the Wazuh agent (it belongs to the Wazuh enrollment), the NovrAgent device credential file, and the findings already in NovrSOC.
# Revoke the endpoint in NovrSOC to stop it being accepted.
[CmdletBinding()]
param(
    [switch]$Purge,
    [string]$VmsBin = 'C:\Program Files\NovrVMS',
    [string]$VmsConf = 'C:\ProgramData\NovrVMS',
    [string]$AgentBin = 'C:\Program Files\NovrAgent',
    [string]$AgentHome = 'C:\ProgramData\NovrAgent',
    [string]$TaskSuffix = ''
)
$ErrorActionPreference = 'Stop'
# the legacy '--purge' spelling still works
if ($args -contains '--purge') { $Purge = $true }

# supervisor first: it must not restart the agent while we remove it
foreach ($n in ('NovrAgent Supervisor' + $TaskSuffix), ('NovrVMS Agent' + $TaskSuffix)) {
    Stop-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $n -Confirm:$false -ErrorAction SilentlyContinue
}
$script = (Join-Path $VmsBin 'novrvms_agent.py').ToLower()
$sup = (Join-Path $AgentBin 'novragent-supervisor.ps1').ToLower()
foreach ($p in (Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -and ($_.CommandLine.ToLower().Contains($script) -or $_.CommandLine.ToLower().Contains($sup)) -and $_.ProcessId -ne $PID })) {
    Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Milliseconds 500
Remove-Item -Recurse -Force $VmsBin -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force $AgentBin -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force (Join-Path $VmsConf 'state') -ErrorAction SilentlyContinue
if ($Purge) {
    Remove-Item -Recurse -Force $VmsConf -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force (Join-Path $AgentHome 'state') -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force (Join-Path $AgentHome 'logs') -ErrorAction SilentlyContinue
    Remove-Item -Force (Join-Path $AgentHome 'install.json') -ErrorAction SilentlyContinue
}
Write-Host 'NovrVMS agent and NovrAgent supervisor removed. The Wazuh agent and the device credential were left in place; findings already in NovrSOC are kept.'
