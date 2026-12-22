# NovrVMS Agent installer (Windows Server 2016+ / Windows 10+). Run in an elevated PowerShell from the folder that holds novrvms_agent.py.
# Requires Python 3.8+ (python.exe on PATH) and the NovrAgent device file C:\ProgramData\NovrAgent\device.env (written at enrollment).
# The agent runs as a Windows service-equivalent: a SYSTEM scheduled task started at boot and restarted on failure.
# Remediation is NOT supported on Windows: findings carry a manual remediation path instead.
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run in an elevated (Administrator) PowerShell.' }
$Py = (Get-Command python.exe -ErrorAction SilentlyContinue).Source
if (-not $Py) { throw 'Python 3.8 or newer (python.exe) is required.' }
if (-not (Test-Path 'C:\ProgramData\NovrAgent\device.env')) { throw 'No NovrAgent device file: enroll with the NovrAgent installer first.' }
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Bin = 'C:\Program Files\NovrVMS'; $Conf = 'C:\ProgramData\NovrVMS'
New-Item -ItemType Directory -Force -Path $Bin, $Conf, "$Conf\state" | Out-Null
Copy-Item -Force (Join-Path $Here 'novrvms_agent.py') (Join-Path $Bin 'novrvms_agent.py')
if (-not (Test-Path "$Conf\agent.json")) { Set-Content -Path "$Conf\agent.json" -Value '{"remediation_enabled": false}' -Encoding ASCII }
# Only SYSTEM and Administrators may read or change the configuration and state.
& icacls.exe $Conf /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' | Out-Null
& icacls.exe $Bin /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' 'BUILTIN\Users:(OI)(CI)RX' | Out-Null
$Action = New-ScheduledTaskAction -Execute $Py -Argument "`"$Bin\novrvms_agent.py`" run"
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
Register-ScheduledTask -TaskName 'NovrVMS Agent' -Action $Action -Trigger $Trigger -Settings $Settings -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName 'NovrVMS Agent'
Write-Host 'NovrVMS Agent installed and started. Check: python "C:\Program Files\NovrVMS\novrvms_agent.py" diagnostics'
