# Remove the NovrVMS Agent. The NovrAgent device credential belongs to NovrAgent and is NOT removed here.
$ErrorActionPreference = 'Stop'
Stop-ScheduledTask -TaskName 'NovrVMS Agent' -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName 'NovrVMS Agent' -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force 'C:\Program Files\NovrVMS' -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force 'C:\ProgramData\NovrVMS\state' -ErrorAction SilentlyContinue
if ($args -contains '--purge') { Remove-Item -Recurse -Force 'C:\ProgramData\NovrVMS' -ErrorAction SilentlyContinue }
Write-Host 'NovrVMS Agent removed (findings already in NovrSOC are kept). Revoke the endpoint in NovrSOC to stop it being accepted.'
