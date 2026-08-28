# Quick inciddent detection commands for Windows

----
Network Connection
```powershell
Get-NetTCPConnection | ForEach-Object{ $nc=$_; $p=Get-Process -Id $nc.OwningProcess -ErrorAction SilentlyContinue; [PSCustomObject]@{Process=$p.Name;Path=$p.Path;LPort=$nc.LocalPort; RPort=$nc.RemotePort;SRCIP=$nc.LocalAddress ;DSTIP=$nc.RemoteAddress}} | Format-Table -AutoSize
```
----
Persistence Mechanism
```powershell
Get-CimInstance Win32_StartupCommand | Format-Table -AutoSize
```
Persistence through Scheduled Task
```powershell
Get-ScheduledTask | ForEach-Object {$t=$_; foreach($a in $t.Actions){if ($a.Execute -match '\\(Temp|AppData|ProgramData|Users\\Public|Downloads)\\|powershell|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32'){[PSCustomObject]@{Task=$t.TaskName;Path=$t.TaskPath;State=$t.State;Execute=$a.Execute;Arguments=$a.Arguments}}}} | Format-Table -AutoSize
```
