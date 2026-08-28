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
