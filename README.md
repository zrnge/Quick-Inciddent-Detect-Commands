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
----
Connected Devices
```powershell
#specify the incident time frame.
$StartDate = Get-Date "2026-09-16"
$EndDate   = Get-Date "2026-09-17"

Get-PnpDevice | ForEach-Object {
    $InstallDateProp = $_ | Get-PnpDeviceProperty -KeyName "DEVPKEY_Device_InstallDate" -ErrorAction SilentlyContinue
    
    if ($InstallDateProp.Data) {
        [PSCustomObject]@{
            FriendlyName = $_.FriendlyName
            InstanceId   = $_.InstanceId
            InstallDate  = $InstallDateProp.Data
            Status       = $_.Status
        }
    }
} | Where-Object { $_.InstallDate -ge $StartDate -and $_.InstallDate -le $EndDate } | 
    Select-Object -Property InstallDate, FriendlyName | 
    Sort-Object InstallDate
```
----

Windows Run dialog Box - Run Most Recently Used - Registery
```powershell
$path = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU"
$mru = Get-ItemProperty $path
$order = $mru.MRUList.ToCharArray()

foreach ($letter in $order) {
    $command = $mru.$letter -replace '\\1$', ''
    [PSCustomObject]@{
        Order   = $letter
        Command = $command
    }
}
```
----
Process - Hash and Signature
```powershell
(Get-Process).path |ForEach-Object {$pa=$_; if ($pa){$hash=Get-FileHash $pa;$auth = Get-AuthenticodeSignature $pa}  [PSCustomObject]@{path=$pa; hash=$hash.hash;auth=$auth.status }} | Format-Table -AutoSize
```

----
putting all together 
```powershell
$processes = Get-Process

foreach ($p in $processes) {

    try {
        $path = $p.Path
    }
    catch {
        continue
    }

    if (-not $path) {
        continue
    }

    try {
        $sha256 = (Get-FileHash -Path $path -Algorithm SHA256 -ErrorAction Stop).Hash
    }
    catch {
        $sha256 = $null
    }

    try {
        $sig = Get-AuthenticodeSignature -FilePath $path -ErrorAction Stop
    }
    catch {
        $sig = $null
    }

    try {
        $net = Get-NetTCPConnection -OwningProcess $p.Id -ErrorAction SilentlyContinue
    }
    catch {
        $net = $null
    }

    [PSCustomObject]@{
        ProcessName = $p.ProcessName
        PID         = $p.Id
        Path        = $path
        SHA256      = $sha256
        Signature   = $sig.Status
        RemoteIP    = $net.RemoteAddress -join ', '
        RemotePort  = $net.RemotePort -join ', '
    }
}
```
