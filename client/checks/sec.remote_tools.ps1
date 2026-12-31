# Programs that let someone control this PC from far away, and Windows Remote Desktop.
$known = [ordered]@{
    'AnyDesk' = 'anydesk'; 'TeamViewer' = 'teamviewer'; 'RustDesk' = 'rustdesk'; 'UltraViewer' = 'ultraviewer'; 'Supremo' = 'supremo'
    'Ammyy Admin' = 'ammyy|aa_v3'; 'AeroAdmin' = 'aeroadmin'; 'LogMeIn' = 'logmein'; 'GoTo' = 'gotomypc|gotoassist|gotoresolve'
    'ScreenConnect' = 'screenconnect|connectwise control'; 'Splashtop' = 'splashtop|srservice'; 'Remote Utilities' = 'remote utilities|rutserv|rfusclient'
    'RemotePC' = 'remotepc'; 'DWService' = 'dwagent|dwservice'; 'VNC' = '\bvnc|vnc\b|tvnserver|winvnc|vncserver'; 'Radmin' = 'radmin|rserver3'
    'NetSupport' = 'netsupport|client32\.exe'; 'Atera' = 'atera'; 'Chrome Remote Desktop' = 'chrome remote desktop|remoting_host'
    'MeshCentral agent' = 'mesh ?agent'
}
$seen = @()
foreach ($s in @(Get-CimInstance Win32_Service -OperationTimeoutSec 20)) { $seen += @{ source = 'service'; text = "$($s.Name) $($s.DisplayName) $($s.PathName)"; path = [string]$s.PathName; running = ($s.State -eq 'Running') } }
foreach ($p in @(Get-CimInstance Win32_Process -OperationTimeoutSec 20)) { if ($p.ExecutablePath) { $seen += @{ source = 'process'; text = [string]$p.Name; path = [string]$p.ExecutablePath; running = $true } } }
$roots = @('Registry::HKEY_LOCAL_MACHINE\Software', 'Registry::HKEY_LOCAL_MACHINE\Software\WOW6432Node')
foreach ($u in @(Get-PcUser)) { if ($u.loaded) { $roots += "Registry::HKEY_USERS\$($u.sid)\Software" } }
foreach ($r in $roots) {
    $path = "$r\Microsoft\Windows\CurrentVersion\Uninstall"
    if (-not (Test-Path -LiteralPath $path)) { continue }
    foreach ($k in @(Get-ChildItem -LiteralPath $path)) {
        $n = [string]$k.GetValue('DisplayName')
        if ($n) { $seen += @{ source = 'installed'; text = $n; path = ''; running = $false } }
    }
}
$tools = @(foreach ($t in $known.Keys) {
    $hits = @($seen | Where-Object { $_.text -match $known[$t] })
    if (-not $hits.Count) { continue }
    $with = @($hits | Where-Object { $_.path }) | Select-Object -First 1
    $file = if ($with) { Get-FileFact (Split-CommandLine $with.path).program }
    @{ name = $t; running = [bool]@($hits | Where-Object { $_.running }).Count; sources = @($hits | ForEach-Object { $_.source } | Select-Object -Unique); file = $file
       services = @($hits | Where-Object { $_.source -eq 'service' }).Count }
})
$ts = Get-ItemProperty -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server'
$rdp = $ts.fDenyTSConnections -eq 0
$policy = Get-ItemProperty -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -Name fDenyTSConnections -ErrorAction SilentlyContinue
if ($policy) { $rdp = $policy.fDenyTSConnections -eq 0 }
@{ tools = @($tools); rdp = [bool]$rdp }
