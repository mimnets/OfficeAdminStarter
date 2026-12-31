# Free space on fixed drives.
$ErrorActionPreference = 'Stop'
$drives = @()
# Google Drive and similar programs show a "fixed" drive that is not on any disk. Leave those out.
$real = @()
try { $real = @(Get-CimInstance Win32_LogicalDiskToPartition -OperationTimeoutSec 15 | ForEach-Object { [string]$_.Dependent.DeviceID }) } catch { $real = @() }
$useReal = $real -contains $env:SystemDrive
foreach ($d in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType = 3' -OperationTimeoutSec 20)) {
    # A locked BitLocker drive has no size.
    if (-not $d.Size) { continue }
    if ($useReal -and $real -notcontains $d.DeviceID) { continue }
    $drives += @{ drive = [string]$d.DeviceID; free_bytes = [long]$d.FreeSpace; total_bytes = [long]$d.Size }
}
if (-not $drives.Count) { throw 'No fixed drive was found.' }
@{ drives = @($drives) }
