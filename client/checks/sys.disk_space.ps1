# Free space on fixed drives.
$ErrorActionPreference = 'Stop'
$drives = @()
foreach ($d in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType = 3' -OperationTimeoutSec 20)) {
    # A locked BitLocker drive has no size.
    if (-not $d.Size) { continue }
    $drives += @{ drive = [string]$d.DeviceID; free_bytes = [long]$d.FreeSpace; total_bytes = [long]$d.Size }
}
if (-not $drives.Count) { throw 'No fixed drive was found.' }
@{ drives = @($drives) }
