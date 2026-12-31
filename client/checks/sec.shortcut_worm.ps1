# Known signs of the shortcut virus and the USB coin miner that comes with it.
$name = '^[ux]\d{6}$'
$services = @(); $unread = 0
foreach ($k in @(Get-ChildItem -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services')) {
    $dll = ''
    try {
        $parameters = $k.OpenSubKey('Parameters')
        if ($parameters) { $dll = [string]$parameters.GetValue('ServiceDll'); $parameters.Close() }
    } catch { $unread++ }
    if ($k.PSChildName -match $name -or $dll -match '\\[ux]\d{6}\.\w+$') { $services += @{ name = $k.PSChildName; dll = $dll; path = [string]$k.GetValue('ImagePath') } }
}

# "C:\Windows " with a space at the end. Normal commands drop the space and show the real folder.
$fake = @([IO.Directory]::GetDirectories("$env:SystemDrive\") | Where-Object { $_ -match '\\Windows\s+$' }).Count -gt 0

$sys = "$env:SystemRoot\System32"
$files = @(foreach ($p in "$sys\svcinsty64.exe", "$sys\wsvcz") { if (Test-Path -LiteralPath $p) { $p } })
$files += @([IO.Directory]::GetFiles($sys) | Where-Object { $_ -match '\\[ux]\d{6}\.\w+$' })

$processes = @(foreach ($p in @(Get-CimInstance Win32_Process -OperationTimeoutSec 20 | Where-Object { $_.Name -match '^(wscript|cscript|mshta|ugate|tor|svcinsty64)\.exe$' })) {
    $e = Get-StartEntry $p.Name '' ([string]$p.CommandLine) '' '' -OneLine
    @{ name = [string]$p.Name; id = [int]$p.ProcessId; command = [string]$p.CommandLine; script = $e.script }
})
$tor = @(Get-NetTCPConnection -State Listen -LocalPort 9050 -ErrorAction SilentlyContinue).Count -gt 0

# USB drives: shortcuts beside hidden items of the same name, shortcuts that start a script, miner folders.
$letters = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType = 2' -OperationTimeoutSec 20 | Where-Object { $_.Size } | ForEach-Object { [string]$_.DeviceID })
try { $letters += @(Get-Disk | Where-Object { $_.BusType -eq 'USB' } | Get-Partition | Where-Object { [int][char]$_.DriveLetter } | ForEach-Object { "$($_.DriveLetter):" }) } catch { $letters += @() }
$engines = 'cmd\.exe|wscript|cscript|powershell|mshta|rundll32|regsvr32|\.vbs|\.vbe|\.jse|\.wsf|\.bat'
$drives = @(foreach ($d in @($letters | Select-Object -Unique)) {
    $r = @{ drive = $d; bad_shortcuts = @(); miner_files = @(); read = $true }
    try {
        # \\?\ keeps folder names made of invisible characters. See Repair-UsbDrive.ps1.
        $items = @((New-Object IO.DirectoryInfo("\\?\$d\")).GetFileSystemInfos())
        $hiddenNames = @($items | Where-Object { ($_.Attributes -band 2) -and $_.Name -ne 'System Volume Information' } | ForEach-Object { $_.Name; [IO.Path]::GetFileNameWithoutExtension($_.Name) })
        foreach ($i in @($items | Where-Object { $_.Extension -eq '.lnk' } | Select-Object -First 200)) {
            $b = [IO.File]::ReadAllBytes($i.FullName)
            $text = [Text.Encoding]::ASCII.GetString($b) + [Text.Encoding]::Unicode.GetString($b)
            if ($b.Length -gt 1) { $text += [Text.Encoding]::Unicode.GetString($b, 1, $b.Length - 1) }
            if ($text -match $engines -or $hiddenNames -contains [IO.Path]::GetFileNameWithoutExtension($i.Name)) { $r.bad_shortcuts += [string]$i.Name }
        }
        foreach ($f in 'sysvolume', 'rootdir') {
            if ([IO.Directory]::Exists("\\?\$d\$f")) { $r.miner_files += @([IO.Directory]::GetFiles("\\?\$d\$f") | Where-Object { $_ -match '\\[ux]\d{6}\.\w+$' } | ForEach-Object { $_.Replace('\\?\', '') }) }
        }
    } catch { $r.read = $false }
    $r
})
@{ services = @($services); unread_services = $unread; fake_windows = $fake; files = @($files); processes = @($processes); tor_port = $tor; drives = @($drives) }
