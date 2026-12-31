# Repair-UsbDrive.ps1 - brings back files on a USB drive that a shortcut virus has hidden.
#   Look only        : powershell -NoProfile -ExecutionPolicy Bypass -File Repair-UsbDrive.ps1 -Drive E:
#   Copy, then repair: powershell -NoProfile -ExecutionPolicy Bypass -File Repair-UsbDrive.ps1 -Drive E: -Backup C:\USB-Backup -Apply
# Without -Apply nothing on the drive changes. Suspicious files are MOVED to private\usb-quarantine, never deleted.
# -Apply needs -Backup. Use -NoBackup only if the data is already safe somewhere else.
# Exit codes: 0 = done, 1 = repaired in part, 2 = stopped, nothing was repaired.
#
# Based on reference\2-USB-Repair.ps1. Shortcut viruses like to hide files in a folder whose name is one
# invisible character. Windows PowerShell drops that name from normal paths, so the older script opened the
# same folder again and again. This one uses \\?\ paths, which Windows takes exactly as they are.
param([Parameter(Mandatory = $true)][string]$Drive, [string]$Backup, [switch]$Apply, [switch]$NoBackup)
$ErrorActionPreference = 'Stop'

$skip = 'System Volume Information', '$RECYCLE.BIN', 'desktop.ini', 'Thumbs.db'
$scriptTypes = '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.bat', '.cmd', '.scr', '.pif'
$programTypes = '.exe', '.dll', '.com'
$engines = 'cmd\.exe|wscript|cscript|powershell|mshta|rundll32|regsvr32|explorer\.exe.*&|\.vbs|\.vbe|\.jse|\.wsf|\.bat'
$invisible = '^[\s\xA0\u200B-\u200F\u2800\u3164\uFEFF]+$'
$hidden = [IO.FileAttributes]::Hidden
$script:unread = 0
$script:blocked = @{}   # files Defender does not let anyone open

# The Terminal font may not have Bangla letters, so other letters are shown as "?".
function Get-Shown([string]$Path) { $Path.Replace('\\?\', '') -replace '\xA0', '[invisible]' -replace '[^\x20-\x7E]', '?' }

function Get-Tree([IO.DirectoryInfo]$Folder, [bool]$InHidden, [int]$Depth) {
    try { $items = @($Folder.GetFileSystemInfos()) }
    catch { $script:unread++; "  COULD NOT READ: $(Get-Shown $Folder.FullName)" | Out-Host; return }
    $names = @($items | Where-Object { $_.Attributes -band $hidden } | ForEach-Object { $_.Name; [IO.Path]::GetFileNameWithoutExtension($_.Name) })
    foreach ($i in $items) {
        if ($skip -contains $i.Name) { continue }
        $isHidden = [bool]($i.Attributes -band $hidden)
        $isFolder = $i -is [IO.DirectoryInfo]
        $entry = New-Object psobject -Property @{ Item = $i; Folder = $isFolder; Hidden = $isHidden; InHidden = $InHidden; AtRoot = ($Depth -eq 0); HiddenNames = $names; Kind = '' }
        $entry.Kind = Get-Kind $entry
        $entry
        if ($isFolder -and -not ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            if ($Depth -ge 60) { $script:unread++; "  TOO DEEP: $(Get-Shown $i.FullName)" | Out-Host }
            else { Get-Tree $i ($InHidden -or $isHidden) ($Depth + 1) }
        }
    }
}

function Test-BadLink($Entry) {
    # A shortcut that starts a command or a script
    try { $b = [IO.File]::ReadAllBytes($Entry.Item.FullName) } catch { return $true }
    $odd = if ($b.Length -gt 1) { [Text.Encoding]::Unicode.GetString($b, 1, $b.Length - 1) }
    if (([Text.Encoding]::ASCII.GetString($b) + [Text.Encoding]::Unicode.GetString($b) + $odd) -match $engines) { return $true }
    # A shortcut beside a hidden item with the same name
    $Entry.HiddenNames -contains [IO.Path]::GetFileNameWithoutExtension($Entry.Item.Name)
}

# "bad" moves to quarantine, "look" is only listed, "data" is everything else.
function Get-Kind($Entry) {
    if ($Entry.Folder) { return 'data' }
    $type = $Entry.Item.Extension
    # The USB coin miner keeps files like u288853.dat or x123456.vbs in "sysvolume" or "rootdir".
    if ($Entry.Item.FullName -match '^\\\\\?\\[A-Z]:\\(sysvolume|rootdir)\\[^\\]+$' -and $Entry.Item.Name -match '^[ux]\d{6}\.') { return 'bad' }
    # Windows reads this file only in the top folder. Deeper ones belong to driver packages.
    if ($Entry.AtRoot -and $Entry.Item.Name -eq 'autorun.inf') { return 'bad' }
    if ($type -eq '.lnk') { if (Test-BadLink $Entry) { return 'bad' } else { return 'look' } }
    if ($scriptTypes -contains $type) {
        if ($Entry.AtRoot -or $Entry.Hidden) { return 'bad' }
        if ($Entry.InHidden) { return 'look' }
    }
    if ($programTypes -contains $type -and ($Entry.AtRoot -or $Entry.Hidden -or $Entry.InHidden)) { return 'look' }
    'data'
}

function Get-Sha([string]$Path) {
    $sha = [Security.Cryptography.SHA256]::Create()
    $stream = $null
    try {
        $stream = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        [BitConverter]::ToString($sha.ComputeHash($stream))
    } finally { if ($stream) { $stream.Dispose() }; $sha.Dispose() }
}

# True when Defender refused the file: Windows error 225 (infected) or 226 (removed because infected).
function Test-VirusError([Exception]$Problem) {
    while ($Problem.InnerException) { $Problem = $Problem.InnerException }
    ($Problem.HResult -band 0xFFFF) -in 225, 226
}

# Copies every data file and compares each copy with the original. Returns the number of problems.
function Copy-Data($Files, [string]$Root, [string]$Target) {
    $bytes = [long]($Files | ForEach-Object { $_.Item.Length } | Measure-Object -Sum).Sum
    $free = (New-Object IO.DriveInfo($Target.Substring(0, 1))).AvailableFreeSpace
    if ($bytes + 1GB -gt $free) { throw "Not enough space for the copy: $([math]::Ceiling($bytes / 1MB)) MB needed, plus 1 GB to spare." }
    "Copying $(@($Files).Count) files, $([math]::Ceiling($bytes / 1MB)) MB. Do not remove the drive ..." | Out-Host
    $problems = 0; $done = 0
    foreach ($f in $Files) {
        # Folder names that cannot be seen or opened normally become "_".
        $parts = $f.Item.FullName.Substring($Root.Length).Split('\') | ForEach-Object { if ($_ -match $invisible) { '_' } else { $_ -replace '[ .]+$', '_' } }
        $to = "\\?\$Target\$($parts -join '\')"
        try {
            [void][IO.Directory]::CreateDirectory($to.Substring(0, $to.LastIndexOf('\')))
            [IO.File]::Copy($f.Item.FullName, $to, $false)
            [IO.File]::SetAttributes($to, [IO.FileAttributes]::Normal)
            if ((Get-Sha $f.Item.FullName) -ne (Get-Sha $to)) { throw 'the copy is different' }
            $done++
        } catch {
            if (Test-VirusError $_.Exception) {
                # Not a reason to stop: nobody wants a copy of this one.
                $script:blocked[$f.Item.FullName] = $true
                try { [IO.File]::Delete($to) } catch { "  Defender keeps the copy locked: $(Get-Shown $to)" | Out-Host }
                "  BLOCKED BY DEFENDER, not copied: $(Get-Shown $f.Item.FullName)" | Out-Host
                continue
            }
            $problems++; "  NOT COPIED: $(Get-Shown $f.Item.FullName) ($(Get-Shown $_.Exception.Message))" | Out-Host
        }
    }
    "Copied and compared: $done of $(@($Files).Count) files, to $Target" | Out-Host
    $problems
}

try {
    if ($Drive -notmatch '^[A-Za-z]:?\\?$') { throw 'Give a drive letter, like -Drive E:' }
    $letter = $Drive.Substring(0, 1).ToUpperInvariant()
    if ("${letter}:" -eq $env:SystemDrive) { throw 'This is the Windows drive. Use this script only on a USB drive.' }
    $root = "\\?\${letter}:\"
    if (-not [IO.Directory]::Exists($root)) { throw "Drive ${letter}: was not found." }
    if ($Backup) {
        if ($Backup -notmatch '^[A-Za-z]:\\[^\\]') { throw 'Give a full folder for the copy, like -Backup C:\USB-Backup' }
        if ($Backup.Substring(0, 1) -eq $letter) { throw 'The copy must go to another drive.' }
        # A new folder each time, so an older copy is never overwritten.
        $Backup = $Backup.TrimEnd('\') + '\' + (Get-Date -Format 'yyyyMMdd_HHmmss')
    } elseif ($Apply -and -not $NoBackup) {
        throw 'Add -Backup C:\USB-Backup, so your files are copied before the drive is changed.'
    }

    $all = @(Get-Tree (New-Object IO.DirectoryInfo($root)) $false 0)
    $bad = @($all | Where-Object { $_.Kind -eq 'bad' })
    $look = @($all | Where-Object { $_.Kind -eq 'look' })
    $data = @($all | Where-Object { $_.Kind -eq 'data' -and -not $_.Folder })
    $unhide = @($all | Where-Object { $_.Kind -eq 'data' -and $_.Hidden })

    "Drive ${letter}: has $($data.Count) data files."
    "Suspicious, to quarantine: $($bad.Count)"
    $bad | ForEach-Object { "  $(Get-Shown $_.Item.FullName)" }
    "Hidden, to show again: $($unhide.Count)"
    $unhide | ForEach-Object { "  $(Get-Shown $_.Item.FullName)" }
    "Look at these yourself. Not touched and not copied. Do NOT open them: $($look.Count)"
    $look | ForEach-Object { "  $(Get-Shown $_.Item.FullName)" }
    if ($script:unread) { "WARNING: $($script:unread) folder(s) could not be read. The list is not complete." }

    if ($Backup) {
        $problems = [int](Copy-Data $data $root $Backup)
        if ($problems -or $script:unread) { throw 'Not everything could be copied, so the drive was not changed. Save the missing files another way first.' }
    }
    if (-not $Apply) { 'OK: only looked. Nothing on the drive was changed.'; exit 0 }

    $quarantine = Join-Path $PSScriptRoot "private\usb-quarantine\$(Get-Date -Format 'yyyyMMdd_HHmmss')"
    if ($bad.Count) {
        try { New-Item -ItemType Directory -Path $quarantine -Force | Out-Null }
        catch { throw 'The quarantine folder could not be made. Run this as Administrator. The drive was not changed.' }
    }
    $failed = 0; $moved = 0; $number = 0
    $list = @(foreach ($e in $bad) {
        $number++
        $from = $e.Item.FullName
        $to = Join-Path $quarantine ('{0:d4}.quarantine' -f $number)
        try {
            [IO.File]::SetAttributes($from, [IO.FileAttributes]::Normal)
            [IO.File]::Move($from, $to)
            $moved++
            New-Object psobject -Property @{ Original = $from.Replace('\\?\', ''); Quarantine = $to }
        } catch {
            # Defender may remove the file first. Gone is fine.
            if ([IO.File]::Exists($from)) { $failed++; "  COULD NOT MOVE: $(Get-Shown $from)" | Out-Host }
        }
    })
    if ($list.Count) { $list | Export-Csv -LiteralPath (Join-Path $quarantine 'list.csv') -NoTypeInformation -Encoding UTF8 }

    foreach ($e in $unhide) {
        try {
            $now = [int][IO.File]::GetAttributes($e.Item.FullName)
            [IO.File]::SetAttributes($e.Item.FullName, [IO.FileAttributes]($now -band (-bnot 6)))   # Hidden and System
        } catch { $failed++; "  COULD NOT SHOW: $(Get-Shown $e.Item.FullName)" }
    }
    # Every other file must still be in its place. Defender may have removed one it blocked.
    $kept = @($all | Where-Object { $_.Kind -ne 'bad' -and -not $_.Folder })
    $before = 0
    foreach ($e in $kept) {
        $path = $e.Item.FullName
        if ([IO.File]::Exists($path)) { $before++ }
        elseif ($script:blocked[$path]) { "  REMOVED BY DEFENDER: $(Get-Shown $path)" }
        else { $failed++; "  MISSING NOW, look in the Defender history: $(Get-Shown $path)" }
    }

    # Give folders with an invisible name a real one. Deepest first, so the other paths stay right.
    foreach ($e in @($all | Where-Object { $_.Folder -and $_.Item.Name -match $invisible } | Sort-Object { $_.Item.FullName.Length } -Descending)) {
        $path = $e.Item.FullName
        $parent = $path.Substring(0, $path.LastIndexOf('\'))
        $n = 1; while ([IO.Directory]::Exists("$parent\Recovered files $n")) { $n++ }
        try { [IO.Directory]::Move($path, "$parent\Recovered files $n"); "The folder with the invisible name is now: $(Get-Shown "$parent\Recovered files $n")" }
        catch { $failed++; "  COULD NOT RENAME: $(Get-Shown $path)" }
    }

    # Look again. Count everything that should still be there, programs included: a program in a folder
    # that is no longer hidden counts as data now, and could cover up a missing file.
    $after = @(Get-Tree (New-Object IO.DirectoryInfo($root)) $false 0)
    $left = @($after | Where-Object { $_.Kind -eq 'bad' }).Count
    $count = @($after | Where-Object { $_.Kind -ne 'bad' -and -not $_.Folder }).Count
    "Moved to quarantine: $moved. Other files before: $before, after: $count. Blocked by Defender: $($script:blocked.Count)."
    if ($failed -or $left -or $count -ne $before -or $script:unread) {
        "NOT FINISHED: $failed step(s) failed, $left suspicious file(s) left. If they come back, this PC is still infected."
        exit 1
    }
    'OK: the drive is repaired. Scan it with Defender before you use it.'
    exit 0
} catch {
    "STOP: $(Get-Shown $_.Exception.Message)"
    exit 2
}
