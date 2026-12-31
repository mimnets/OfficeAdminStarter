# 2-USB-Repair.ps1  -  Restores files on a USB drive hit by a shortcut virus.
#   Preview only : powershell -ExecutionPolicy Bypass -File .\2-USB-Repair.ps1 -Drive E:
#   Do the repair: powershell -ExecutionPolicy Bypass -File .\2-USB-Repair.ps1 -Drive E: -Apply
# Suspicious files are MOVED to C:\ProgramData\OfficeScan\Quarantine, never deleted.
# Clean the PC first. An infected PC will infect the drive again.
param([Parameter(Mandatory = $true)][string]$Drive, [switch]$Apply)
$ErrorActionPreference = 'Stop'

if ($Drive -match '^[A-Za-z]:?\\?$') { $Drive = $Drive.Substring(0,1).ToUpper() + ':\' }
if (-not (Test-Path -LiteralPath $Drive)) { Write-Output "Drive $Drive not found."; exit 1 }
$root = (Get-Item -LiteralPath $Drive -Force).FullName
if ($env:SystemDrive -and $root.StartsWith($env:SystemDrive, [StringComparison]::OrdinalIgnoreCase)) {
    Write-Output 'STOP: this is the Windows drive. Use this script only on a USB drive.'; exit 1
}

$base = $env:ProgramData; if (-not $base) { $base = [IO.Path]::GetTempPath() }
$qDir = Join-Path (Join-Path (Join-Path $base 'OfficeScan') 'Quarantine') (Get-Date -Format 'yyyyMMdd_HHmmss')
$skip = 'System Volume Information', '$RECYCLE.BIN', 'desktop.ini', 'Thumbs.db'
$scriptExt = '.vbs','.vbe','.js','.jse','.wsf','.wsh','.hta','.bat','.cmd','.scr','.pif'
$engines = 'cmd\.exe|wscript|cscript|powershell|mshta|rundll32|regsvr32|explorer\.exe.*&|\.vbs|\.vbe|\.jse|\.wsf|\.bat'
$hiddenBit = [IO.FileAttributes]::Hidden

if ($Apply -and (Get-Command Start-MpScan -ErrorAction SilentlyContinue)) {
    Write-Output "Defender is scanning $root ..."
    try { Start-MpScan -ScanType CustomScan -ScanPath $root } catch { Write-Output "Defender scan did not run: $($_.Exception.Message)" }
}

$script:inHidden = @{}   # items inside a hidden folder
function Get-Tree([string]$path, [bool]$hid = $false) {
    foreach ($i in (Get-ChildItem -LiteralPath $path -Force -ErrorAction SilentlyContinue)) {
        if ($skip -contains $i.Name) { continue }
        if ($hid) { $script:inHidden[$i.FullName] = $true }
        $i
        if ($i.PSIsContainer -and -not ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) { Get-Tree $i.FullName ($hid -or [bool]($i.Attributes -band $hiddenBit)) }
    }
}
function Test-BadLink($f) {
    # Shortcut that starts a command or script
    try { $b = [IO.File]::ReadAllBytes($f.FullName) } catch { return $true }
    $even = [Text.Encoding]::Unicode.GetString($b)
    $odd = ''; if ($b.Length -gt 1) { $odd = [Text.Encoding]::Unicode.GetString($b, 1, $b.Length - 1) }
    if (([Text.Encoding]::ASCII.GetString($b) + $even + $odd) -match $engines) { return $true }
    # Shortcut that sits beside a hidden item with the same name
    $n = [IO.Path]::GetFileNameWithoutExtension($f.Name)
    foreach ($h in (Get-ChildItem -LiteralPath $f.DirectoryName -Force -ErrorAction SilentlyContinue)) {
        if (($h.Attributes -band $hiddenBit) -and ($h.Name -eq $n -or [IO.Path]::GetFileNameWithoutExtension($h.Name) -eq $n)) { return $true }
    }
    return $false
}

$bad = @(); $unhide = @(); $review = @()
foreach ($i in @(Get-Tree $root)) {
    $isHidden = [bool]($i.Attributes -band $hiddenBit)
    if (-not $i.PSIsContainer) {
        $e = $i.Extension.ToLower()
        $atRoot = ($i.DirectoryName.TrimEnd('\','/') -eq $root.TrimEnd('\','/'))
        if ($i.Name -eq 'autorun.inf') { $bad += $i; continue }
        if ($e -eq '.lnk') { if (Test-BadLink $i) { $bad += $i } else { $review += $i }; continue }
        if ($scriptExt -contains $e -and ($atRoot -or $isHidden)) { $bad += $i; continue }
        if ($scriptExt -contains $e -and $script:inHidden[$i.FullName]) { $review += $i; continue }
        if (('.exe','.dll','.com' -contains $e) -and ($atRoot -or $isHidden -or $script:inHidden[$i.FullName])) { $review += $i; continue }
    }
    if ($isHidden) { $unhide += $i }
}

Write-Output "`nSuspicious, to quarantine: $($bad.Count)";  $bad    | ForEach-Object { "  $($_.FullName)" }
Write-Output "`nHidden, to show again: $($unhide.Count)";   $unhide | ForEach-Object { "  $($_.FullName)" }
Write-Output "`nLook at these yourself, not touched (do NOT open them; delete any you do not know): $($review.Count)"; $review | ForEach-Object { "  $($_.FullName)" }

if (-not $Apply) { Write-Output "`nPREVIEW ONLY. Nothing was changed. Add -Apply to repair."; exit 0 }

$fail = 0; $moved = 0
if ($bad.Count) { New-Item -ItemType Directory -Path $qDir -Force | Out-Null }
$n = 0
$log = foreach ($f in $bad) {
    $n++; $to = Join-Path $qDir ("{0:d4}_{1}.quarantine" -f $n, $f.Name)
    try {
        $f.Attributes = [IO.FileAttributes]::Normal
        Move-Item -LiteralPath $f.FullName -Destination $to
        $moved++
        [pscustomobject]@{ Original = $f.FullName; Quarantine = $to }
    } catch { $fail++; Write-Warning "Could not move $($f.FullName): $($_.Exception.Message)" }
}
if ($log) { $log | Export-Csv -Path (Join-Path $qDir 'list.csv') -NoTypeInformation -Encoding UTF8 }
$clear = 2 + 4   # Hidden + System
foreach ($i in $unhide) {
    try { $i.Attributes = [IO.FileAttributes](([int]$i.Attributes) -band (-bnot $clear)) } catch { $fail++; Write-Warning "Could not unhide $($i.FullName): $($_.Exception.Message)" }
}
Write-Output "`nDONE. Quarantined: $moved  Failed: $fail"
if ($bad.Count) { Write-Output "Quarantine folder: $qDir" }
