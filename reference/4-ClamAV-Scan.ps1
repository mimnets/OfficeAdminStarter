# 4-ClamAV-Scan.ps1  -  Installs ClamAV (open source, GPL) from its official GitHub release, updates it and scans.
# Run as Administrator or from MeshCentral.
#   Scan users' files   : powershell -ExecutionPolicy Bypass -File .\4-ClamAV-Scan.ps1
#   Scan a USB drive    : powershell -ExecutionPolicy Bypass -File .\4-ClamAV-Scan.ps1 -Path E:
#   Move what it finds  : add -Quarantine   (without it, the script only reports)
#   Scan all of C:      : add -Full         (report only, takes hours)
#   Scan every week     : add -Weekly       (Wednesday 13:00, reports to ntfy if 3-Setup-Alerts.ps1 was run)
param([string[]]$Path, [switch]$Quarantine, [switch]$Full, [switch]$Weekly)
$ErrorActionPreference = 'Stop'
$ver  = '1.5.5'
$sha  = '90169F5E551010BFBD0208B50D9B2FA8988EF396CCCBD46B0CC8CAE03E22A4A4'
$url  = "https://github.com/Cisco-Talos/clamav/releases/download/clamav-$ver/clamav-$ver.win.x64.zip"
$inst = Join-Path $env:ProgramFiles 'OfficeScanClamAV'
$bin  = Join-Path $inst $ver
$db   = Join-Path $inst 'database'
$out  = Join-Path $env:ProgramData 'OfficeScan'
$certs = Join-Path $bin 'certs'
if ($Full -and $Quarantine) { Write-Output 'STOP: -Full only reports. A false alarm on a Windows file could stop the PC from starting.'; exit 2 }
foreach ($d in $inst, $db, $out) { New-Item -ItemType Directory -Path $d -Force | Out-Null }

if (-not (Test-Path -LiteralPath (Join-Path $bin 'clamscan.exe'))) {
    if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { Write-Output 'This script needs 64-bit Windows and 64-bit PowerShell.'; exit 2 }
    Write-Output "Downloading ClamAV $ver (about 215 MB) ..."
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
    $zip = Join-Path $inst 'clamav.zip'
    $old = $ProgressPreference; $ProgressPreference = 'SilentlyContinue'
    Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
    $ProgressPreference = $old
    if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $sha) { Remove-Item -LiteralPath $zip; Write-Output 'STOP: the download does not match the expected file.'; exit 2 }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $tmp = "$bin.new"; if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force }
    $z = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        foreach ($e in $z.Entries) {
            $rel = $e.FullName.Substring($e.FullName.IndexOf('/') + 1)
            if (-not $e.Name -or $rel -match '\.(pdb|lib)$|^(UserManual|include)/') { continue }
            $to = Join-Path $tmp $rel
            New-Item -ItemType Directory -Path (Split-Path $to) -Force | Out-Null
            [IO.Compression.ZipFileExtensions]::ExtractToFile($e, $to, $true)
        }
    } finally { $z.Dispose() }
    Move-Item -LiteralPath $tmp -Destination $bin
    Remove-Item -LiteralPath $zip
}

$conf = Join-Path $inst 'freshclam.conf'
"DatabaseDirectory `"$db`"`r`nDatabaseMirror database.clamav.net" | Out-File $conf -Encoding ASCII
Write-Output 'Updating virus signatures ...'
& (Join-Path $bin 'freshclam.exe') "--config-file=$conf" "--cvdcertsdir=$certs" | Out-Null
$upd = $LASTEXITCODE
if ($upd -ne 0) { Write-Output "WARNING: signature update failed (code $upd). Using the older signatures, if there are any." }
if (-not (Get-ChildItem -LiteralPath $db -File | Where-Object { $_.Extension -match '^\.(cvd|cld|hdb|ndb)$' })) { Write-Output 'STOP: there are no virus signatures, so nothing can be scanned. Check the internet connection.'; exit 2 }

if ($Weekly) {
    $self = Join-Path $inst '4-ClamAV-Scan.ps1'
    if ($PSCommandPath -ne $self) { Copy-Item -LiteralPath $PSCommandPath -Destination $self -Force }
    $a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$self`""
    $t = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Wednesday -At '13:00' -RandomDelay (New-TimeSpan -Hours 2)
    $s = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -Priority 8
    $u = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName 'OfficeScan ClamAV weekly' -Action $a -Trigger $t -Settings $s -Principal $u -Force | Out-Null
    Write-Output 'Weekly scan is set: Wednesday 13:00.'
}

if ($Full) { $Path = @("$env:SystemDrive\") }
elseif (-not $Path) { $Path = @("$env:SystemDrive\Users", $env:ProgramData, "$env:SystemRoot\Temp") }
$targets = @(foreach ($p in $Path) {   # @( ) matters: a single string would be split into letters
    if ($p -match '^[A-Za-z]:\\?$') { $p = $p.Substring(0, 2) + '\' } elseif ($p.Length -gt 1) { $p = $p.TrimEnd('\') }
    if (Test-Path -LiteralPath $p) { $p } else { Write-Host "Not found, skipped: $p" }
})
if (-not $targets.Count) { Write-Output 'Nothing to scan.'; exit 2 }

$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$log = Join-Path $out "ClamAV_$([Environment]::MachineName)_$stamp.txt"
$opt = @('--recursive', '--infected', "--database=$db", "--cvdcertsdir=$certs", "--log=$log", '--exclude-dir=OfficeScan')
if ($Quarantine) {
    $q = Join-Path $inst "quarantine\$stamp"
    New-Item -ItemType Directory -Path $q -Force | Out-Null
    $opt += "--move=$q"
}
Write-Output "Scanning: $($targets -join ', ')"
& (Join-Path $bin 'clamscan.exe') @opt @targets | Out-Null
$code = $LASTEXITCODE
$text = @(); if (Test-Path -LiteralPath $log) { $text = @(Get-Content -LiteralPath $log) }
$found = @($text | Where-Object { $_ -match ' FOUND$' })
# Without a summary that shows loaded signatures and scanned files, "0 found" would mean nothing
$known = 0; $files = 0
foreach ($l in $text) { if ($l -match '^Known viruses: (\d+)') { $known = [int]$Matches[1] }; if ($l -match '^Scanned files: (\d+)') { $files = [int]$Matches[1] } }
if ($known -eq 0 -or $files -eq 0) { Write-Output "SCAN FAILED (code $code). This PC was NOT checked. See the log: $log"; exit 2 }

Write-Output "`n=== RESULT: $($found.Count) infected file(s), $files file(s) scanned with $known signatures ==="
$found | ForEach-Object { "  $_" }
if ($found.Count -and $Quarantine) { Write-Output "Moved to: $q (check the log for files that were in use)" }
if ($found.Count -and -not $Quarantine) { Write-Output 'Nothing was moved. Run again with -Quarantine to move them.' }
if ($code -eq 2) { Write-Output 'Some files could not be read (often because they are in use). See the log.' }
Write-Output "Log: $log"

$cfgFile = Join-Path $env:ProgramFiles 'OfficeScanAlerts\config.json'
if ($found.Count -and (Test-Path -LiteralPath $cfgFile)) {
    try {
        $c = Get-Content $cfgFile -Raw | ConvertFrom-Json
        $h = @{ Title = "$([Environment]::MachineName) - ClamAV found $($found.Count) file(s)"; Priority = 'high' }
        if ($c.Token) { $h.Authorization = "Bearer $($c.Token)" }
        $body = ($found | Select-Object -First 10) -join "`n"
        Invoke-RestMethod -Uri $c.Url -Method Post -Headers $h -Body ([Text.Encoding]::UTF8.GetBytes($body)) -TimeoutSec 20 | Out-Null
    } catch { Write-Output "Phone alert was not sent: $($_.Exception.Message)" }
}
if ($found.Count) { exit 1 } elseif ($code -gt 1) { exit 2 } else { exit 0 }
