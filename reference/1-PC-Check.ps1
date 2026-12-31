# 1-PC-Check.ps1  -  READ ONLY. Looks for signs of a shortcut virus. Changes and deletes nothing.
# Run as Administrator, or from MeshCentral as the agent (SYSTEM).
#   powershell -ExecutionPolicy Bypass -File .\1-PC-Check.ps1
$ErrorActionPreference = 'SilentlyContinue'
$outDir = Join-Path $env:ProgramData 'OfficeScan'
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
$report = Join-Path $outDir ("PC-Check_{0}_{1}.txt" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmmss'))
$script:lines = New-Object System.Collections.ArrayList
$script:flags = 0
function Say([string]$t)  { [void]$script:lines.Add($t); Write-Output $t }
function Flag([string]$t) { $script:flags++; Say "  [CHECK] $t" }

# Places where a script or program has little reason to start automatically
$badPlace  = '%(appdata|localappdata|temp|tmp|public)%|\\Users\\[^\\]+\\[^\\]+\.exe|\\Users\\Public\\|\\AppData\\|\\Windows\\Temp\\|\\ProgramData\\[^\\]+\.(vbs|vbe|js|jse|wsf|bat|cmd|exe)|C:\\Windows \\'
$badEngine = '(wscript|cscript|mshta)(\.exe)?|powershell.*(-enc|-e |hidden|downloadstring|iex)|\.(vbs|vbe|jse|js|wsf|hta)\b'
$pattern   = "$badPlace|$badEngine"

Say "=== PC CHECK: $env:COMPUTERNAME  $(Get-Date) ==="
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Say 'WARNING: not running as Administrator. Results will be incomplete.' }

Say "`n[1] Microsoft Defender"
$s = Get-MpComputerStatus
if ($s) {
    Say "  Real-time protection: $($s.RealTimeProtectionEnabled) | Signature age (days): $($s.AntivirusSignatureAge)"
    if (-not $s.RealTimeProtectionEnabled) { Flag 'Real-time protection is OFF (normal only if another antivirus is installed)' }
    if ($s.AntivirusSignatureAge -gt 3)    { Flag 'Virus signatures are old' }
    $p = Get-MpPreference
    foreach ($x in @($p.ExclusionPath) + @($p.ExclusionProcess) + @($p.ExclusionExtension)) { if ($x) { Flag "Defender exclusion: $x" } }
    foreach ($d in (Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | Select-Object -First 10)) {
        $n = (Get-MpThreat -ThreatID $d.ThreatID).ThreatName
        Flag "Past detection: $($d.InitialDetectionTime)  $n  $($d.Resources -join '; ')"
    }
} else { Say '  Defender not available (another antivirus may be active).' }

Say "`n[2] Scheduled tasks"
$script:okOneDrive = 0
# OneDrive's own tasks run from AppData. They are skipped only if every matching file is signed by Microsoft.
function Test-OneDrive([string]$exe) {
    if ($exe.Trim('"') -notmatch '^(%localappdata%|C:\\Users\\[^\\]+\\AppData\\Local)\\(Microsoft\\OneDrive\\([\d.]+\\)?OneDrive\w*\.exe)$') { return $false }
    $files = @(Get-Item -Path "C:\Users\*\AppData\Local\$($Matches[2])" -Force)
    if (-not $files.Count) { return $false }
    foreach ($f in $files) {
        $g = Get-AuthenticodeSignature -LiteralPath $f.FullName
        if ($g.Status -ne 'Valid' -or $g.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { return $false }
    }
    return $true
}
foreach ($t in Get-ScheduledTask) {
    foreach ($a in $t.Actions) {
        $c = "$($a.Execute) $($a.Arguments)"
        if ($c -match $badPlace -or ($c -match $pattern -and $t.TaskPath -notlike '\Microsoft\*')) {
            if (Test-OneDrive ([string]$a.Execute)) { $script:okOneDrive++ } else { Flag "$($t.TaskPath)$($t.TaskName) => $c" }
        }
    }
}

if ($script:okOneDrive) { Say "  OneDrive tasks signed by Microsoft, not counted: $script:okOneDrive" }

Say "`n[3] Startup registry keys (all signed-in users)"
$roots = @('Registry::HKEY_LOCAL_MACHINE\Software', 'Registry::HKEY_LOCAL_MACHINE\Software\WOW6432Node')
Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } |
    ForEach-Object { $roots += "Registry::HKEY_USERS\$($_.PSChildName)\Software" }
foreach ($r in $roots) { foreach ($k in 'Run','RunOnce') {
    $key = Get-Item -LiteralPath "$r\Microsoft\Windows\CurrentVersion\$k"
    if ($key) { foreach ($n in $key.GetValueNames()) {
        $v = [string]$key.GetValue($n)
        if ($v -match $pattern) { Flag "$n => $v" }
    } }
} }

Say "`n[4] Startup folders"
$startup = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")
Get-ChildItem 'C:\Users' -Directory | ForEach-Object { $startup += "$($_.FullName)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" }
foreach ($f in $startup) { Get-ChildItem -LiteralPath $f -Force -File | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object { Flag $_.FullName } }

Say "`n[5] Script files in common hiding places"
$ext = '.vbs','.vbe','.js','.jse','.wsf','.hta','.bat','.scr'
Get-ChildItem 'C:\Users\Public' -Recurse -Force -File | Where-Object { $ext -contains $_.Extension.ToLower() -or $_.Extension -eq '.exe' } | ForEach-Object { Flag "$($_.FullName)  ($($_.LastWriteTime))" }
Get-ChildItem 'C:\Users' -Directory | ForEach-Object { foreach ($d in 'AppData\Roaming','AppData\Local\Temp') {
    Get-ChildItem -LiteralPath (Join-Path $_.FullName $d) -Force -File | Where-Object { $ext -contains $_.Extension.ToLower() } | ForEach-Object { Flag "$($_.FullName)  ($($_.LastWriteTime))" }
} }
# Fake Windows folder with a trailing space, used by a USB coin miner
if ([IO.Directory]::GetDirectories('C:\') | Where-Object { $_ -eq 'C:\Windows ' }) { Flag 'Fake folder "C:\Windows " (space at the end) exists' }

Say "`n[6] Running now"
foreach ($p in Get-CimInstance Win32_Process) {
    if ($p.Name -match '^(wscript|cscript|mshta|ugate|tor)\.exe$') { Flag "PID $($p.ProcessId) $($p.Name): $($p.CommandLine)" }
}
Get-Service | Where-Object { $_.Name -match '^u\d{6}$' } | ForEach-Object { Flag "Service with random name: $($_.Name) ($($_.Status))" }
Get-NetTCPConnection -State Listen -LocalPort 9050 | ForEach-Object { Flag "Port 9050 (Tor) is open, PID $($_.OwningProcess)" }

Say "`n=== RESULT: $script:flags item(s) to check ==="
if (-not $isAdmin) { Say 'INCOMPLETE: run this again as Administrator before you trust the result.' }
Say '[CHECK] means "a person should look at this", not "this is a virus". Some normal apps start from AppData.'
$script:lines | Out-File -FilePath $report -Encoding UTF8
Write-Output "Report saved: $report"
