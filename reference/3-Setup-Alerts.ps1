# 3-Setup-Alerts.ps1  -  Sends a phone alert through your own ntfy server when Defender finds malware
# or when its real-time protection is turned off. Run once per PC, as Administrator or from MeshCentral.
#   powershell -ExecutionPolicy Bypass -File .\3-Setup-Alerts.ps1 -NtfyUrl https://ntfy.example.com/office-alerts -Token tk_xxxxx
#   Remove it again: powershell -ExecutionPolicy Bypass -File .\3-Setup-Alerts.ps1 -Uninstall
param([string]$NtfyUrl, [string]$Token, [switch]$Uninstall)
$ErrorActionPreference = 'Stop'
$task = 'OfficeScan Alerts'
$dir  = Join-Path $env:ProgramFiles 'OfficeScanAlerts'

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
    Write-Output 'Alerts removed.'; exit 0
}
if ($NtfyUrl -notmatch '^https?://[^/]+/[A-Za-z0-9_-]+$') { Write-Output 'Give -NtfyUrl like https://ntfy.example.com/office-alerts'; exit 1 }

New-Item -ItemType Directory -Path $dir -Force | Out-Null
# Only SYSTEM and Administrators may read or change this folder (it holds the token)
& icacls.exe $dir /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { Write-Output 'Could not protect the folder. Run as Administrator.'; exit 1 }

@{ Url = $NtfyUrl; Token = $Token } | ConvertTo-Json | Out-File (Join-Path $dir 'config.json') -Encoding ASCII

@'
param([string]$Dir = $PSScriptRoot, [switch]$Test)
$cfg = Get-Content (Join-Path $Dir 'config.json') -Raw | ConvertFrom-Json
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
function Send([string]$title, [string]$body, [string]$priority) {
    $h = @{ Title = $title; Priority = $priority }
    if ($cfg.Token) { $h.Authorization = "Bearer $($cfg.Token)" }
    Invoke-RestMethod -Uri $cfg.Url -Method Post -Headers $h -Body ([Text.Encoding]::UTF8.GetBytes($body)) -TimeoutSec 20 | Out-Null
}
$pc = [Environment]::MachineName
if ($Test) {
    try { Send "Test: $pc" 'Alerts are working on this PC.' 'default'; exit 0 } catch { Write-Output "Error: $($_.Exception.Message)"; exit 1 }
}

$log = 'Microsoft-Windows-Windows Defender/Operational'
$stateFile = Join-Path $Dir 'last.txt'
$last = [long]0
if (Test-Path -LiteralPath $stateFile) { $last = [long](Get-Content $stateFile -TotalCount 1) }
$what = @{ 1116 = 'Malware found'; 1117 = 'Defender took action'; 1119 = 'Defender could NOT remove it'
           5001 = 'Real-time protection OFF'; 5010 = 'Malware scanning OFF'; 5012 = 'Virus scanning OFF' }
$events = @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = [int[]]@($what.Keys) } -ErrorAction SilentlyContinue |
    Where-Object { $_.RecordId -gt $last } | Sort-Object RecordId)
foreach ($e in $events) {
    $d = @{}; foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
    $body = "$($what[[int]$e.Id])`nTime: $($e.TimeCreated)"
    foreach ($k in 'Threat Name','Severity Name','Path','Action Name','Detection User') { if ($d[$k]) { $body += "`n${k}: $($d[$k])" } }
    if ($body.Length -gt 3000) { $body = $body.Substring(0, 3000) }
    $prio = 'high'; if ($e.Id -eq 1117) { $prio = 'default' }; if ($e.Id -eq 1119) { $prio = 'urgent' }
    try { Send "$pc - $($what[[int]$e.Id])" $body $prio } catch { exit 1 }   # not sent: tried again on the next run
    Set-Content -Path $stateFile -Value $e.RecordId
}
'@ | Out-File (Join-Path $dir 'send-alert.ps1') -Encoding ASCII

# Start from now: do not send old detections
$log = 'Microsoft-Windows-Windows Defender/Operational'
$newest = Get-WinEvent -LogName $log -MaxEvents 1 -ErrorAction SilentlyContinue
$n = 0; if ($newest) { $n = $newest.RecordId }
Set-Content -Path (Join-Path $dir 'last.txt') -Value $n

$ps1 = Join-Path $dir 'send-alert.ps1'
$xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <EventTrigger><Enabled>true</Enabled><Subscription>&lt;QueryList&gt;&lt;Query Id="0" Path="$log"&gt;&lt;Select Path="$log"&gt;*[System[(EventID=1116 or EventID=1117 or EventID=1119 or EventID=5001 or EventID=5010 or EventID=5012)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription></EventTrigger>
    <TimeTrigger><Repetition><Interval>PT30M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition><StartBoundary>2026-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>Queue</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author"><Exec><Command>powershell.exe</Command><Arguments>-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$ps1"</Arguments></Exec></Actions>
</Task>
"@
Register-ScheduledTask -TaskName $task -Xml $xml -Force | Out-Null

& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $ps1 -Test
if ($LASTEXITCODE -eq 0) { Write-Output 'Done. Check your phone for the test message.' } else { Write-Output 'Installed, but the test message was not sent. Check the address and token.' }
