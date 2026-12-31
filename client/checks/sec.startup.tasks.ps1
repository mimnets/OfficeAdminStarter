# Scheduled tasks that do not start a normal Windows program.
$engines = '^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)(\.exe)?$'
$folders = @{}
foreach ($u in @(Get-PcUser)) { $folders[$u.sid] = $u.folder; $folders[$u.name] = $u.folder }
$entries = @(); $total = 0
foreach ($t in @(Get-ScheduledTask)) {
    foreach ($a in @($t.Actions)) {
        if (-not $a -or -not $a.Execute) { continue }   # COM handlers have no command
        $total++
        $who = [string]$t.Principal.UserId
        $e = Get-StartEntry "$($t.TaskPath)$($t.TaskName)" $who $a.Execute $a.Arguments $folders[$who.Split('\')[-1]]
        $p = [string]$e.file.path
        # Only administrators can change these folders, so a normal program there is left out.
        $safe = $e.file.exists -and $p -match '^[A-Za-z]:\\(Windows|Program Files|Program Files \(x86\))\\' -and $p -notmatch '^[A-Za-z]:\\Windows\\Temp\\'
        if ($safe -and $p.Split('\')[-1] -notmatch $engines) { continue }
        $e.enabled = [string]$t.State -ne 'Disabled'
        $entries += $e
    }
}
if (-not $total) { throw 'No scheduled task could be read.' }
@{ total = $total; count = $entries.Count; entries = @($entries | Select-Object -First 200) }
