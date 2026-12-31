# Startup folders of the PC and of every user, with the target of each shortcut.
$places = @(@{ who = ''; folder = ''; path = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp" })
foreach ($u in @(Get-PcUser)) { $places += @{ who = $u.name; folder = $u.folder; path = "$($u.folder)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" } }
$shell = New-Object -ComObject WScript.Shell
$entries = @()
foreach ($p in $places) {
    if (-not (Test-Path -LiteralPath $p.path)) { continue }
    foreach ($f in @(Get-ChildItem -LiteralPath $p.path -Force -File)) {
        if ($f.Name -eq 'desktop.ini') { continue }
        $program = $f.FullName; $arguments = ''
        if ($f.Extension -eq '.lnk') {
            $l = $shell.CreateShortcut($f.FullName)
            if ($l.TargetPath) { $program = $l.TargetPath; $arguments = $l.Arguments }
        }
        $entries += Get-StartEntry $f.Name $p.who $program $arguments $p.folder
    }
}
@{ count = $entries.Count; entries = @($entries | Select-Object -First 200) }
