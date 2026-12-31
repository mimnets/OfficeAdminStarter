# Places Defender was told not to look at.
$ErrorActionPreference = 'Stop'
$p = Get-MpPreference
if (-not $p) { throw 'Defender gave no settings.' }
$facts = @{
    paths      = @(@($p.ExclusionPath) | Where-Object { $_ } | ForEach-Object { [string]$_ })
    processes  = @(@($p.ExclusionProcess) | Where-Object { $_ } | ForEach-Object { [string]$_ })
    extensions = @(@($p.ExclusionExtension) | Where-Object { $_ } | ForEach-Object { [string]$_ })
}
# Without enough rights, Defender puts a message such as "N/A: Must be an administrator ..." in the list.
foreach ($v in $facts.paths + $facts.processes + $facts.extensions) {
    if ($v -like 'N/A:*') { throw "Defender does not show the exclusions. $v" }
}
$facts
