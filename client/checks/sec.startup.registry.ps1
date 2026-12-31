# Run and RunOnce, for the PC and for every signed-in user.
$places = @(
    @{ root = 'Registry::HKEY_LOCAL_MACHINE\Software'; who = ''; folder = '' }
    @{ root = 'Registry::HKEY_LOCAL_MACHINE\Software\WOW6432Node'; who = ''; folder = '' }
)
$out = @()
foreach ($u in @(Get-PcUser)) {
    if ($u.loaded) { $places += @{ root = "Registry::HKEY_USERS\$($u.sid)\Software"; who = $u.name; folder = $u.folder } }
    else { $out += $u.name }
}
$entries = @()
foreach ($p in $places) { foreach ($k in 'Run', 'RunOnce') {
    $path = "$($p.root)\Microsoft\Windows\CurrentVersion\$k"
    if (-not (Test-Path -LiteralPath $path)) { continue }
    $key = Get-Item -LiteralPath $path
    foreach ($n in @($key.GetValueNames())) {
        $v = [string]$key.GetValue($n, '', 'DoNotExpandEnvironmentNames')
        if ($v.Trim()) { $entries += Get-StartEntry $n $p.who $v '' $p.folder -OneLine }
    }
} }
@{ count = $entries.Count; entries = @($entries | Select-Object -First 200); signed_out_users = @($out) }
