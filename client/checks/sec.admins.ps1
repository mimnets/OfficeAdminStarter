# Who has administrator rights. The group is found by its number, because its name differs by language.
$sid = 'S-1-5-32-544'
$members = @(); $method = 'cmdlet'
try {
    foreach ($m in @(Get-LocalGroupMember -SID $sid)) { $members += @{ name = [string]$m.Name; sid = [string]$m.SID } }
} catch {
    # Get-LocalGroupMember fails when a member is a deleted or an Entra ID account.
    $method = 'adsi'; $members = @()
    $group = (New-Object Security.Principal.SecurityIdentifier($sid)).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    foreach ($m in @(([ADSI]"WinNT://./$group,group").Invoke('Members'))) {
        $t = $m.GetType()
        $id = (New-Object Security.Principal.SecurityIdentifier([byte[]]$t.InvokeMember('ObjectSid', 'GetProperty', $null, $m, $null), 0)).Value
        $path = [string]$t.InvokeMember('AdsPath', 'GetProperty', $null, $m, $null)
        $members += @{ name = ($path -replace '^WinNT://', '').Replace('/', '\'); sid = $id }
    }
}
if (-not $members.Count) { throw 'The administrators group looks empty. That is not possible.' }
$local = @{}
foreach ($u in @(Get-LocalUser)) { $local[[string]$u.SID] = [bool]$u.Enabled }
foreach ($m in $members) {
    $m.local = $local.ContainsKey($m.sid)
    $m.enabled = if ($m.local) { $local[$m.sid] } else { $true }
}
@{ members = @($members); method = $method }
