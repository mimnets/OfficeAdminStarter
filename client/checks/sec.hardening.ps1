# A few Windows settings that make attacks easier when they are wrong. A null value means "not set".
function Get-Setting([string]$Path, [string]$Name) {
    if (Test-Path -LiteralPath "Registry::HKEY_LOCAL_MACHINE\$Path") { (Get-Item -LiteralPath "Registry::HKEY_LOCAL_MACHINE\$Path").GetValue($Name) }
}
# ActiveStore is what really applies, group policy included.
$firewall = @(foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore)) { @{ profile = [string]$p.Name; enabled = ([string]$p.Enabled -eq 'True') } })
if (-not $firewall.Count) { throw 'The firewall gave no answer.' }
@{
    firewall = @($firewall)
    uac      = Get-Setting 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
    autorun  = Get-Setting 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
    wsh      = Get-Setting 'SOFTWARE\Microsoft\Windows Script Host\Settings' 'Enabled'
    smb1     = [bool](Get-SmbServerConfiguration).EnableSMB1Protocol
}
