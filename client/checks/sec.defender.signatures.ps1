# How old Defender's virus list is.
$s = Get-MpComputerStatus
if (-not $s -or $null -eq $s.AntivirusSignatureAge) { throw 'Defender gave no signature age.' }
@{ age_days = [long]$s.AntivirusSignatureAge; updated = Get-UtcText $s.AntivirusSignatureLastUpdated }
