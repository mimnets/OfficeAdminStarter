# What Defender found. An error here must reach the report: no answer does not mean no threats.
$ErrorActionPreference = 'Stop'
$names = @{}
$threats = @()
$all = @(Get-MpThreat | Where-Object { $_ } | Sort-Object { -not $_.IsActive }, { -not $_.DidThreatExecute })
foreach ($t in $all) {
    $names[[string]$t.ThreatID] = [string]$t.ThreatName
    if ($threats.Count -lt 200) {
        $threats += @{ id = [string]$t.ThreatID; name = [string]$t.ThreatName; active = [bool]$t.IsActive; executed = [bool]$t.DidThreatExecute }
    }
}
$detections = @()
$found = @(Get-MpThreatDetection | Where-Object { $_ } | Sort-Object InitialDetectionTime -Descending)
foreach ($d in ($found | Select-Object -First 200)) {
    $time = if ($d.InitialDetectionTime) {
        $d.InitialDetectionTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    }
    $detections += @{
        threat_id = [string]$d.ThreatID; name = [string]$names[[string]$d.ThreatID]; time = $time
        resources = @(@($d.Resources) | Where-Object { $_ } | Select-Object -First 5 | ForEach-Object { [string]$_ })
        action_success = [bool]$d.ActionSuccess
    }
}
@{ threats = @($threats); detections = @($detections); threat_count = $all.Count; detection_count = $found.Count }
