# Is Defender's real-time protection on, and is another antivirus active?
$ErrorActionPreference = 'Stop'
$facts = @{ available = $false; enabled = $null; mode = $null; service = 'Missing'; other_antivirus = @() }

$service = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
if ($service) { $facts.service = [string]$service.Status }

try {
    $s = Get-MpComputerStatus
    if ($s) {
        $facts.available = $true
        $facts.enabled = [bool]$s.RealTimeProtectionEnabled
        $facts.mode = [string]$s.AMRunningMode
    }
} catch { $facts.reason = $_.Exception.Message }

$other = @()
try {
    foreach ($a in @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -OperationTimeoutSec 15)) {
        # This id belongs to Defender itself.
        if ($a.instanceGuid -eq '{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}') { continue }
        # Bits 12 to 15 of productState are 1 while the product is on.
        $other += @{ name = [string]$a.displayName; active = ((([int]$a.productState -shr 12) -band 15) -eq 1) }
    }
} catch { $facts.other_reason = $_.Exception.Message }
$facts.other_antivirus = @($other)
$facts
