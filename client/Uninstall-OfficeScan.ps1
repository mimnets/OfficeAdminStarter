# Uninstall-OfficeScan.ps1 - removes OfficeScan and the key of this PC. Other files in the folder stay.
. (Join-Path $PSScriptRoot 'OfficeScan.Common.ps1')
try {
    if (-not (Test-Administrator)) { throw 'Run this from MeshCentral Terminal, or as Administrator.' }
    foreach ($name in 'private', 'checks', 'enrol.json', 'Install-OfficeScan.ps1', 'Invoke-OfficeScan.ps1', 'OfficeScan.Common.ps1', 'Uninstall-OfficeScan.ps1') {
        $path = Join-Path $PSScriptRoot $name
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
    }
    if (-not @(Get-ChildItem -LiteralPath $PSScriptRoot -Force).Count) { Remove-Item -LiteralPath $PSScriptRoot -Force }
    Write-Output 'OK: OfficeScan is removed from this PC. Remove the PC from the list on the web page too.'
    exit 0
} catch {
    Write-Output ('FAILED: ' + ($_.Exception.Message -replace '[^\x20-\x7E]', '?'))
    exit 1
}
