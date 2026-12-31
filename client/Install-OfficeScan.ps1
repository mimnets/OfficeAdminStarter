# Install-OfficeScan.ps1 - registers this PC with the OfficeScan server and runs the first scan.
# Run it with the install command from the web page, in MeshCentral Terminal (as SYSTEM).
. (Join-Path $PSScriptRoot 'OfficeScan.Common.ps1')
$native = Get-NativePowerShell
if ($native) { & $native -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath; exit $LASTEXITCODE }

function Install-OfficeScan {
    if (-not (Test-Administrator)) { throw 'Run this from MeshCentral Terminal, or as Administrator.' }

    # Only SYSTEM and Administrators may open this folder. SIDs work in every Windows language.
    New-Item -ItemType Directory -Path $PrivateDir -Force | Out-Null
    & icacls.exe $PrivateDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not protect the private folder.' }

    $source = Join-Path $PSScriptRoot 'enrol.json'
    if (-not (Test-Path -LiteralPath $source)) { throw 'enrol.json is missing. Download a new OfficeScan-client.zip from the web page.' }
    $enrol = [IO.File]::ReadAllText($source) | ConvertFrom-Json
    # It holds the enrolment code, and normal users can read this folder.
    Remove-Item -LiteralPath $source -Force

    $status = 'active'
    $old = Read-OfficeScanConfig
    if ($old -and $old.key -and $old.server_url -eq $enrol.server_url -and $old.cert_sha256 -eq $enrol.cert_sha256) {
        Write-Output 'This PC is already registered. The scripts are updated.'
    } else {
        $id = if ($old -and $old.device_id) { [string]$old.device_id } else { [guid]::NewGuid().ToString() }
        $answer = Send-OfficeScanJson $enrol.server_url $enrol.cert_sha256 '' '/api/v1/enrol' @{
            token = [string]$enrol.token; device_id = $id; hostname = [string]$env:COMPUTERNAME
        }
        if (-not $answer.Ok) { throw $answer.Message }
        $key = [string]$answer.Data.key
        if ($key -notmatch '^[0-9a-f]{64}$') { throw 'The server sent an unexpected answer.' }
        Write-OfficeScanConfig @{ server_url = [string]$enrol.server_url; cert_sha256 = [string]$enrol.cert_sha256; device_id = $id; key = $key }
        $status = [string]$answer.Data.status
        Write-Output 'This PC is registered.'
    }
    $zip = Join-Path $env:ProgramFiles 'OfficeScan-client.zip'
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
    if ($status -eq 'pending') {
        Write-Output 'WAITING: a PC with this name is already in the list. Approve this one on the web page, then run the scan command.'
        $script:exit = 2
        return
    }
    Write-Output 'Scanning. This takes about a minute.'
    & (Join-Path $PSHOME 'powershell.exe') -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Invoke-OfficeScan.ps1')
    $script:exit = $LASTEXITCODE
}

$exit = 2
try { Install-OfficeScan }
catch { Write-Output ('INSTALL FAILED: ' + ($_.Exception.Message -replace '[^\x20-\x7E]', '?')) }
exit $exit
