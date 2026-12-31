# Invoke-OfficeAdminStarter.ps1 - checks this PC and sends the facts to the OfficeAdminStarter server.
# READ ONLY: it changes nothing on the PC, apart from its own log in the "private" folder.
# Run from MeshCentral Terminal (as SYSTEM):
#   powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\OfficeAdminStarter\Invoke-OfficeAdminStarter.ps1"
# Exit codes: 0 = sent, 1 = sent but some checks failed, 2 = not sent.
. (Join-Path $PSScriptRoot 'OfficeAdminStarter.Common.ps1')
$native = Get-NativePowerShell
if ($native) { & $native -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath; exit $LASTEXITCODE }

$CollectorVersion = '0.3.0'
# Check id and the longest time it may take, in seconds.
$Checks = @(
    @('sec.defender.realtime', 45),
    @('sec.defender.threats', 45),
    @('sec.defender.exclusions', 45),
    @('sec.defender.signatures', 45),
    @('sec.shortcut_worm', 90),
    @('sec.startup.tasks', 120),
    @('sec.startup.registry', 90),
    @('sec.startup.folders', 60),
    @('sec.files.scripts', 90),
    @('sec.remote_tools', 90),
    @('sec.admins', 60),
    @('sec.hardening', 60),
    @('sys.disk_space', 30)
)

function Get-UtcText([datetime]$Time) { $Time.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }

# Runs one check in its own runspace, so an error or a hang cannot stop the others.
function Invoke-Check([string]$Id, [int]$TimeoutSeconds) {
    $result = [ordered]@{ id = $Id; state = 'failed'; ms = 0; error = $null; facts = $null }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $ps = [PowerShell]::Create()
    $finished = $true
    try {
        $code = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'checks\_shared.ps1')) + "`r`n" + [IO.File]::ReadAllText((Join-Path $PSScriptRoot "checks\$Id.ps1"))
        [void]$ps.AddScript($code)
        $run = $ps.BeginInvoke()
        $finished = $run.AsyncWaitHandle.WaitOne($TimeoutSeconds * 1000)
        if ($finished) {
            $out = @($ps.EndInvoke($run))
            $facts = if ($out.Count -eq 1 -and $null -ne $out[0]) { $out[0].PSObject.BaseObject }
            if ($facts -is [Collections.IDictionary]) { $result.state = 'ran'; $result.facts = $facts }
            else { $result.error = "the check returned $($out.Count) items, expected 1 table" }
        } else {
            $result.state = 'timeout'; $result.error = "timed out after $TimeoutSeconds s"
            [void]$ps.BeginStop($null, $null)
        }
    } catch {
        $e = $_.Exception
        while ($e.InnerException) { $e = $e.InnerException }
        $result.error = $e.Message
    }
    # Dispose waits for the check to end, so a check that hangs is left alone.
    if ($finished) { $ps.Dispose() }
    $result.ms = [int]$watch.ElapsedMilliseconds
    $result
}

$exit = 2
try {
    $config = Read-OfficeAdminStarterConfig
    if (-not $config -or -not $config.key) { throw 'OfficeAdminStarter is not installed on this PC. Run the install command from the web page.' }
    $admin = Test-Administrator
    if (-not $admin) { Write-Output 'WARNING: not running as Administrator. Results will be incomplete.' }

    $started = Get-Date
    $results = @()
    foreach ($c in $Checks) {
        $r = Invoke-Check $c[0] $c[1]
        Write-Output ('  {0,-28} {1}' -f $r.id, $r.state)
        $results += , $r
    }
    $bad = @($results | Where-Object { $_.state -ne 'ran' })

    $os = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    # The registry still says "Windows 10" on Windows 11, so the name comes from WMI.
    $caption = try { [string](Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 20).Caption } catch { [string]$os.ProductName }
    $report = [ordered]@{
        schema            = 1
        report_id         = [guid]::NewGuid().ToString()
        device_id         = [string]$config.device_id
        hostname          = [string]$env:COMPUTERNAME
        collector_version = $CollectorVersion
        started_at        = Get-UtcText $started
        finished_at       = Get-UtcText (Get-Date)
        kind              = 'quick'
        is_admin          = [bool]$admin
        os                = [ordered]@{ caption = $caption; build = "$($os.CurrentBuild).$($os.UBR)"; arch = [string]$env:PROCESSOR_ARCHITECTURE }
        checks            = $results
        software          = @()
    }
    $answer = Send-OfficeAdminStarterJson $config.server_url $config.cert_sha256 $config.key '/api/v1/reports' $report
    if ($answer.Ok) {
        $exit = if ($bad.Count) { 1 } else { 0 }
        $line = 'OK: report sent. {0} critical, {1} warnings, {2} unknown.' -f [int]$answer.Data.critical, [int]$answer.Data.warnings, [int]$answer.Data.unknown
        if ($bad.Count) { $line += " $($bad.Count) check(s) did not finish." }
    } else {
        $line = "NOT SENT: $($answer.Message)"
    }
} catch {
    $line = 'NOT SENT: ' + ($_.Exception.Message -replace '[^\x20-\x7E]', '?')
}
Write-Output $line
try { [IO.File]::WriteAllText((Join-Path $PrivateDir 'last-run.log'), "$(Get-UtcText (Get-Date)) $line`r`n") } catch { Write-Output 'The log could not be written.' }
[Console]::Out.Flush()
# A check that hangs keeps its thread. This ends the process anyway.
[Environment]::Exit($exit)
