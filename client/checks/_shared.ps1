# Functions for the checks. The collector puts this file in front of every check.
$ErrorActionPreference = 'Stop'

function Get-UtcText($Time) {
    if ($Time) { ([datetime]$Time).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
}

# People with a profile on this PC. "loaded" means signed in, so their part of the registry can be read.
# S-1-5-21 are local and domain accounts, S-1-12-1 are Entra ID accounts.
function Get-PcUser {
    foreach ($k in @(Get-ChildItem -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList')) {
        $sid = $k.PSChildName
        if ($sid -notmatch '^S-1-(5-21|12-1)-[\d-]+$') { continue }
        $folder = [string]$k.GetValue('ProfileImagePath')
        if (-not $folder) { continue }
        @{ sid = $sid; folder = $folder; name = $folder.Split('\')[-1]; loaded = (Test-Path -LiteralPath "Registry::HKEY_USERS\$sid") }
    }
}

# Fills in names such as %APPDATA%. We run as SYSTEM, so the user's own folders must be put in by hand.
function Expand-PathText([string]$Text, [string]$UserFolder) {
    if ($UserFolder) {
        $map = [ordered]@{
            '%localappdata%' = "$UserFolder\AppData\Local"; '%appdata%' = "$UserFolder\AppData\Roaming"
            '%temp%' = "$UserFolder\AppData\Local\Temp"; '%tmp%' = "$UserFolder\AppData\Local\Temp"
            '%userprofile%' = $UserFolder; '%homepath%' = $UserFolder.Substring(2)
        }
        foreach ($k in $map.Keys) { $Text = [regex]::Replace($Text, [regex]::Escape($k), $map[$k].Replace('$', '$$'), 'IgnoreCase') }
    }
    [Environment]::ExpandEnvironmentVariables($Text)
}

$script:fileCache = @{}
# What we know about one file: signature, signer, and a hash when it has no valid signature.
function Get-FileFact([string]$Path) {
    $key = $Path.ToLowerInvariant()
    if ($script:fileCache.ContainsKey($key)) { return $script:fileCache[$key] }
    $f = @{ path = $Path; exists = $false; signature = $null; signer = $null; sha256 = $null }
    try {
        if ([IO.File]::Exists($Path)) {
            $f.exists = $true
            $s = Get-AuthenticodeSignature -LiteralPath $Path
            $f.signature = [string]$s.Status
            if ($s.SignerCertificate) { $f.signer = [string]$s.SignerCertificate.Subject }
            if ($f.signature -ne 'Valid') { $f.sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
        }
    } catch { $f.problem = $_.Exception.Message }
    $script:fileCache[$key] = $f
    $f
}

function Find-Program([string]$Name) {
    if ($Name -match '^([A-Za-z]:|\\\\)') {
        foreach ($p in $Name, "$Name.exe") { if ([IO.File]::Exists($p)) { return $p } }
        return $null
    }
    foreach ($d in "$env:SystemRoot\System32", $env:SystemRoot, "$env:SystemRoot\System32\WindowsPowerShell\v1.0") {
        foreach ($p in "$d\$Name", "$d\$Name.exe") { if ([IO.File]::Exists($p)) { return $p } }
    }
}

# Splits "C:\Program Files\App\a.exe -x" into the program and the rest, the way Windows does.
function Split-CommandLine([string]$Command) {
    $Command = $Command.Trim()
    if ($Command -match '^"([^"]*)"\s*(.*)$') { return @{ program = $Matches[1]; rest = $Matches[2] } }
    $words = $Command.Split(' ')
    for ($i = 1; $i -le $words.Count; $i++) {
        $try = $words[0..($i - 1)] -join ' '
        if ($try -and (Find-Program $try)) { return @{ program = $try; rest = (@($words | Select-Object -Skip $i) -join ' ') } }
    }
    # The file is gone. Cut after the first name that looks like a program.
    if ($Command -match '^(.+?\.(?:exe|com|bat|cmd|vbs|vbe|js|jse|wsf|hta|scr|ps1|lnk))(?:\s+(.*))?$') { return @{ program = $Matches[1]; rest = [string]$Matches[2] } }
    @{ program = $words[0]; rest = (@($words | Select-Object -Skip 1) -join ' ') }
}

# Describes one thing that starts by itself. Separate parts are given by scheduled tasks.
function Get-StartEntry([string]$Name, [string]$Who, [string]$Program, [string]$Arguments, [string]$UserFolder, [switch]$OneLine) {
    $program = Expand-PathText $Program $UserFolder
    $rest = Expand-PathText $Arguments $UserFolder
    if ($OneLine) { $s = Split-CommandLine $program; $program = $s.program; $rest = $s.rest }
    $program = $program.Trim().Trim('"')
    $found = Find-Program $program
    $e = @{
        name = $Name; user = $Who; command = "$program $rest".Trim(); arguments = $rest
        file = $(if ($found) { Get-FileFact $found } else { @{ path = $program; exists = $false } }); script = $null
    }
    # wscript.exe itself is always fine. The script it opens is what matters.
    if ($rest -match '(?i)("|''|^|\s|=)((?:[a-z]:|\\\\)[^"''<>|]*?\.(?:vbs|vbe|js|jse|wsf|hta|bat|cmd|ps1|dll|scr|exe))(?=$|["''\s,])') { $e.script = Get-FileFact $Matches[2] }
    $e
}
