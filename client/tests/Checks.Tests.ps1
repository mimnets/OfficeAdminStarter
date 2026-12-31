# Pester 5. Run: Invoke-Pester client\tests   (Windows PowerShell 5.1)
BeforeAll {
    $script:root = Split-Path $PSScriptRoot
    function Invoke-CheckFile([string]$Id) { . (Join-Path $script:root 'checks\_shared.ps1'); . (Join-Path $script:root "checks\$Id.ps1") }
    # The same way the collector turns facts into JSON.
    function ConvertTo-Fact($Facts) { ConvertTo-Json -InputObject $Facts -Depth 10 -Compress }
}

Describe 'sec.defender.exclusions' {
    It 'keeps a list with <n> items a list' -ForEach @(
        @{ n = 0; value = $null; json = '"paths":[]' }
        @{ n = 1; value = 'E:\'; json = '"paths":["E:\\"]' }
        @{ n = 2; value = @('E:\', 'D:\x'); json = '"paths":["E:\\","D:\\x"]' }
    ) {
        Mock Get-MpPreference { [pscustomobject]@{ ExclusionPath = $value; ExclusionProcess = $null; ExclusionExtension = $null } }
        ConvertTo-Fact (Invoke-CheckFile 'sec.defender.exclusions') | Should -BeLike "*$($json.Replace('[', '`[').Replace(']', '`]'))*"
    }
    It 'fails when Defender hides the list' {
        Mock Get-MpPreference { [pscustomobject]@{ ExclusionPath = 'N/A: Must be an administrator to view exclusions'; ExclusionProcess = $null; ExclusionExtension = $null } }
        { Invoke-CheckFile 'sec.defender.exclusions' } | Should -Throw '*does not show*'
    }
    It 'fails when Defender does not answer' {
        Mock Get-MpPreference { throw 'service stopped' }
        { Invoke-CheckFile 'sec.defender.exclusions' } | Should -Throw
    }
}

Describe 'sec.defender.threats' {
    It 'reports nothing found as empty lists' {
        Mock Get-MpThreat { }
        Mock Get-MpThreatDetection { }
        $f = Invoke-CheckFile 'sec.defender.threats'
        ConvertTo-Fact $f | Should -BeLike '*"threats":`[`]*'
        ConvertTo-Fact $f | Should -BeLike '*"detections":`[`]*'
        $f.threat_count | Should -Be 0
    }
    It 'puts executed threats first and joins names' {
        Mock Get-MpThreat {
            [pscustomobject]@{ ThreatID = [long]1; ThreatName = 'Quiet'; IsActive = $false; DidThreatExecute = $false }
            [pscustomobject]@{ ThreatID = [long]2; ThreatName = 'EICAR'; IsActive = $false; DidThreatExecute = $true }
        }
        Mock Get-MpThreatDetection {
            [pscustomobject]@{ ThreatID = [long]2; InitialDetectionTime = [datetime]::new(2026, 12, 30, 5, 0, 0, [DateTimeKind]::Utc); Resources = 'file:_E:\a.lnk'; ActionSuccess = $true }
        }
        $f = Invoke-CheckFile 'sec.defender.threats'
        $f.threats[0].name | Should -Be 'EICAR'
        $f.detections[0].name | Should -Be 'EICAR'
        $f.detections[0].time | Should -Be '2026-12-30T05:00:00Z'
        ConvertTo-Fact $f | Should -BeLike '*"resources":`["file:_E:\\a.lnk"`]*'
    }
    It 'fails when Defender does not answer' {
        Mock Get-MpThreat { throw 'service stopped' }
        { Invoke-CheckFile 'sec.defender.threats' } | Should -Throw
    }
}

Describe 'sec.defender.realtime' {
    BeforeEach { Mock Get-Service { [pscustomobject]@{ Status = 'Running' } } }
    It 'reads Defender and another antivirus' {
        Mock Get-MpComputerStatus { [pscustomobject]@{ RealTimeProtectionEnabled = $false; AMRunningMode = 'Passive Mode' } }
        Mock Get-CimInstance {
            [pscustomobject]@{ displayName = 'Windows Defender'; instanceGuid = '{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}'; productState = 393472 }
            [pscustomobject]@{ displayName = 'Other AV'; instanceGuid = '{1}'; productState = 266240 }
        }
        $f = Invoke-CheckFile 'sec.defender.realtime'
        $f.enabled | Should -BeFalse
        @($f.other_antivirus).Count | Should -Be 1
        $f.other_antivirus[0].active | Should -BeTrue
    }
    It 'still answers when Defender is gone' {
        Mock Get-MpComputerStatus { throw 'not found' }
        Mock Get-Service { }
        Mock Get-CimInstance { throw 'no namespace' }
        $f = Invoke-CheckFile 'sec.defender.realtime'
        $f.available | Should -BeFalse
        $f.service | Should -Be 'Missing'
        ConvertTo-Fact $f | Should -BeLike '*"other_antivirus":`[`]*'
    }
}

Describe 'sys.disk_space' {
    It 'skips drives without a size' {
        Mock Get-CimInstance {
            [pscustomobject]@{ DeviceID = 'C:'; FreeSpace = 10; Size = 100 }
            [pscustomobject]@{ DeviceID = 'D:'; FreeSpace = $null; Size = $null }
        }
        @((Invoke-CheckFile 'sys.disk_space').drives).Count | Should -Be 1
    }
    It 'fails when no drive is found' {
        Mock Get-CimInstance { }
        { Invoke-CheckFile 'sys.disk_space' } | Should -Throw
    }
}

Describe 'all scripts' {
    It '<_> is ASCII and has no syntax errors' -ForEach @(Get-ChildItem (Split-Path $PSScriptRoot) -Recurse -Filter *.ps1 | ForEach-Object FullName) {
        $bytes = [IO.File]::ReadAllBytes($_)
        @($bytes | Where-Object { $_ -gt 126 }).Count | Should -Be 0
        $errors = $null
        [void][Management.Automation.Language.Parser]::ParseFile($_, [ref]$null, [ref]$errors)
        @($errors).Count | Should -Be 0
    }
}

Describe 'commands shown on the web page' {
    BeforeDiscovery {
        $server = Join-Path (Split-Path (Split-Path $PSScriptRoot)) 'server'
        $text = [IO.File]::ReadAllText("$server\content\guides.bn.toml") + [IO.File]::ReadAllText("$server\src\ui.rs")
        $commands = @([regex]::Matches($text, "(?:command|undo) = '([^'\r\n]+)'").ForEach({ $_.Groups[1].Value }) +
            [regex]::Matches($text, 'r#"(powershell .+?)"#').ForEach({ $_.Groups[1].Value }) | Select-Object -Unique)
    }
    It 'found the commands' -ForEach @(@{ count = $commands.Count }) { $count | Should -BeGreaterThan 6 }
    It 'parses: <_>' -ForEach $commands {
        if ($_ -match '^powershell .*?-Command "(.+)"$') {
            $errors = $null
            [void][Management.Automation.Language.Parser]::ParseInput($Matches[1], [ref]$null, [ref]$errors)
            @($errors).Count | Should -Be 0
        } elseif ($_ -match '^reg ') {
            $_ | Should -Match '^reg (add "HKLM\\[\w\\ ]+" /v \w+ /t REG_DWORD /d \d+ /f|delete "HKLM\\[\w\\ ]+" /v \w+ /f)$'
        } else { $_ | Should -Match '^powershell -NoProfile -ExecutionPolicy Bypass -File "C:\\Program Files\\OfficeAdminStarter\\[\w-]+\.ps1"( -Drive E:( -Apply)?)?$' }
    }
}

Describe 'shared functions' {
    BeforeAll { . (Join-Path $script:root 'checks\_shared.ps1') }
    It 'splits <line>' -ForEach @(
        @{ line = '"C:\Program Files\A b\a.exe" -x "y z"'; program = 'C:\Program Files\A b\a.exe'; rest = '-x "y z"' }
        @{ line = 'C:\No Such Dir\a.exe /q'; program = 'C:\No Such Dir\a.exe'; rest = '/q' }
        @{ line = 'C:\Windows\System32\wscript.exe C:\a.vbs'; program = 'C:\Windows\System32\wscript.exe'; rest = 'C:\a.vbs' }
        @{ line = 'wscript.exe //B x.vbs'; program = 'wscript.exe'; rest = '//B x.vbs' }
    ) {
        $s = Split-CommandLine $line
        $s.program | Should -Be $program
        $s.rest | Should -Be $rest
    }
    It 'uses the folders of the user, not of SYSTEM' {
        Expand-PathText '%APPDATA%\a.vbs' 'C:\Users\Karim' | Should -Be 'C:\Users\Karim\AppData\Roaming\a.vbs'
        Expand-PathText '%temp%\a.vbs' 'C:\Users\Kar$1im' | Should -Be 'C:\Users\Kar$1im\AppData\Local\Temp\a.vbs'
    }
    It 'finds the script behind a script engine' {
        Set-Content -LiteralPath "$TestDrive\my a.vbs" -Value "'x"
        $e = Get-StartEntry 'x' '' 'wscript.exe' "//B `"$TestDrive\my a.vbs`"" ''
        $e.script.path | Should -Be "$TestDrive\my a.vbs"
        $e.script.sha256 | Should -Match '^[0-9a-f]{64}$'
        $e.file.signature | Should -Be 'Valid'
    }
    It 'says when a file is gone' {
        (Get-StartEntry 'x' '' 'C:\nothing\a.exe' '' '').file.exists | Should -BeFalse
    }
}

Describe 'sec.startup.tasks' {
    BeforeAll { . (Join-Path $script:root 'checks\_shared.ps1') }
    BeforeEach { Mock Get-PcUser { @{ sid = 'S-1-5-21-1-2-3-1001'; folder = 'C:\Users\Karim'; name = 'Karim'; loaded = $false } } }
    It 'leaves out normal Windows programs and expands %APPDATA%' {
        Mock Get-ScheduledTask {
            [pscustomobject]@{ TaskPath = '\'; TaskName = 'Normal'; State = 'Ready'; Principal = @{ UserId = 'SYSTEM' }; Actions = @([pscustomobject]@{ Execute = '%windir%\System32\notepad.exe'; Arguments = '' }) }
            [pscustomobject]@{ TaskPath = '\'; TaskName = 'Odd'; State = 'Ready'; Principal = @{ UserId = 'PC\Karim' }; Actions = @([pscustomobject]@{ Execute = '%APPDATA%\a.exe'; Arguments = '-q' }) }
        }
        $f = Invoke-CheckFile 'sec.startup.tasks'
        $f.total | Should -Be 2
        $f.count | Should -Be 1
        $f.entries[0].file.path | Should -Be 'C:\Users\Karim\AppData\Roaming\a.exe'
        ConvertTo-Fact $f | Should -BeLike '*"entries":`[{*'
    }
    It 'fails when no task can be read' {
        Mock Get-ScheduledTask { }
        { Invoke-CheckFile 'sec.startup.tasks' } | Should -Throw
    }
}

Describe 'sec.admins' {
    BeforeEach { Mock Get-LocalUser { [pscustomobject]@{ SID = 'S-1-5-21-1-1001'; Enabled = $false } } }
    It 'marks a disabled local account' {
        Mock Get-LocalGroupMember { [pscustomobject]@{ Name = 'PC\a'; SID = 'S-1-5-21-1-1001' } }
        $f = Invoke-CheckFile 'sec.admins'
        $f.members[0].enabled | Should -BeFalse
        ConvertTo-Fact $f | Should -BeLike '*"members":`[{*'
    }
    It 'falls back to ADSI and still finds members' {
        Mock Get-LocalGroupMember { throw 'Failed to compare two elements in the array.' }
        $f = Invoke-CheckFile 'sec.admins'
        $f.method | Should -Be 'adsi'
        @($f.members | Where-Object { $_.sid -notmatch '^S-1-' }).Count | Should -Be 0
        $f.members.Count | Should -BeGreaterThan 0
    }
}

Describe 'sec.defender.signatures' {
    It 'fails without an age' {
        Mock Get-MpComputerStatus { [pscustomobject]@{ AntivirusSignatureAge = $null } }
        { Invoke-CheckFile 'sec.defender.signatures' } | Should -Throw
    }
}

Describe 'sec.hardening' {
    It 'fails when the firewall does not answer' {
        Mock Get-NetFirewallProfile { }
        { Invoke-CheckFile 'sec.hardening' } | Should -Throw '*firewall*'
    }
}

Describe 'sec.shortcut_worm' {
    It 'runs on this PC and gives lists' {
        Mock Get-CimInstance { }
        Mock Get-Disk { }
        ConvertTo-Fact (Invoke-CheckFile 'sec.shortcut_worm') | Should -BeLike '*"drives":`[`]*'
    }
    It 'sees a script engine that is running' {
        Mock Get-CimInstance { [pscustomobject]@{ Name = 'wscript.exe'; ProcessId = 5; CommandLine = 'wscript.exe C:\Users\Public\a.vbs' } } -ParameterFilter { $ClassName -eq 'Win32_Process' }
        Mock Get-CimInstance { } -ParameterFilter { $ClassName -eq 'Win32_LogicalDisk' }
        Mock Get-Disk { }
        $f = Invoke-CheckFile 'sec.shortcut_worm'
        $f.processes[0].script.path | Should -Be 'C:\Users\Public\a.vbs'
    }
}
