# Pester 5. Builds a fake infected drive from harmless files, on a temporary "subst" drive letter.
BeforeAll {
    # TestDrive is Pester's own temporary folder.
    $work = (Get-Item 'TestDrive:\').FullName.TrimEnd('\')
    $usb = "$work\usb"; $tool = "$work\tool\Repair-UsbDrive.ps1"
    $blank = [string][char]0xA0
    $bangla = -join [char[]](0x09B9, 0x09BF, 0x09B8, 0x09BE, 0x09AC)
    New-Item -ItemType Directory -Force "$usb\Accounts", "$usb\$bangla", "$usb\Normal", "$usb\sysvolume", "$usb\Driver", "$work\tool" | Out-Null
    Copy-Item (Join-Path (Split-Path $PSScriptRoot) 'Repair-UsbDrive.ps1') $tool
    [void][IO.Directory]::CreateDirectory("\\?\$usb\$blank\Photos")
    $content = @{
        "$blank\Photos\a.jpg" = 'photo'; 'Accounts\2026.xlsx' = 'sheet'; "$bangla\$bangla.docx" = 'bangla'
        'Letter.docx' = 'letter'; 'Normal\n.txt' = 'plain'; 'Normal\empty.txt' = ''
        'Driver\autorun.inf' = 'driver'; 'Normal\u123456.dat' = 'not the miner'
    }
    foreach ($k in $content.Keys) { [IO.File]::WriteAllText("\\?\$usb\$k", $content[$k]) }
    foreach ($n in 'autorun.inf', 'sysvolume\u288853.dat', 'sysvolume\u202709.bin') { [IO.File]::WriteAllText("$usb\$n", 'harmless test') }
    [IO.File]::WriteAllText("$usb\helper.vbs", "' harmless test")
    [IO.File]::WriteAllText("\\?\$usb\$blank\setup.exe", 'not a program')
    $shell = New-Object -ComObject WScript.Shell
    foreach ($n in 'Accounts', 'Letter', 'USB DISK') {
        $l = $shell.CreateShortcut("$usb\$n.lnk"); $l.TargetPath = "$env:windir\System32\cmd.exe"; $l.Arguments = '/c echo test'; $l.Save()
    }
    $l = $shell.CreateShortcut("$usb\Normal\good.lnk"); $l.TargetPath = "$env:windir\notepad.exe"; $l.Save()
    foreach ($p in $blank, 'Accounts', $bangla, 'Letter.docx', 'helper.vbs') {
        $full = "\\?\$usb\$p"
        [IO.File]::SetAttributes($full, [IO.FileAttributes]([int][IO.File]::GetAttributes($full) -bor 6))
    }
    $drive = 'ZYXWV'.ToCharArray() | ForEach-Object { "${_}:" } | Where-Object { -not (Test-Path "$_\") } | Select-Object -First 1
    subst $drive $usb

    function Get-State {
        ([IO.Directory]::GetFileSystemEntries("\\?\$usb", '*', 'AllDirectories') | Sort-Object |
            ForEach-Object { "$_ $([int][IO.File]::GetAttributes($_))" }) -join "`n"
    }
    # Has a time limit, because the older script never ended.
    function Invoke-Tool([string]$Arguments) {
        $p = Start-Process powershell.exe "-NoProfile -ExecutionPolicy Bypass -File `"$tool`" $Arguments" -PassThru -WindowStyle Hidden -RedirectStandardOutput "$work\out.txt"
        $null = $p.Handle
        if (-not $p.WaitForExit(60000)) { $p.Kill(); throw 'the script did not end' }
        @{ Code = $p.ExitCode; Text = [IO.File]::ReadAllText("$work\out.txt") }
    }
}
AfterAll {
    if ($drive) { subst $drive /d }
    # Pester cannot remove a folder with an invisible name, so give a leftover one a normal name.
    if ([IO.Directory]::Exists("\\?\$usb\$blank")) { [IO.Directory]::Move("\\?\$usb\$blank", "\\?\$usb\blank") }
}

Describe 'Repair-UsbDrive' {
    It 'only looks without -Apply' {
        $before = Get-State
        $r = Invoke-Tool "-Drive $drive"
        $r.Code | Should -Be 0 -Because $r.Text
        $r.Text | Should -Match 'has 8 data files'
        $r.Text | Should -Match 'to quarantine: 7'
        $r.Text | Should -Match 'to show again: 4'
        $r.Text | Should -Match 'invisible\]\\setup\.exe'
        Get-State | Should -Be $before
    }
    It 'does not repair without a copy' {
        $before = Get-State
        (Invoke-Tool "-Drive $drive -Apply").Code | Should -Be 2
        Get-State | Should -Be $before
    }
    It 'does not repair when a file cannot be copied' {
        $before = Get-State
        $lock = [IO.File]::Open("$usb\Normal\n.txt", 'Open', 'ReadWrite', 'None')
        try { $r = Invoke-Tool "-Drive $drive -Backup $work\locked -Apply" } finally { $lock.Dispose() }
        $r.Code | Should -Be 2 -Because $r.Text
        $r.Text | Should -Match 'NOT COPIED'
        Get-State | Should -Be $before
    }
    It 'copies, repairs and loses nothing' {
        $r = Invoke-Tool "-Drive $drive -Backup $work\copy -Apply"
        $r.Code | Should -Be 0 -Because $r.Text
        $r.Text | Should -Match 'compared: 8 of 8'
        $r.Text | Should -Match 'before: 10, after: 10'
        $copy = (Get-ChildItem "$work\copy" | Select-Object -First 1).FullName
        foreach ($k in $content.Keys) {
            [IO.File]::ReadAllText("$usb\$($k.Replace($blank, 'Recovered files 1'))") | Should -Be $content[$k]
            [IO.File]::ReadAllText("$copy\$($k.Replace($blank, '_'))") | Should -Be $content[$k]
        }
        @(Get-ChildItem $usb -Recurse -Force | Where-Object { $_.Attributes -band 6 }).Count | Should -Be 0
        @(Get-ChildItem $usb -Filter *.lnk).Count | Should -Be 0
        @(Get-ChildItem "$work\tool\private" -Recurse -Filter *.quarantine).Count | Should -Be 7
    }
    It 'finds nothing bad the second time' {
        $r = Invoke-Tool "-Drive $drive"
        $r.Text | Should -Match 'to quarantine: 0'
        $r.Text | Should -Match 'to show again: 0'
    }
    It 'knows a Defender block (<code>) from another error' -ForEach @(
        @{ code = 0xE1; expected = $true }, @{ code = 0xE2; expected = $true }, @{ code = 0x20; expected = $false }
    ) {
        $ast = [Management.Automation.Language.Parser]::ParseFile($tool, [ref]$null, [ref]$null)
        . ([scriptblock]::Create($ast.Find({ $args[0].Name -eq 'Test-VirusError' }, $true).Extent.Text))
        $inner = New-Object IO.IOException('x', ([int](0x80070000 -bor $code)))
        Test-VirusError (New-Object Exception('outer', $inner)) | Should -Be $expected
    }
    It 'refuses <why>' -ForEach @(
        @{ why = 'the Windows drive'; a = "-Drive $env:SystemDrive -NoBackup -Apply" }
        @{ why = 'a missing drive'; a = '-Drive Q:' }
        @{ why = 'a folder'; a = '-Drive C:\Users' }
    ) { (Invoke-Tool $a).Code | Should -Be 2 }
}
