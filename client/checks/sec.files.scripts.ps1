# Scripts and programs in places where viruses like to hide.
$scripts = '.vbs', '.vbe', '.js', '.jse', '.wsf', '.hta', '.bat', '.cmd', '.ps1', '.scr'
$files = @()
$public = Join-Path $env:SystemDrive 'Users\Public'
if (Test-Path -LiteralPath $public) {
    $files += @(Get-ChildItem -LiteralPath $public -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $scripts -contains $_.Extension -or $_.Extension -in '.exe', '.dll' })
}
$tops = @("$env:SystemRoot\Temp")
foreach ($u in @(Get-PcUser)) { $tops += "$($u.folder)\AppData\Roaming"; $tops += "$($u.folder)\AppData\Local\Temp" }
foreach ($t in $tops) {
    if (-not (Test-Path -LiteralPath $t)) { continue }
    # PowerShell itself leaves small __PSScriptPolicyTest files in Temp.
    $files += @(Get-ChildItem -LiteralPath $t -Force -File -ErrorAction SilentlyContinue | Where-Object { $scripts -contains $_.Extension -and $_.Name -notlike '__PSScriptPolicyTest_*' })
}
$list = @(foreach ($f in @($files | Sort-Object LastWriteTime -Descending | Select-Object -First 100)) {
    $x = Get-FileFact $f.FullName
    $x.modified = Get-UtcText $f.LastWriteTime
    $x
})
@{ count = $files.Count; files = @($list) }
