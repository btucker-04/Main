# Unit tests for Update-DotNetRuntimes.ps1 inventory helpers.
# Run: pwsh -NoProfile -File windows/tests/Update-DotNetRuntimes.Tests.ps1
#
# Covers CSPRLT-94 (2026-09-16): host\fxr\8.0.21 existed with no hostfxr.dll
# inside it, so 'dotnet --list-runtimes' emitted only an error and matched no
# runtime lines. Get-InstalledMap then reported the x64 root as EMPTY, which
# every later phase reads as "no .NET installed here".
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$scriptPath = Join-Path (Split-Path -Parent $here) 'Update-DotNetRuntimes.ps1'
$env:UPDATE_DOTNET_DOTSOURCE = '1'
. $scriptPath
$failed = 0
function Assert-Eq {
    param($Actual, $Expected, [string]$Name)
    if ("$Actual" -ne "$Expected") {
        Write-Host "FAIL $Name : got '$Actual' expected '$Expected'"
        $script:failed++
    } else {
        Write-Host "OK   $Name"
    }
}
function Assert-True {
    param([bool]$Cond, [string]$Name)
    if (-not $Cond) {
        Write-Host "FAIL $Name"
        $script:failed++
    } else {
        Write-Host "OK   $Name"
    }
}

# --- Detect the broken-muxer error text -------------------------------------
# Verbatim stderr from the CSPRLT-94 run.
$csprlt94 = @(
    'Error: the required library hostfxr.dll could not be found in [C:\Program Files\dotnet\host\fxr\8.0.21]'
)
Assert-True (Test-HostFxrLoadFailure -Lines $csprlt94) 'CSPRLT-94 stderr is recognised as a muxer failure'

Assert-True (Test-HostFxrLoadFailure -Lines @('A fatal error occurred. The required library hostfxr.dll could not be found.')) `
    'alternate hostfxr wording recognised'
Assert-True (-not (Test-HostFxrLoadFailure -Lines @('Error: An assembly specified in the application dependencies manifest was not found'))) `
    'unrelated error is not a muxer failure'

# A healthy listing must NOT be flagged.
$healthy = @(
    'Microsoft.NETCore.App 9.0.20 [C:\Program Files\dotnet\shared\Microsoft.NETCore.App]',
    'Microsoft.WindowsDesktop.App 9.0.20 [C:\Program Files\dotnet\shared\Microsoft.WindowsDesktop.App]'
)
Assert-True (-not (Test-HostFxrLoadFailure -Lines $healthy)) 'healthy listing is not a muxer failure'
Assert-True (-not (Test-HostFxrLoadFailure -Lines @())) 'no output is not a muxer failure'
Assert-True (-not (Test-HostFxrLoadFailure -Lines $null)) 'null output is not a muxer failure'

# --- Disk fallback: enumerate shared\<flavor>\<version> ---------------------
# The script builds paths with a literal '\', so the fixture embeds one; this
# is the same string the live Windows path produces.
$tmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('dnupd_' + [guid]::NewGuid().ToString('N'))
try {
    $fakeRoot = Join-Path $tmpRoot 'dotnet'
    foreach ($pair in @(
        @('Microsoft.NETCore.App', '9.0.20'),
        @('Microsoft.NETCore.App', '8.0.21'),
        @('Microsoft.WindowsDesktop.App', '9.0.20'),
        @('Microsoft.AspNetCore.App', '8.0.21')
    )) {
        New-Item -ItemType Directory -Force -Path ($fakeRoot + '\shared\' + $pair[0] + '\' + $pair[1]) | Out-Null
    }
    # Noise that must be ignored: not a version folder.
    New-Item -ItemType Directory -Force -Path ($fakeRoot + '\shared\Microsoft.NETCore.App\notaversion') | Out-Null

    $disk = Get-RuntimeVersionsFromDisk -Root $fakeRoot
    $netcore = @($disk | Where-Object { $_.Flavor -eq 'Microsoft.NETCore.App' } |
                 ForEach-Object { $_.Version.ToString() } | Sort-Object)
    Assert-Eq ($netcore -join ',') '8.0.21,9.0.20' 'disk fallback finds both NETCore versions'

    $flavors = @($disk | ForEach-Object { $_.Flavor } | Sort-Object -Unique)
    Assert-Eq ($flavors -join ',') 'Microsoft.AspNetCore.App,Microsoft.NETCore.App,Microsoft.WindowsDesktop.App' `
        'disk fallback finds all three flavors'
    Assert-Eq $disk.Count 4 'disk fallback ignores non-version folders'

    $empty = Get-RuntimeVersionsFromDisk -Root (Join-Path $tmpRoot 'nonexistent')
    Assert-Eq @($empty).Count 0 'missing root yields nothing'
} finally {
    Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
}

# --- Integration: Get-InstalledMap against a muxer that cannot load hostfxr --
# Before this change the map came back EMPTY for such a root, which every
# later phase reads as "no .NET installed here".
$tmp2 = Join-Path ([System.IO.Path]::GetTempPath()) ('dnmux_' + [guid]::NewGuid().ToString('N'))
try {
    $rootDir = Join-Path $tmp2 'dotnet'
    New-Item -ItemType Directory -Force -Path $rootDir | Out-Null
    # Payload folders exist on disk even though the muxer is broken.
    New-Item -ItemType Directory -Force -Path ($rootDir + '\shared\Microsoft.NETCore.App\9.0.20') | Out-Null
    New-Item -ItemType Directory -Force -Path ($rootDir + '\shared\Microsoft.WindowsDesktop.App\9.0.20') | Out-Null

    # Stand-in for dotnet.exe reproducing the CSPRLT-94 stderr.
    $fakeExe = Join-Path $rootDir 'dotnet.exe'
    # printf '%s\n', not echo: dash's echo expands the \f in host\fxr.
    Set-Content -LiteralPath $fakeExe -Value @'
#!/bin/sh
printf '%s\n' 'Error: the required library hostfxr.dll could not be found in [C:\Program Files\dotnet\host\fxr\8.0.21]' 1>&2
exit 1
'@
    if ($IsLinux -or $IsMacOS) { & chmod +x $fakeExe }

    $script:MuxerBroken = $false
    $script:MuxerBrokenRoots = @()
    $map = Get-InstalledMap @(@{ Arch = 'x64'; Exe = $fakeExe })

    Assert-True $script:MuxerBroken 'broken muxer is flagged, not silently ignored'
    Assert-Eq ($script:MuxerBrokenRoots -join ',') 'x64' 'affected root recorded'
    Assert-True ($map.ContainsKey('x64|Microsoft.NETCore.App')) 'map populated from disk despite broken muxer'
    Assert-Eq ($map['x64|Microsoft.NETCore.App'] -join ',') '9.0.20' 'disk-sourced version is correct'
    Assert-Eq $map.Keys.Count 2 'both on-disk flavors recovered'
} finally {
    Remove-Item -LiteralPath $tmp2 -Recurse -Force -ErrorAction SilentlyContinue
}

# --- CSLT-015 (2026-10-28): host\fxr folder missing entirely ----------------
# Verbatim stderr. Windows PowerShell 5.1 turned it into a terminating
# NativeCommandError under ErrorActionPreference Stop, so v3.9 died at
# 'dotnet --list-runtimes' before the broken-host check ran.
$cslt015 = @('A fatal error occurred. The folder [C:\Program Files\dotnet\host\fxr] does not exist')
Assert-Eq (Get-HostFxrFailure -Lines $cslt015) 'MissingFolder' 'CSLT-015: missing host\fxr folder recognised'
Assert-Eq (Get-HostFxrFailure -Lines $csprlt94) 'MissingDll' 'CSPRLT-94: missing hostfxr.dll recognised'
Assert-Eq (Get-HostFxrFailure -Lines $healthy) '' 'healthy listing: no host failure'
Assert-Eq (Get-HostFxrFailure -Lines @('The folder [C:\Program Files\dotnet\shared] does not exist')) '' 'other missing folder is not a host failure'
Assert-True (Test-HostFxrLoadFailure -Lines $cslt015) 'CSLT-015 counts as a muxer failure'

$tmp3 = Join-Path ([System.IO.Path]::GetTempPath()) ('dnfxr_' + [guid]::NewGuid().ToString('N'))
try {
    $rootDir = Join-Path $tmp3 'dotnet'
    New-Item -ItemType Directory -Force -Path ($rootDir + '\shared\Microsoft.NETCore.App\8.0.21') | Out-Null
    $fakeExe = Join-Path $rootDir 'dotnet.exe'
    Set-Content -LiteralPath $fakeExe -Value @'
#!/bin/sh
printf '%s\n' 'A fatal error occurred. The folder [C:\Program Files\dotnet\host\fxr] does not exist' 1>&2
exit 1
'@
    if ($IsLinux -or $IsMacOS) { & chmod +x $fakeExe }

    $script:MuxerBroken = $false
    $script:MuxerBrokenRoots = @()
    $script:MuxerFailures = @()
    # PowerShell 7 does not throw on native stderr; this preference makes it
    # throw on the non-zero exit instead, standing in for 5.1's behaviour.
    $PSNativeCommandUseErrorActionPreference = $true
    $threw = ''
    try { $map = Get-InstalledMap @(@{ Arch = 'x64'; Exe = $fakeExe }) } catch { $threw = $_.Exception.Message }
    $PSNativeCommandUseErrorActionPreference = $false
    Assert-Eq $threw '' 'CSLT-015: dotnet stderr under Stop does not end the run'
    Assert-True $script:MuxerBroken 'CSLT-015: broken host flagged'
    Assert-Eq ($script:MuxerFailures -join ',') 'MissingFolder' 'CSLT-015: failure kind recorded'
    Assert-Eq ($map['x64|Microsoft.NETCore.App'] -join ',') '8.0.21' 'CSLT-015: inventory from disk'
    $listed = @(Invoke-DotNetListRuntimes -Exe $fakeExe)
    Assert-Eq $listed.Count 1 'final inventory listing returns the error as text'
    Assert-True ($listed[0] -is [string]) 'listing lines are strings, not ErrorRecords'
} finally {
    Remove-Item -LiteralPath $tmp3 -Recurse -Force -ErrorAction SilentlyContinue
}

# --- SDK DisplayName parsing (CSPC-004, 2026-10-06) --------------------------
# The x86 SDK parsed as major 0 because the '(x86)' arch match overwrote
# $matches, so Phase 1c fetched https://aka.ms/dotnet/0.0/dotnet-sdk-win-x86.exe.
$x86 = ConvertTo-SdkEntryInfo -DisplayName 'Microsoft .NET SDK 8.0.420 (x86)'
Assert-Eq $x86.Major 8 'x86 SDK major is 8, not 0'
Assert-Eq $x86.Arch 'x86' 'x86 SDK arch'
Assert-Eq $x86.Version '8.0.420' 'x86 SDK version'
$x64 = ConvertTo-SdkEntryInfo -DisplayName 'Microsoft .NET SDK 8.0.420 (x64)'
Assert-Eq $x64.Major 8 'x64 SDK major'
Assert-Eq $x64.Arch 'x64' 'x64 SDK arch'
$arm = ConvertTo-SdkEntryInfo -DisplayName 'Microsoft .NET SDK 10.0.100 (arm64)'
Assert-Eq $arm.Major 10 'arm64 SDK major'
Assert-Eq $arm.Arch 'arm64' 'arm64 SDK arch'
Assert-True ($null -eq (ConvertTo-SdkEntryInfo -DisplayName 'Microsoft .NET Runtime - 8.0.27 (x86)')) 'non-SDK name is rejected'

# --- Support status and -InstallSuccessorMajor targets (CSPC-072, 2026-10-12) --
# .NET 8 was 29 days from end of support; v3.7 only treated $EolMajors (9) as
# EOL, so -InstallSuccessorMajor did nothing on an 8-only host.
$dates = @{ 8 = '2026-11-10'; 10 = '2028-11-14' }
$oct12 = [datetime]'2026-10-12'
$st = { param($m, $now) Get-MajorSupportStatus -Major $m -EolMajors @(9) -MinSupported 8 -EolDates $dates -WarnDays 180 -Now $now }
Assert-Eq (& $st 8 $oct12) 'SOON' '.NET 8 on 2026-10-12 is near EOL'
Assert-Eq (& $st 8 ([datetime]'2026-11-11')) 'EOL' '.NET 8 after its end date is EOL without editing $EolMajors'
Assert-Eq (& $st 8 ([datetime]'2026-01-01')) 'OK' '.NET 8 outside the warn window is OK'
Assert-Eq (& $st 9 $oct12) 'EOL' '.NET 9 listed in EolMajors is EOL'
Assert-Eq (& $st 6 $oct12) 'EOL' '.NET 6 below MinSupported is EOL'
Assert-Eq (& $st 10 $oct12) 'OK' '.NET 10 is OK'

$map = @{ 8 = 10; 9 = 10 }
$t = @(Get-SuccessorTargets -EolSeen @() -EolSoonSeen @(8) -Map $map)
Assert-Eq $t.Count 1 'near-EOL 8 yields one successor target'
Assert-Eq ('' + $t[0].From + '->' + $t[0].To) '8->10' 'near-EOL 8 maps to 10'
$t = @(Get-SuccessorTargets -EolSeen @(9) -EolSoonSeen @(8) -Map $map)
Assert-Eq (($t | ForEach-Object { '' + $_.From + '->' + $_.To }) -join ',') '8->10,9->10' 'EOL and near-EOL majors both targeted, sorted'
$t = @(Get-SuccessorTargets -EolSeen @(7) -EolSoonSeen @() -Map $map)
Assert-Eq $t.Count 0 'major with no mapping yields nothing'
$t = @(Get-SuccessorTargets -EolSeen @(8) -EolSoonSeen @(8) -Map $map)
Assert-Eq $t.Count 1 'duplicate major targeted once'

# Plugin 172179, mimaki-ujf19 (2026-11-16): 'Path : C:\Program Files\dotnet\
# shared\Microsoft.NETCore.App\6.0.36\' -- .NET 6 only, so the script's own
# map must give 6 a successor or -RemoveRetiredMajor does nothing.
$s6 = & $st 6 ([datetime]'2026-11-16')
$t = @(Get-SuccessorTargets -EolSeen @($s6 | Where-Object { $_ -eq 'EOL' } | ForEach-Object { 6 }) -EolSoonSeen @() -Map $EolSuccessorMajor)
Assert-Eq ('' + $t[0].From + '->' + $t[0].To) '6->10' 'shipped map sends .NET 6 to 10'
$t = @(Get-SuccessorTargets -EolSeen @(7) -EolSoonSeen @() -Map $EolSuccessorMajor)
Assert-Eq ('' + $t[0].From + '->' + $t[0].To) '7->10' 'shipped map sends .NET 7 to 10'
$t = @(Get-SuccessorTargets -EolSeen @(6, 8) -EolSoonSeen @() -Map $EolSuccessorMajor)
Assert-Eq (($t | ForEach-Object { '' + $_.From + '->' + $_.To }) -join ',') '6->10,8->10' 'a 6 + 8 host retires both to 10'
$fd6 = '{ "runtimeOptions": { "tfm": "net6.0", "framework": { "name": "Microsoft.NETCore.App", "version": "6.0.0" } } }'
Assert-True (Test-RuntimeConfigNeedsMajor -Json $fd6 -Major 6) 'framework-dependent net6.0 app blocks removing 6'

# --- -RemoveRetiredMajor: which apps need .NET 8 --------------------------------
$fd8 = '{ "runtimeOptions": { "tfm": "net8.0", "framework": { "name": "Microsoft.NETCore.App", "version": "8.0.0" } } }'
Assert-True (Test-RuntimeConfigNeedsMajor -Json $fd8 -Major 8) 'framework-dependent net8.0 app needs 8'
Assert-True (-not (Test-RuntimeConfigNeedsMajor -Json $fd8 -Major 9)) 'net8.0 app does not need 9'
$lm = '{ "runtimeOptions": { "tfm": "net8.0", "rollForward": "LatestMajor", "framework": { "name": "Microsoft.NETCore.App", "version": "8.0.0" } } }'
Assert-True (-not (Test-RuntimeConfigNeedsMajor -Json $lm -Major 8)) 'rollForward LatestMajor moves to 10'
$mj = '{ "runtimeOptions": { "rollForward": "Major", "framework": { "name": "Microsoft.NETCore.App", "version": "8.0.0" } } }'
Assert-True (-not (Test-RuntimeConfigNeedsMajor -Json $mj -Major 8)) 'rollForward Major moves to 10'
$mn = '{ "runtimeOptions": { "rollForward": "Minor", "framework": { "name": "Microsoft.NETCore.App", "version": "8.0.0" } } }'
Assert-True (Test-RuntimeConfigNeedsMajor -Json $mn -Major 8) 'rollForward Minor stays on 8'
$legacy = '{ "runtimeOptions": { "rollForwardOnNoCandidateFx": 2, "framework": { "name": "Microsoft.NETCore.App", "version": "8.0.0" } } }'
Assert-True (-not (Test-RuntimeConfigNeedsMajor -Json $legacy -Major 8)) 'legacy rollForwardOnNoCandidateFx 2 crosses majors'
$multi = '{ "runtimeOptions": { "tfm": "net8.0-windows", "frameworks": [ { "name": "Microsoft.NETCore.App", "version": "8.0.0" }, { "name": "Microsoft.WindowsDesktop.App", "version": "8.0.0" } ] } }'
Assert-True (Test-RuntimeConfigNeedsMajor -Json $multi -Major 8) 'WinForms/WPF frameworks array needs 8'
$sc = '{ "runtimeOptions": { "tfm": "net8.0", "includedFrameworks": [ { "name": "Microsoft.NETCore.App", "version": "8.0.11" } ] } }'
Assert-True (-not (Test-RuntimeConfigNeedsMajor -Json $sc -Major 8)) 'self-contained app carries its own runtime'
Assert-True (Test-RuntimeConfigNeedsMajor -Json '{ // comment
  "runtimeOptions": { "framework": { "version": "8.0.0" } } }' -Major 8) 'unparseable file naming 8.x counts as a dependency'
Assert-True (-not (Test-RuntimeConfigNeedsMajor -Json '' -Major 8)) 'empty file is not a dependency'
Assert-True (-not (Test-RuntimeConfigNeedsMajor -Json '{ "runtimeOptions": { "framework": { "version": "18.0.0" } } }' -Major 8)) '18.x is not 8.x'

# --- -RemoveRetiredMajor: go/no-go ------------------------------------------------
$after = @{
    'x64|Microsoft.NETCore.App'        = @([version]'8.0.21', [version]'10.0.11')
    'x64|Microsoft.WindowsDesktop.App' = @([version]'8.0.21', [version]'10.0.11')
    'x86|Microsoft.NETCore.App'        = @([version]'8.0.21')
}
$ok = { param($keys, $pins, $sdks, $hb, $failedRun, $reboot, $found)
    Get-RetireDecision -Major 8 -Successor 10 -KeysWithMajor $keys -After $after -AppPinCount $pins -Sdks $sdks -HostingBundles $hb -RunFailed $failedRun -RebootPending $reboot -RemoverFound $found }
$d = & $ok @('x64|Microsoft.NETCore.App', 'x64|Microsoft.WindowsDesktop.App') 0 @() @() $false $false $true
Assert-True $d.Remove 'successor on every flavor/arch, nothing pinned -> remove'
$d = & $ok @('x64|Microsoft.NETCore.App', 'x86|Microsoft.NETCore.App') 0 @() @() $false $false $true
Assert-Eq ('' + $d.Remove + '|' + ($d.Reasons -join ';')) 'False|x86|Microsoft.NETCore.App has no .NET 10 on disk' 'x86 without 10 blocks removal'
$d = & $ok @('x64|Microsoft.NETCore.App') 2 @() @() $false $false $true
Assert-Eq ($d.Reasons -join ';') '2 app(s) on disk target .NET 8 without rolling forward' 'pinned apps block removal'
$d = & $ok @('x64|Microsoft.NETCore.App') 0 @('Microsoft .NET SDK 8.0.421 (x64)') @() $false $false $true
Assert-True (-not $d.Remove) 'SDK 8 blocks removal'
$d = & $ok @('x64|Microsoft.NETCore.App') 0 @() @('Microsoft .NET 8.0.21 - Windows Server Hosting') $false $false $true
Assert-True (-not $d.Remove) 'hosting bundle 8 blocks removal'
$d = & $ok @('x64|Microsoft.NETCore.App') 0 @() @() $true $false $true
Assert-Eq ($d.Reasons -join ';') 'an earlier step of this run failed' 'failed run blocks removal'
$d = & $ok @('x64|Microsoft.NETCore.App') 0 @() @() $false $true $true
Assert-Eq ($d.Reasons -join ';') 'an install this run needs a reboot first' 'pending reboot blocks removal'
$d = & $ok @('x64|Microsoft.NETCore.App') 0 @() @() $false $false $false
Assert-True (($d.Reasons -join ';') -match 'not staged') 'missing Remove-DotNetEolChannel.ps1 blocks removal'
$d = Get-RetireDecision -Major 10 -Successor 12 -KeysWithMajor @() -After @{} -AppPinCount 0 -Sdks @() -HostingBundles @() -RunFailed $false -RebootPending $false -RemoverFound $true
Assert-True (-not $d.Remove) 'a major the remover has no switch for is refused'

# --- CSLT-174 (2026-10-29): Phase 1c called an undefined Invoke-Msi ----------
# Every Verb-Noun command the script calls must be defined in it or be a cmdlet.
$tokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
$defined = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) |
             ForEach-Object { $_.Name })
$called = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) |
            ForEach-Object { $_.GetCommandName() } | Where-Object { $_ -match '^[A-Za-z]+-[A-Za-z]+$' } | Sort-Object -Unique)
$windowsOnly = @('Get-CimInstance', 'Get-WmiObject', 'Get-AuthenticodeSignature')
$unknown = @($called | Where-Object {
    $defined -notcontains $_ -and $windowsOnly -notcontains $_ -and -not (Get-Command $_ -ErrorAction SilentlyContinue)
})
Assert-Eq ($unknown -join ',') '' 'every Verb-Noun command the script calls exists'
Assert-True ($defined -contains 'Invoke-Msi') 'Invoke-Msi is defined in this script'

# --- CSLT-174: Phase 2 ARP entries whose exact version has no files ----------
# Runtime 9.0.16 / 8.0.27 were registered in ARP but not on disk; their
# uninstall exited 0 and left the entry, and Phase 2 had no fallback.
$disk174 = @{
    'x64|Microsoft.NETCore.App'        = @([version]'8.0.33', [version]'9.0.22', [version]'10.0.14')
    'x86|Microsoft.WindowsDesktop.App' = @([version]'8.0.33', [version]'9.0.22')
}
Assert-True (-not (Test-ArpVersionOnDisk -DiskMap $disk174 -Prefix 'Microsoft .NET Runtime' -Arch 'x64' -Version ([version]'9.0.16'))) `
    'CSLT-174: .NET Runtime 9.0.16 x64 has no files on disk'
Assert-True (Test-ArpVersionOnDisk -DiskMap $disk174 -Prefix 'Microsoft .NET Runtime' -Arch 'x64' -Version ([version]'9.0.22')) `
    'kept 9.0.22 x64 is on disk'
Assert-True (-not (Test-ArpVersionOnDisk -DiskMap $disk174 -Prefix 'Microsoft Windows Desktop Runtime' -Arch 'x86' -Version ([version]'8.0.27'))) `
    'CSLT-174: Windows Desktop 8.0.27 x86 has no files on disk'
Assert-True (Test-ArpVersionOnDisk -DiskMap $disk174 -Prefix 'Microsoft Windows Desktop Runtime' -Arch 'x86' -Version ([version]'8.0.33')) `
    'Windows Desktop 8.0.33 x86 is on disk'
Assert-True (Test-ArpVersionOnDisk -DiskMap $disk174 -Prefix 'Microsoft Unknown Runtime' -Arch 'x64' -Version ([version]'9.0.16')) `
    'unrecognised flavor is treated as on disk, never hard-removed'

# --- CSLT-023 (2026-10-29): -RepairBrokenHost plan ----------------------------
# host\fxr missing; shared\ held NETCore 6.0.21-6.0.32 and WindowsDesktop 5.0.17.
$cslt023 = @(
    [pscustomobject]@{ Flavor = 'Microsoft.NETCore.App'; Version = [version]'6.0.21' },
    [pscustomobject]@{ Flavor = 'Microsoft.NETCore.App'; Version = [version]'6.0.32' },
    [pscustomobject]@{ Flavor = 'Microsoft.WindowsDesktop.App'; Version = [version]'5.0.17' }
)
$plan = Get-HostRepairPlan -OnDisk $cslt023 -PendingRenames @() -Arch 'x64' -FallbackMajor 10
Assert-Eq ('' + $plan.Action + '|' + $plan.Major) 'Install|6' 'CSLT-023: repair installs the newest major on disk (6)'
$plan = Get-HostRepairPlan -OnDisk @([pscustomobject]@{ Flavor = 'Microsoft.WindowsDesktop.App'; Version = [version]'5.0.17' }) -PendingRenames @() -Arch 'x64' -FallbackMajor 10
Assert-Eq ('' + $plan.Action + '|' + $plan.Major) 'Install|5' 'a Windows Desktop-only major is repaired through its own major'
$plan = Get-HostRepairPlan -OnDisk @() -PendingRenames @() -Arch 'x64' -FallbackMajor 10
Assert-Eq ('' + $plan.Action + '|' + $plan.Major) 'Install|10' 'empty shared\ installs the current major'
$queued = @('\??\C:\Program Files\dotnet\host\fxr\6.0.32\hostfxr.dll', '', '\??\C:\Windows\Temp\x.tmp', '')
$plan = Get-HostRepairPlan -OnDisk $cslt023 -PendingRenames $queued -Arch 'x64' -FallbackMajor 10
Assert-Eq $plan.Action 'Reboot' 'a queued host\fxr rename means reboot, not reinstall'
$plan = Get-HostRepairPlan -OnDisk $cslt023 -PendingRenames $queued -Arch 'x86' -FallbackMajor 10
Assert-Eq $plan.Action 'Install' 'an x64 host\fxr rename does not block an x86 repair'
$x86q = @('\??\C:\Program Files (x86)\dotnet\host\fxr\8.0.21\hostfxr.dll', '')
$plan = Get-HostRepairPlan -OnDisk $cslt023 -PendingRenames $x86q -Arch 'x86' -FallbackMajor 10
Assert-Eq $plan.Action 'Reboot' 'an x86 host\fxr rename blocks the x86 repair'
$plan = Get-HostRepairPlan -OnDisk $cslt023 -PendingRenames @('\??\C:\Windows\Temp\x.tmp', '') -Arch 'x64' -FallbackMajor 10
Assert-Eq $plan.Action 'Install' 'unrelated pending renames do not block the repair'

# Repair loop against a fake host: Install-Runtime is mocked, and the fake
# dotnet.exe starts listing runtimes once the mock drops a marker file.
$tmp4 = Join-Path ([System.IO.Path]::GetTempPath()) ('dnrep_' + [guid]::NewGuid().ToString('N'))
try {
    $rootDir = Join-Path $tmp4 'dotnet'
    New-Item -ItemType Directory -Force -Path ($rootDir + '\shared\Microsoft.NETCore.App\6.0.32') | Out-Null
    New-Item -ItemType Directory -Force -Path ($rootDir + '\shared\Microsoft.WindowsDesktop.App\5.0.17') | Out-Null
    $marker = Join-Path $tmp4 'fixed'
    $fakeExe = Join-Path $rootDir 'dotnet.exe'
    Set-Content -LiteralPath $fakeExe -Value (@'
#!/bin/sh
if [ -f 'MARKER' ]; then
  printf '%s\n' 'Microsoft.NETCore.App 6.0.36 [C:\Program Files\dotnet\shared\Microsoft.NETCore.App]'
  exit 0
fi
printf '%s\n' 'A fatal error occurred. The folder [C:\Program Files\dotnet\host\fxr] does not exist' 1>&2
exit 1
'@).Replace('MARKER', $marker)
    if ($IsLinux -or $IsMacOS) { & chmod +x $fakeExe }
    $fakeRoots = @(@{ Arch = 'x64'; Exe = $fakeExe })

    $script:installCalls = @()
    $script:fixOn = 'install'
    function Install-Runtime {
        param([string]$Flavor, [string]$Major, [string]$Arch, [string]$Mode = 'install')
        $script:installCalls += ($Mode + ':' + $Flavor + ':' + $Major + ':' + $Arch)
        if ($Mode -eq $script:fixOn) { New-Item -ItemType File -Force -Path $marker | Out-Null }
        return $true
    }

    Repair-BrokenHostRoots -Roots $fakeRoots -PendingRenames @() -FallbackMajor 10
    Assert-Eq ($script:installCalls -join ',') 'install:Microsoft.NETCore.App:6:x64' 'CSLT-023: one install of .NET 6 restores the host'
    Assert-True (Test-DotNetHostWorks -Exe $fakeExe) 'host works after the install'

    Remove-Item -LiteralPath $marker -Force
    $script:installCalls = @()
    $script:fixOn = 'repair'
    Repair-BrokenHostRoots -Roots $fakeRoots -PendingRenames @() -FallbackMajor 10
    Assert-Eq ($script:installCalls -join ',') 'install:Microsoft.NETCore.App:6:x64,repair:Microsoft.NETCore.App:6:x64' `
        'install that leaves the host broken is followed by /repair'
    Assert-True (Test-DotNetHostWorks -Exe $fakeExe) 'host works after the repair'

    Remove-Item -LiteralPath $marker -Force
    $script:installCalls = @()
    Repair-BrokenHostRoots -Roots $fakeRoots -PendingRenames @('\??\C:\Program Files\dotnet\host\fxr\6.0.32\hostfxr.dll', '') -FallbackMajor 10
    Assert-Eq $script:installCalls.Count 0 'queued host\fxr rename: nothing installed'
    Assert-True (-not (Test-DotNetHostWorks -Exe $fakeExe)) 'queued host\fxr rename: host left for the reboot'
} finally {
    Remove-Item -LiteralPath $tmp4 -Recurse -Force -ErrorAction SilentlyContinue
}

# --- SHRBME-08 (2026-10-29): TLS trust failure on every download ------------
# Verbatim Windows PowerShell 5.1 text, plus the PowerShell 7 wording.
$ps51 = 'The underlying connection was closed: Could not establish trust relationship for the SSL/TLS secure channel.'
Assert-Eq (Get-DownloadFailureKind -Message $ps51) 'TlsTrust' 'SHRBME-08: 5.1 trust failure recognised'
Assert-Eq (Get-DownloadFailureKind -Message 'The remote certificate is invalid because of errors in the certificate chain: UntrustedRoot') 'TlsTrust' 'PS7 UntrustedRoot recognised'
Assert-Eq (Get-DownloadFailureKind -Message 'The request was aborted: Could not create SSL/TLS secure channel.') 'TlsChannel' 'TLS handshake failure recognised'
Assert-Eq (Get-DownloadFailureKind -Message 'The operation has timed out.') '' 'timeout is retryable'
Assert-Eq (Get-DownloadFailureKind -Message 'The remote name could not be resolved: aka.ms') '' 'DNS failure is retryable'

# Save-Installer: a TLS failure is not retried, and later downloads skip.
$script:iwrCalls = 0
function Invoke-WebRequest { $script:iwrCalls++; throw $ps51 }
function Write-TlsFailureHelp { param($Kind, $Url) }
function Start-Sleep { }
$script:TlsFailure = ''
$tmpDl = Join-Path ([System.IO.Path]::GetTempPath()) ('dndl_' + [guid]::NewGuid().ToString('N') + '.exe')
Assert-True (-not (Save-Installer -Url 'https://aka.ms/dotnet/8.0/windowsdesktop-runtime-win-x86.exe' -Dest $tmpDl)) 'TLS failure: download reported failed'
Assert-Eq $script:iwrCalls 1 'TLS failure: not retried'
Assert-Eq $script:TlsFailure 'TlsTrust' 'TLS failure: kind recorded for the run'
Assert-True (-not (Save-Installer -Url 'https://aka.ms/dotnet/10.0/dotnet-runtime-win-x64.exe' -Dest $tmpDl)) 'next download: reported failed'
Assert-Eq $script:iwrCalls 1 'next download: skipped without a request'

$script:iwrCalls = 0
$script:TlsFailure = ''
function Invoke-WebRequest { $script:iwrCalls++; if ($script:iwrCalls -lt 2) { throw 'The operation has timed out.' } }
Assert-True (Save-Installer -Url 'https://aka.ms/x.exe' -Dest $tmpDl) 'timeout then success: download succeeds'
Assert-Eq $script:iwrCalls 2 'timeout is retried'
Remove-Item Function:\Invoke-WebRequest, Function:\Write-TlsFailureHelp, Function:\Start-Sleep

# --- MIMAKI-UJF15 (2026-11-17): aka.ms unreachable, staged installer fallback --
# Re-sourced: the repair tests above replaced Install-Runtime with a mock. The
# script resets $Failed, which is this file's $failed counter.
$keepFailed = $failed
. $scriptPath
$failed = $keepFailed
$ujf15 = 'Unable to connect to the remote server | A connection attempt failed because the connected party did not properly respond after a period of time, or established connection failed because connected host has failed to respond 23.76.43.23:443'
Assert-True (Test-HostUnreachable -Message $ujf15) 'MIMAKI-UJF15: connect failure is unreachable'
Assert-True (Test-HostUnreachable -Message 'The remote name could not be resolved: aka.ms') 'DNS failure is unreachable'
Assert-True (-not (Test-HostUnreachable -Message 'The operation has timed out.')) 'timeout is not unreachable'
Assert-True (-not (Test-HostUnreachable -Message 'The underlying connection was closed: An unexpected error occurred on a receive.')) 'mid-transfer reset is not unreachable'
Assert-Eq (Get-DownloadFailureKind -Message $ujf15) '' 'MIMAKI-UJF15: connect failure is not a TLS failure'

$stagedNames = @(
    'C:\EC\Dependencies\windowsdesktop-runtime-10.0.3-win-x64.exe',
    'C:\EC\Dependencies\windowsdesktop-runtime-10.0.5-win-x64.exe',
    'C:\windowsdesktop-runtime-10.0.7-win-x86.exe',
    'C:\windowsdesktop-runtime-11.0.0-rc.2.25502.107-win-x64.exe',
    'C:\dotnet-runtime-6.0.36-win-x64.exe',
    'C:\dotnet-runtime-win-x64.exe',
    'C:\aspnetcore-runtime-8.0.22-win-x86.exe',
    'C:\dotnet-hosting-8.0.22-win.exe',
    'C:\dotnet-sdk-8.0.416-win-x64.exe',
    'C:\Remove-DotNetEolChannel.ps1'
)
$sel = { param($stems, $major, $suffix) Select-StagedInstaller -Paths $stagedNames -Stems $stems -Major $major -Suffix $suffix }
$r = & $sel @('windowsdesktop-runtime-') 10 '-win-x64.exe'
Assert-Eq ('' + $r.Version + '|' + $r.Path) '10.0.5|C:\EC\Dependencies\windowsdesktop-runtime-10.0.5-win-x64.exe' 'newest staged x64 Windows Desktop 10 wins'
$r = & $sel @('windowsdesktop-runtime-') 10 '-win-x86.exe'
Assert-Eq $r.Version '10.0.7' 'x86 file is only picked for x86'
Assert-True ($null -eq (& $sel @('windowsdesktop-runtime-') 11 '-win-x64.exe')) 'preview build is never picked'
$r = & $sel @('dotnet-runtime-', 'windowsdesktop-runtime-') 10 '-win-x64.exe'
Assert-Eq ('' + $r.Stem + '|' + $r.Version) 'windowsdesktop-runtime-|10.0.5' 'NETCore 10 falls back to the Windows Desktop bundle'
$r = & $sel @('dotnet-runtime-', 'windowsdesktop-runtime-') 6 '-win-x64.exe'
Assert-Eq ('' + $r.Stem + '|' + $r.Version) 'dotnet-runtime-|6.0.36' 'NETCore 6 uses its own staged runtime'
Assert-True ($null -eq (& $sel @('windowsdesktop-runtime-') 6 '-win-x64.exe')) 'nothing staged for Windows Desktop 6'
Assert-Eq (& $sel @('aspnetcore-runtime-') 8 '-win-x86.exe').Version '8.0.22' 'ASP.NET Core x86 staged name'
Assert-Eq (& $sel @('dotnet-hosting-') 8 '-win.exe').Version '8.0.22' 'hosting bundle staged name'
Assert-Eq (& $sel @('dotnet-sdk-') 8 '-win-x64.exe').Version '8.0.416' 'SDK staged name'
Assert-True ($null -eq (Select-StagedInstaller -Paths @('C:\DOTNET-RUNTIME-6.0.36-WIN-X64.EXE') -Stems @('dotnet-runtime-') -Major 8 -Suffix '-win-x64.exe')) 'major must match'
Assert-Eq (Select-StagedInstaller -Paths @('C:\DOTNET-RUNTIME-6.0.36-WIN-X64.EXE') -Stems @('dotnet-runtime-') -Major 6 -Suffix '-win-x64.exe').Version '6.0.36' 'file name match is case-insensitive'
Assert-True ($null -eq (Select-StagedInstaller -Paths @() -Stems @('dotnet-runtime-') -Major 6 -Suffix '-win-x64.exe')) 'no staged files'

# MIMAKI-RND01 (2026-11-17): the EC Dependency Files as uploaded.
$rnd01 = @(
    'C:\Program Files (x86)\ManageEngine\UEMS_Agent\Computer\startup\99609\dotnet-runtime-10.0.15-win-x64 (1).exe',
    'C:\Program Files (x86)\ManageEngine\UEMS_Agent\Computer\startup\99609\Remove-DotNetEolChannel 1.ps1'
)
$r = Select-StagedInstaller -Paths $rnd01 -Stems @('dotnet-runtime-', 'windowsdesktop-runtime-') -Major 10 -Suffix '-win-x64.exe'
Assert-Eq ('' + $r.Version + '|' + $r.Path) ('10.0.15|' + $rnd01[0]) 'MIMAKI-RND01: (1) copy suffix is accepted'
Assert-True ($null -eq (Select-StagedInstaller -Paths $rnd01 -Stems @('windowsdesktop-runtime-') -Major 10 -Suffix '-win-x64.exe')) 'MIMAKI-RND01: a dotnet-runtime file is not a Windows Desktop installer'
Assert-Eq (Select-StagedInstaller -Paths @('C:\dotnet-hosting-8.0.22-win(2).exe') -Stems @('dotnet-hosting-') -Major 8 -Suffix '-win.exe').Version '8.0.22' 'copy suffix without a space'
Assert-Eq (Select-StagedInstaller -Paths @('C:\windowsdesktop-runtime-10.0.5-win-x64 2.exe') -Stems @('windowsdesktop-runtime-') -Major 10 -Suffix '-win-x64.exe').Version '10.0.5' 'numbered copy suffix'
Assert-True ($null -eq (Select-StagedInstaller -Paths @('C:\windowsdesktop-runtime-10.0.5-win-x64-old.exe') -Stems @('windowsdesktop-runtime-') -Major 10 -Suffix '-win-x64.exe')) 'other trailing text is still rejected'
Assert-True ($null -eq (Select-StagedInstaller -Paths @('C:\windowsdesktop-runtime-10.0.5-win-x64 (1).exe') -Stems @('windowsdesktop-runtime-') -Major 10 -Suffix '-win-x86.exe')) 'copy suffix does not loosen the arch'
Assert-Eq (Select-RemoverScript -Paths $rnd01) $rnd01[1] 'MIMAKI-RND01: Remove-DotNetEolChannel 1.ps1 is found'
Assert-Eq (Select-RemoverScript -Paths @('C:\x\Remove-DotNetEolChannel (1).ps1', 'C:\x\Remove-DotNetEolChannel.ps1')) 'C:\x\Remove-DotNetEolChannel.ps1' 'exact remover name preferred over a copy'
Assert-True ($null -eq (Select-RemoverScript -Paths @('C:\x\Remove-DotNetEolChannel-old.ps1', 'C:\x\Remove-DotNetEolChannel.ps1.txt'))) 'other remover names are rejected'
$rnd01Tls = 'The underlying connection was closed: An unexpected error occurred on a send. | Authentication failed because the remote party has closed the transport stream.'
Assert-True (Test-HostUnreachable -Message $rnd01Tls) 'MIMAKI-RND01: handshake closed by the far end counts as unreachable'
Assert-Eq (Get-DownloadFailureKind -Message $rnd01Tls) '' 'MIMAKI-RND01: still retried on the first download'

$order = Get-RuntimeInstallOrder -Keys @('x64|Microsoft.NETCore.App', 'x64|Microsoft.AspNetCore.App', 'x86|Microsoft.WindowsDesktop.App', 'x64|Microsoft.WindowsDesktop.App')
Assert-Eq ($order -join ',') 'x64|Microsoft.WindowsDesktop.App,x86|Microsoft.WindowsDesktop.App,x64|Microsoft.NETCore.App,x64|Microsoft.AspNetCore.App' 'Windows Desktop keys install first'
$ujfMap = @{ 'x64|Microsoft.NETCore.App' = @([version]'6.0.36', [version]'10.0.5'); 'x64|Microsoft.WindowsDesktop.App' = @([version]'6.0.36') }
Assert-Eq (Get-MaxVersion -Map $ujfMap -Key 'x64|Microsoft.NETCore.App' -Major 10) '10.0.5' 'newest of major 10'
Assert-True ($null -eq (Get-MaxVersion -Map $ujfMap -Key 'x64|Microsoft.WindowsDesktop.App' -Major 10)) 'no 10 for Windows Desktop'
Assert-True ($null -eq (Get-MaxVersion -Map $ujfMap -Key 'x86|Microsoft.NETCore.App' -Major 6)) 'missing key'

# Save-Installer: three connect failures, then later downloads skip.
$script:iwrCalls = 0
function Invoke-WebRequest { $script:iwrCalls++; throw $ujf15 }
function Start-Sleep { }
$script:TlsFailure = ''
$script:Unreachable = ''
Assert-True (-not (Save-Installer -Url 'https://aka.ms/dotnet/6.0/dotnet-runtime-win-x64.exe' -Dest $tmpDl)) 'MIMAKI-UJF15: download fails'
Assert-Eq $script:iwrCalls 3 'MIMAKI-UJF15: connect failure still retried'
Assert-Eq $script:Unreachable 'https://aka.ms/dotnet/6.0/dotnet-runtime-win-x64.exe' 'MIMAKI-UJF15: unreachable recorded'
Assert-True (-not (Save-Installer -Url 'https://aka.ms/dotnet/10.0/dotnet-runtime-win-x64.exe' -Dest $tmpDl)) 'next download fails'
Assert-Eq $script:iwrCalls 3 'next download skipped without a request'
$script:iwrCalls = 0
$script:Unreachable = ''
function Invoke-WebRequest { $script:iwrCalls++; if ($script:iwrCalls -eq 1) { throw $ujf15 }; throw 'The operation has timed out.' }
Save-Installer -Url 'https://aka.ms/x.exe' -Dest $tmpDl | Out-Null
Assert-Eq $script:Unreachable '' 'a timeout among the attempts does not mark the server unreachable'

# Install-Runtime end to end with the download down and files staged.
$tmp5 = Join-Path ([System.IO.Path]::GetTempPath()) ('dnstg_' + [guid]::NewGuid().ToString('N'))
try {
    $stageDir = Join-Path $tmp5 'stage'
    $TempDir = Join-Path $tmp5 'temp'
    $LogDir = Join-Path $tmp5 'logs'
    $LogFile = Join-Path $LogDir 'test.log'
    foreach ($d in @($stageDir, $TempDir, $LogDir)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
    $exe = New-Object byte[] (6MB)
    $exe[0] = 0x4D; $exe[1] = 0x5A
    [System.IO.File]::WriteAllBytes((Join-Path $stageDir 'windowsdesktop-runtime-10.0.5-win-x64.exe'), $exe)
    [System.IO.File]::WriteAllBytes((Join-Path $stageDir 'dotnet-hosting-8.0.22-win.exe'), $exe)
    $DryRun = $false
    $script:Reboot = $false
    function Get-StagedInstallerDirs { return @($stageDir) }
    $script:signed = $true
    function Test-MicrosoftSigned { param([string]$Path) return $script:signed }
    $script:runs = @()
    function Start-Process { param($FilePath, $ArgumentList, [switch]$Wait, [switch]$PassThru)
        $script:runs += (Get-InstallerFileName -Path $FilePath)
        return [pscustomobject]@{ ExitCode = 0 } }
    $script:Unreachable = ''
    $script:OfflineUnverified = @()

    Assert-True (Install-Runtime -Flavor 'Microsoft.WindowsDesktop.App' -Major 10 -Arch 'x64') 'MIMAKI-UJF15: Windows Desktop 10 installs from the staged file'
    Assert-Eq ($script:runs -join ',') 'windowsdesktop-runtime-win-x64-10.exe' 'the staged file runs from a copy in the temp folder'
    Assert-True (Test-Path -LiteralPath (Join-Path $stageDir 'windowsdesktop-runtime-10.0.5-win-x64.exe')) 'the staged original is kept'

    $script:runs = @()
    Assert-True (Install-Runtime -Flavor 'Microsoft.NETCore.App' -Major 10 -Arch 'x64' -InstalledMax ([version]'10.0.5')) 'NETCore 10 already brought in by the Windows Desktop bundle'
    Assert-Eq $script:runs.Count 0 'nothing run when the staged build is already installed'

    Assert-True (-not (Install-Runtime -Flavor 'Microsoft.NETCore.App' -Major 6 -Arch 'x64' -InstalledMax ([version]'6.0.36'))) 'NETCore 6 with nothing staged fails'
    Assert-True (-not (Install-Runtime -Flavor 'Microsoft.WindowsDesktop.App' -Major 10 -Arch 'x86')) 'x64 file is not used for x86'

    $script:runs = @()
    Assert-True (Install-Runtime -Flavor 'Microsoft.NETCore.App' -Major 10 -Arch 'x64' -InstalledMax ([version]'10.0.3')) 'older 10 on disk: staged Windows Desktop bundle runs for NETCore'
    Assert-Eq $script:runs.Count 1 'the bundle ran once'

    $script:runs = @()
    $script:signed = $false
    Assert-True (-not (Install-Runtime -Flavor 'Microsoft.WindowsDesktop.App' -Major 10 -Arch 'x64')) 'unsigned staged file is refused'
    Assert-Eq $script:runs.Count 0 'unsigned staged file never runs'
    $script:signed = $true

    Assert-True (Install-HostingBundle -Major 8 -InstalledMax ([version]'8.0.11')) 'hosting bundle installs from the staged file'
    Assert-Eq ($script:OfflineUnverified -join ';') ('x64|Microsoft.WindowsDesktop.App 10.x installed from staged 10.0.5;' +
        'x64|Microsoft.NETCore.App 10.x left at 10.0.5;x64|Microsoft.NETCore.App 10.x installed from staged 10.0.5;' +
        'Hosting Bundle 8.x installed from staged 8.0.22') 'every staged use is reported'

    # MIMAKI-RND01: only the NETCore installer staged, under its (1) name.
    $rndDir = Join-Path $tmp5 'rnd01'
    New-Item -ItemType Directory -Force -Path $rndDir | Out-Null
    [System.IO.File]::WriteAllBytes((Join-Path $rndDir 'dotnet-runtime-10.0.15-win-x64 (1).exe'), $exe)
    function Get-StagedInstallerDirs { return @($rndDir) }
    $script:runs = @()
    Assert-True (-not (Install-Runtime -Flavor 'Microsoft.WindowsDesktop.App' -Major 10 -Arch 'x64')) 'MIMAKI-RND01: Windows Desktop 10 cannot use the dotnet-runtime file'
    Assert-True ((Get-Content -LiteralPath $LogFile -Raw) -match 'dotnet-runtime-10\.0\.15-win-x64 \(1\)\.exe is a dotnet-runtime installer') 'MIMAKI-RND01: log names the wrong-flavor file'
    Assert-True (Install-Runtime -Flavor 'Microsoft.NETCore.App' -Major 10 -Arch 'x64') 'MIMAKI-RND01: NETCore 10 installs from the (1) file'
    Assert-Eq $script:runs.Count 1 'MIMAKI-RND01: the NETCore installer ran'
} finally {
    Remove-Item Function:\Invoke-WebRequest, Function:\Start-Sleep, Function:\Start-Process, Function:\Test-MicrosoftSigned, Function:\Get-StagedInstallerDirs -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $tmp5 -Recurse -Force -ErrorAction SilentlyContinue
}

# --- CSLT-217 (2026-11-24): stale dotnet.exe --------------------------------
# Nessus 104668 on CSLT-217, verbatim:
#   Path    : C:\Program Files\dotnet\shared\Microsoft.NETCore.App\8.0.34\
#   Path    : C:\Program Files\dotnet\shared\Microsoft.NETCore.App\10.0.15\
#   Path    : C:\Program Files\dotnet\
#   Version : 8.0.27.36030
# and every .NET Core plugin (320854 ... 380356) flagged that root path.
Assert-Eq (ConvertTo-HostFileVersion -FileVersion '8.0.27.36030') '8.0.27' 'CSLT-217: muxer file version parses to 8.0.27'
Assert-Eq (ConvertTo-HostFileVersion -FileVersion '') '' 'unreadable file version is null'
$cslt217 = @([version]'8.0.34', [version]'10.0.15')
$c = Get-MuxerCheck -MuxerVersion ([version]'8.0.27') -Runtimes $cslt217 -PendingRenames @() -Root 'C:\Program Files\dotnet'
Assert-Eq $c.State 'Stale' 'CSLT-217: dotnet.exe 8.0.27 beside 10.0.15 is stale'
Assert-Eq $c.Newest '10.0.15' 'CSLT-217: compared against the newest runtime of any major'
$c = Get-MuxerCheck -MuxerVersion ([version]'10.0.15') -Runtimes $cslt217 -PendingRenames @() -Root 'C:\Program Files\dotnet'
Assert-Eq $c.State 'Current' 'muxer at the newest runtime is current'
$c = Get-MuxerCheck -MuxerVersion ([version]'10.0.20') -Runtimes $cslt217 -PendingRenames @() -Root 'C:\Program Files\dotnet'
Assert-Eq $c.State 'Current' 'muxer newer than every runtime (an SDK brought it) is current'
$c = Get-MuxerCheck -MuxerVersion ([version]'8.0.27') -Runtimes @() -PendingRenames @() -Root 'C:\Program Files\dotnet'
Assert-Eq $c.State 'Unknown' 'no NETCore runtime on disk: nothing to compare'
$pfro = @('\??\C:\Program Files\dotnet\dotnet.exe.tmp1', '\??\C:\Program Files\dotnet\dotnet.exe')
$c = Get-MuxerCheck -MuxerVersion ([version]'8.0.27') -Runtimes $cslt217 -PendingRenames $pfro -Root 'C:\Program Files\dotnet'
Assert-Eq $c.State 'RebootQueued' 'queued dotnet.exe replacement means reboot'
Assert-Eq $c.Reason 'C:\Program Files\dotnet\dotnet.exe' 'queued rename shown without the \??\ prefix'
$c = Get-MuxerCheck -MuxerVersion ([version]'8.0.27') -Runtimes $cslt217 -PendingRenames $pfro -Root 'C:\Program Files (x86)\dotnet'
Assert-Eq $c.State 'Stale' 'x64 rename does not count for the x86 root'

$hostArp = @(
    [pscustomobject]@{ DisplayName = 'Microsoft .NET Host - 8.0.27 (x64)';  PSChildName = '{11111111-1111-1111-1111-111111111111}' },
    [pscustomobject]@{ DisplayName = 'Microsoft .NET Host - 10.0.15 (x64)'; PSChildName = '{22222222-2222-2222-2222-222222222222}' },
    [pscustomobject]@{ DisplayName = 'Microsoft .NET Host FX Resolver - 10.0.15 (x64)'; PSChildName = '{33333333-3333-3333-3333-333333333333}' },
    [pscustomobject]@{ DisplayName = 'Microsoft .NET Host - 10.0.15 (x86)'; PSChildName = '{44444444-4444-4444-4444-444444444444}' }
)
Assert-Eq (Select-HostMsiForRepair -Entries $hostArp -Arch 'x64' -Minimum ([version]'10.0.15')).PSChildName '{22222222-2222-2222-2222-222222222222}' 'repair picks the x64 host at the newest runtime, not FX Resolver'
Assert-Eq (Select-HostMsiForRepair -Entries $hostArp -Arch 'x86' -Minimum ([version]'10.0.15')).PSChildName '{44444444-4444-4444-4444-444444444444}' 'repair picks the x86 host for the x86 root'
Assert-Eq (Select-HostMsiForRepair -Entries $hostArp[0] -Arch 'x64' -Minimum ([version]'10.0.15')) '' 'only 8.0.27 registered: no MSI repair (it would restore 8.0.27)'

# Repair-StaleMuxer order: MSI repair first, stop as soon as dotnet.exe is current.
$script:calls = @()
$script:muxerNow = 'Stale'
function global:Get-ItemProperty { $hostArp }
function global:Invoke-Msi { param([string]$Arguments) $script:calls += ('msi ' + $Arguments.Split(' ')[1]); $script:muxerNow = $script:afterMsi; return 0 }
function global:Get-MuxerChecks { param($Roots) @([pscustomobject]@{ Arch = 'x64'; Check = [pscustomobject]@{ State = $script:muxerNow } }) }
function global:Install-Runtime { param($Flavor, $Major, $Arch, $Mode = 'install') $script:calls += ($Mode + ' ' + $Major); $script:muxerNow = $script:afterInstall; return $true }
try {
    $stale = [pscustomobject]@{ Arch = 'x64'; Check = [pscustomobject]@{ State = 'Stale'; Newest = [version]'10.0.15' } }
    $rootsT = @(@{ Arch = 'x64'; Exe = 'C:\Program Files\dotnet\dotnet.exe' })
    $script:afterMsi = 'Current'; $script:afterInstall = 'Current'
    Repair-StaleMuxer -Muxer $stale -Roots $rootsT
    Assert-Eq ($script:calls -join ',') 'msi {22222222-2222-2222-2222-222222222222}' 'CSLT-217: host MSI repair alone fixes it'
    $script:calls = @(); $script:muxerNow = 'Stale'; $script:afterMsi = 'Stale'; $script:afterInstall = 'Stale'
    Repair-StaleMuxer -Muxer $stale -Roots $rootsT
    Assert-Eq ($script:calls -join ',') 'msi {22222222-2222-2222-2222-222222222222},install 10,repair 10' 'still old: install, then /repair, the newest major'
} finally {
    Remove-Item Function:\Get-ItemProperty, Function:\Invoke-Msi, Function:\Get-MuxerChecks, Function:\Install-Runtime -ErrorAction SilentlyContinue
}

# --- Phase 4 scan: Citrix installer cache leftovers (CSPC-049 / CSPC-050) -----
# Verbatim from CSPC-050 Phase 4: C:\Program Files (x86)\Citrix\Ctx-34FC58C7-AA98-4263-B214-741E3E7901DF\CWAInstaller.runtimeconfig.json
Assert-True (Test-CitrixInstallerCacheConfig -RelativePath '\Citrix\Ctx-34FC58C7-AA98-4263-B214-741E3E7901DF\CWAInstaller.runtimeconfig.json') 'CSPC-050: Ctx-<GUID> installer cache is not a blocker'
Assert-True (Test-CitrixInstallerCacheConfig -RelativePath '\Citrix\Citrix Workspace 2511\CWAInstaller.runtimeconfig.json') 'Citrix Workspace 2511 installer cache'
Assert-True (Test-CitrixInstallerCacheConfig -RelativePath '\Citrix\Citrix Workspace 26.3.20.31\CWAInstaller.runtimeconfig.json') 'Citrix Workspace 26.3.20.31 installer cache'
Assert-True (-not (Test-CitrixInstallerCacheConfig -RelativePath '\Citrix\ICA Client\CWAInstaller.runtimeconfig.json')) 'ICA Client is not an installer cache'
Assert-True (-not (Test-CitrixInstallerCacheConfig -RelativePath '\Citrix\Ctx-34FC58C7-AA98-4263-B214-741E3E7901DF\Other.runtimeconfig.json')) 'only CWAInstaller.runtimeconfig.json in a cache folder'
Assert-True (-not (Test-CitrixInstallerCacheConfig -RelativePath '\Vendor\CWAInstaller.runtimeconfig.json')) 'CWAInstaller outside Citrix still counts'

$fx = Join-Path ([IO.Path]::GetTempPath()) ('dotnet-pins-' + [guid]::NewGuid().ToString('N'))
$cfg8 = '{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.NETCore.App","version":"8.0.0"}}}'
$fixtureFiles = @(
    'Program Files (x86)/Citrix/Ctx-34FC58C7-AA98-4263-B214-741E3E7901DF/CWAInstaller.runtimeconfig.json',
    'Program Files (x86)/Citrix/Citrix Workspace 2511/CWAInstaller.runtimeconfig.json',
    'Program Files (x86)/Citrix/ICA Client/SelfServicePlugin/SelfService.runtimeconfig.json',
    'Program Files/Vendor/CWAInstaller.runtimeconfig.json',
    'ProgramData/Citrix/Citrix Workspace 2511/CWAInstaller.runtimeconfig.json'
)
$mappedC = $false
try {
    foreach ($f in $fixtureFiles) {
        $full = Join-Path $fx $f
        New-Item -ItemType Directory -Path (Split-Path -Parent $full) -Force | Out-Null
        Set-Content -LiteralPath $full -Value $cfg8
    }
    # Off Windows, the scan's C:\ roots need a C: drive; map it to the fixture.
    if (-not (Get-PSDrive -Name C -ErrorAction SilentlyContinue)) { New-PSDrive -Name C -PSProvider FileSystem -Root $fx -Scope Global | Out-Null; $mappedC = $true }
    $pins = @(Find-RuntimeConfigPins -Major 8 | ForEach-Object { ($_ -replace '\\', '/').Substring($fx.Length) } | Sort-Object)
    Assert-Eq $pins.Count 3 'fixture: three apps still block'
    Assert-True ($pins -notcontains '/Program Files (x86)/Citrix/Ctx-34FC58C7-AA98-4263-B214-741E3E7901DF/CWAInstaller.runtimeconfig.json') 'fixture: Ctx-<GUID> skipped'
    Assert-True ($pins -notcontains '/Program Files (x86)/Citrix/Citrix Workspace 2511/CWAInstaller.runtimeconfig.json') 'fixture: Citrix Workspace 2511 skipped'
    Assert-True ($pins -contains '/Program Files (x86)/Citrix/ICA Client/SelfServicePlugin/SelfService.runtimeconfig.json') 'fixture: ICA Client file still blocks'
    Assert-True ($pins -contains '/Program Files/Vendor/CWAInstaller.runtimeconfig.json') 'fixture: CWAInstaller outside Citrix still blocks'
    Assert-True ($pins -contains '/ProgramData/Citrix/Citrix Workspace 2511/CWAInstaller.runtimeconfig.json') 'fixture: cache shape outside Program Files still blocks'
} finally {
    if ($mappedC) { Remove-PSDrive -Name C -Scope Global }
    Remove-Item -LiteralPath $fx -Recurse -Force -ErrorAction SilentlyContinue
}

# --- CSMEPC-03: program names and key names are not wildcards ------------------
# Update-CitrixWorkspace died on an uninstall key named
#   BeyondTrust Remote Support Jump Client [composecure.beyondtrustcloud.com-62729770]
# with: Cannot retrieve the dynamic parameters for the cmdlet. The specified wildcard character pattern is not valid
# Only $arpPaths / $paths ('...\Uninstall\*', a pattern we wrote) may glob.
. (Join-Path $here 'LiteralPathAudit.ps1')
$dnAst = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$null, [ref]$null)
Assert-Eq ((Get-WildcardPathCalls -Ast $dnAst -AllowedVariables @('arpPaths', 'paths')) -join ' | ') '' 'CSMEPC-03: every provider cmdlet on a derived path uses -LiteralPath'
$globVars = @($dnAst.FindAll({ param($n)
            $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -in @('$arpPaths', '$paths')
        }, $true))
$globValues = @($globVars | ForEach-Object { $_.Right.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) } | ForEach-Object { $_.Value } | Sort-Object -Unique)
Assert-Eq ($globValues -join ',') 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*,HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' 'CSMEPC-03: $arpPaths / $paths hold only the hardcoded Uninstall\* patterns'
$likeData = @($dnAst.FindAll({ param($n)
            $n -is [System.Management.Automation.Language.BinaryExpressionAst] -and ('' + $n.Operator) -match '(?i)like' -and
            $n.Right -isnot [System.Management.Automation.Language.StringConstantExpressionAst]
        }, $true) | ForEach-Object { $_.Extent.Text })
Assert-Eq ($likeData -join ' | ') '' '-like / -notlike patterns are only strings we wrote'

if ($failed -gt 0) {
    Write-Host "`n$failed test(s) failed"
    exit 1
}
Write-Host "`nAll tests passed"
exit 0
