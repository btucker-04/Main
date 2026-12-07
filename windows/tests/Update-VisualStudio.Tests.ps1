# Unit tests for Update-VisualStudio.ps1 helpers.
# Run: pwsh -NoProfile -File windows/tests/Update-VisualStudio.Tests.ps1
#
# Tenable exports of 2026-12-07, verbatim:
#   375491 Microsoft Visual Studio 15.9.x < 15.9.84 / 16.11.x < 16.11.61 / 17.14.x < 17.14.43 / 18.x < 18.11.2
#     cspc-100  Path : C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\devenv.exe
#               Installed version : 18.3.11520.95    Fixed version : 18.11.2
#     cslt-135  Path : C:\Program Files (x86)\Microsoft Visual Studio\2017\Professional\Common7\IDE\devenv.exe
#               Installed version : 15.9.36631.12    Fixed version : 15.9.84
#   338059 Microsoft Visual Studio Products (August 2026)
#     cslt-174  Path : C:\Program Files\Microsoft Visual Studio\2022\Professional\Common7\IDE\devenv.exe
#               Installed version : 17.14.37301.10   Fixed version : 17.14.38
#   344292 Microsoft Visual Studio Products (September 2026)
#     cslt-174  same path and installed version     Fixed version : 17.14.40
# Channel manifests read 2026-12-07 (info.id):
#   VisualStudio.15.Release/15.9.85+37902.15        VisualStudio.16.Release/16.11.63+37903.5
#   VisualStudio.17.Release/17.14.45+37906.3        VisualStudio.18.Release/18.12.1+12412.261
#   VisualStudio.17.Release.LTSC.17.12/17.12.22+37502.7
# The display versions in the vswhere fixtures below are illustrative: the
# export carries only the build.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$scriptPath = Join-Path (Split-Path -Parent $here) 'Update-VisualStudio.ps1'
$env:VS_UPDATE_DOTSOURCE = '1'
. $scriptPath
$failed = 0
function Assert-Eq {
    param($Actual, $Expected, [string]$Name)
    if (('' + $Actual) -ne ('' + $Expected)) {
        Write-Host ('FAIL ' + $Name + ' : got ' + [char]39 + $Actual + [char]39 + ' expected ' + [char]39 + $Expected + [char]39)
        $script:failed++
    } else {
        Write-Host ('OK   ' + $Name)
    }
}
function Assert-True {
    param([bool]$Cond, [string]$Name)
    if (-not $Cond) { Write-Host ('FAIL ' + $Name); $script:failed++ } else { Write-Host ('OK   ' + $Name) }
}
function V { param([string]$T) ConvertTo-VsVersion -Text $T }

# --- Versions and floors -------------------------------------------------------
Assert-Eq (V '17.14.38') '17.14.38.0' 'display version pads to 4 parts'
Assert-Eq (V '18.0.0 Insiders [11010.157]') '18.0.0.0' 'Insiders display version parses'
Assert-Eq (V '17.14.37301.10') '17.14.37301.10' 'build parses'
Assert-Eq (V 'n/a') '' 'unreadable version is null'
Assert-True ((V '17.14.38') -eq (V '17.14.38.0')) '3-part equals 4-part'
Assert-Eq (Get-VsFixedVersion -Major 15) '15.9.84.0' '375491: 15.9.84'
Assert-Eq (Get-VsFixedVersion -Major 16) '16.11.61.0' '375491: 16.11.61'
Assert-Eq (Get-VsFixedVersion -Major 17) '17.14.43.0' '375491: 17.14.43'
Assert-Eq (Get-VsFixedVersion -Major 18) '18.11.2.0' '375491: 18.11.2'
Assert-Eq (Get-VsFixedVersion -Major 14) '' 'VS 2015 has no floor'
Assert-Eq (Get-VsFixedVersion -Major 19) '' 'unknown future major has no floor'
Assert-True ((V '17.14.38') -le (Get-VsFixedVersion -Major 17)) '338059 (17.14.38) is covered by the 17.14.43 floor'
Assert-True ((V '17.14.40') -le (Get-VsFixedVersion -Major 17)) '344292 (17.14.40) is covered by the 17.14.43 floor'
# Why the build cannot be compared with Tenable's fixed version:
Assert-True ((V '17.14.37301.10') -gt (V '17.14.38')) 'cslt-174 build 17.14.37301.10 compares ABOVE 17.14.38 as a version'

# --- Channel manifests ---------------------------------------------------------
$tops = @{
    15 = '{"info":{"id":"VisualStudio.15.Release/15.9.85+37902.15","buildVersion":"15.9.37902.15","productDisplayVersion":"15.9.85"}}'
    16 = '{"info":{"id":"VisualStudio.16.Release/16.11.63+37903.5","buildVersion":"16.11.37903.5","productDisplayVersion":"16.11.63"}}'
    17 = '{"info":{"id":"VisualStudio.17.Release/17.14.45+37906.3","buildVersion":"17.14.37906.3","productDisplayVersion":"17.14.45"}}'
    18 = '{"info":{"id":"VisualStudio.18.Release/18.12.1+12412.261","buildVersion":"18.12.12412.261","productDisplayVersion":"18.12.1"}}'
}
foreach ($m in 15, 16, 17, 18) {
    $t = ConvertFrom-VsChannelManifest -Text $tops[$m]
    Assert-True ($t.Version -ge (Get-VsFixedVersion -Major $m)) ('release channel ' + $m + ' (' + $t.Version + ') reaches the floor')
}
$ltsc = ConvertFrom-VsChannelManifest -Text ([string][char]0xFEFF + '{"info":{"id":"VisualStudio.17.Release.LTSC.17.12/17.12.22+37502.7","buildVersion":"17.12.37502.7","productSemanticVersion":"17.12.22+37502.7"}}')
Assert-Eq $ltsc.Version '17.12.22.0' 'LTSC manifest with BOM, semantic version fallback'
Assert-Eq $ltsc.Build '17.12.37502.7' 'manifest build'
Assert-True ($ltsc.Version -lt (Get-VsFixedVersion -Major 17)) 'LTSC 17.12 cannot reach 17.14.43'
Assert-Eq (ConvertFrom-VsChannelManifest -Text '<html>blocked by proxy</html>') '' 'proxy block page is not a manifest'
Assert-Eq (ConvertFrom-VsChannelManifest -Text '') '' 'empty manifest'

# --- vswhere inventory ---------------------------------------------------------
$q = [char]34
$vswhere = @'
[
  { "instanceId": "a1", "installationName": "VisualStudio/18.3.2+11520.95", "installationPath": "C:\\Program Files\\Microsoft Visual Studio\\18\\Community",
    "installationVersion": "18.3.11520.95", "productId": "Microsoft.VisualStudio.Product.Community",
    "productPath": "C:\\Program Files\\Microsoft Visual Studio\\18\\Community\\Common7\\IDE\\devenv.exe",
    "isComplete": true, "isRebootRequired": false, "displayName": "Visual Studio Community 2026",
    "channelId": "VisualStudio.18.Release", "channelUri": "https://aka.ms/vs/18/stable/channel",
    "catalog": { "buildVersion": "18.3.11520.95", "productDisplayVersion": "18.3.2", "productLineVersion": "2026" } },
  { "instanceId": "b2", "installationPath": "C:\\Program Files (x86)\\Microsoft Visual Studio\\2017\\Professional\\",
    "installationVersion": "15.9.36631.12", "productId": "Microsoft.VisualStudio.Product.Professional",
    "productPath": "C:\\Program Files (x86)\\Microsoft Visual Studio\\2017\\Professional\\Common7\\IDE\\devenv.exe",
    "displayName": "Visual Studio Professional 2017", "channelId": "VisualStudio.15.Release",
    "installedChannelUri": "https://aka.ms/vs/15/release/channel",
    "catalog": { "productSemanticVersion": "15.9.70+36631.12" } },
  { "instanceId": "c3", "installationName": "VisualStudio/17.14.30+37301.10", "installationPath": "C:\\Program Files\\Microsoft Visual Studio\\2022\\Professional",
    "installationVersion": "17.14.37301.10", "productId": "Microsoft.VisualStudio.Product.Professional",
    "isComplete": false, "isRebootRequired": true, "displayName": "Visual Studio Professional 2022",
    "channelId": "VisualStudio.17.Release", "channelUri": "https://aka.ms/vs/17/release/channel" },
  { "instanceId": "d4", "installationPath": "C:\\Program Files (x86)\\Microsoft Visual Studio\\2019\\BuildTools",
    "installationVersion": "16.11.36000.1", "productId": "Microsoft.VisualStudio.Product.BuildTools",
    "displayName": "Visual Studio Build Tools 2019", "channelId": "VisualStudio.16.Release",
    "channelUri": "https://aka.ms/vs/16/release/channel", "catalog": { "productDisplayVersion": "16.11.50" } }
]
'@
$inv = @(ConvertFrom-VsWhereJson -Text $vswhere)
Assert-Eq $inv.Count 4 'four instances'
$c100 = $inv[0]; $c135 = $inv[1]; $c174 = $inv[2]; $bt = $inv[3]
Assert-Eq $c100.BuildText '18.3.11520.95' 'cspc-100 build = Tenable installed version'
Assert-Eq $c100.Major 18 'cspc-100 major 18'
Assert-Eq $c100.Display '18.3.2.0' 'cspc-100 display from catalog'
Assert-Eq $c100.Fixed '18.11.2.0' 'cspc-100 required 18.11.2'
Assert-Eq (Get-VsVerdict -Display $c100.Display -Fixed $c100.Fixed) 'Below' 'cspc-100 is vulnerable'
Assert-Eq $c100.Edition 'community' 'edition from productId'
Assert-Eq $c135.Path 'C:\Program Files (x86)\Microsoft Visual Studio\2017\Professional' 'trailing backslash trimmed'
Assert-Eq $c135.BuildText '15.9.36631.12' 'cslt-135 build = Tenable installed version'
Assert-Eq $c135.Display '15.9.70.0' 'display from productSemanticVersion'
Assert-Eq $c135.ChannelUri 'https://aka.ms/vs/15/release/channel' 'installedChannelUri fallback'
Assert-True $c135.IsComplete 'missing isComplete (VS 2017 vswhere) counts as complete'
Assert-Eq (Get-VsVerdict -Display $c135.Display -Fixed $c135.Fixed) 'Below' 'cslt-135 is vulnerable'
Assert-Eq $c174.BuildText '17.14.37301.10' 'cslt-174 build = Tenable installed version'
Assert-Eq $c174.Display '17.14.30.0' 'display from installationName when there is no catalog'
Assert-Eq (Get-VsVerdict -Display $c174.Display -Fixed $c174.Fixed) 'Below' 'cslt-174 is vulnerable'
Assert-True (-not $c174.IsComplete) 'incomplete instance flagged'
Assert-True $c174.IsRebootRequired 'pending reboot flagged'
Assert-Eq $bt.Edition 'buildtools' 'Build Tools edition'
Assert-Eq $bt.Fixed '16.11.61.0' 'Build Tools 2019 gets the 16.11.61 floor'
Assert-Eq (Get-VsVerdict -Display (V '17.14.45') -Fixed $c174.Fixed) 'OK' '17.14.45 (release channel) clears 375491/344292/338059'
Assert-Eq (Get-VsVerdict -Display (V '18.12.1') -Fixed $c100.Fixed) 'OK' '18.12.1 (stable channel) clears 375491'
Assert-Eq (Get-VsVerdict -Display (V '15.9.85') -Fixed $c135.Fixed) 'OK' '15.9.85 clears 375491'
Assert-Eq (Get-VsVerdict -Display $null -Fixed $c174.Fixed) 'Below' 'unreadable display version is not OK'
Assert-Eq (Get-VsVerdict -Display (V '19.0.1') -Fixed $null) 'NoFloor' 'no floor for unknown major'
Assert-Eq @(ConvertFrom-VsWhereJson -Text '[]').Count 0 'empty vswhere'
Assert-Eq @(ConvertFrom-VsWhereJson -Text '').Count 0 'blank vswhere'

$legacyJson = '[{"instanceId":"VisualStudio.14.0","installationPath":"C:\\Program Files (x86)\\Microsoft Visual Studio 14.0\\","installationVersion":"14.0"},{"instanceId":"c3","installationPath":"C:\\Program Files\\Microsoft Visual Studio\\2022\\Professional","installationVersion":"17.14.37301.10"}]'
$leg = @(Select-VsLegacy -Text $legacyJson)
Assert-Eq $leg.Count 1 'legacy: only VS 2015 and older kept'
Assert-Eq $leg[0].Name 'Visual Studio 14.0 (2015)' 'legacy name'
Assert-Eq @(Select-VsLegacy -Text 'not json').Count 0 'legacy: unparsable output ignored'

# --- Bootstrapper and arguments ------------------------------------------------
Assert-Eq (Get-VsBootstrapperUrl -ChannelUri 'https://aka.ms/vs/17/release/channel' -Major 17 -Edition 'professional') 'https://aka.ms/vs/17/release/vs_professional.exe' 'bootstrapper from channel'
Assert-Eq (Get-VsBootstrapperUrl -ChannelUri 'https://aka.ms/vs/18/stable/channel' -Major 18 -Edition 'community') 'https://aka.ms/vs/18/stable/vs_community.exe' 'VS 18 stable bootstrapper'
Assert-Eq (Get-VsBootstrapperUrl -ChannelUri '\\fs01\vslayout\ChannelManifest.json' -Major 17 -Edition 'enterprise') 'https://aka.ms/vs/17/release/vs_enterprise.exe' 'layout channel falls back to release'
Assert-Eq (Get-VsBootstrapperUrl -ChannelUri '' -Major 16 -Edition '') 'https://aka.ms/vs/16/release/vs_buildtools.exe' 'unknown edition -> buildtools'
Assert-Eq (Get-VsUpdateArguments -InstallPath 'C:\Program Files\Microsoft Visual Studio\2022\Professional' -Force $false -ChannelUri '') ('update --installPath ' + $q + 'C:\Program Files\Microsoft Visual Studio\2022\Professional' + $q + ' --quiet --norestart') 'update arguments'
Assert-Eq (Get-VsUpdateArguments -InstallPath 'C:\VS' -Force $true -ChannelUri 'https://aka.ms/vs/17/release/channel') ('update --installPath ' + $q + 'C:\VS' + $q + ' --quiet --norestart --channelUri ' + $q + 'https://aka.ms/vs/17/release/channel' + $q + ' --force') 'update arguments with channel move and --force'

# --- Actions -------------------------------------------------------------------
$f17 = Get-VsFixedVersion -Major 17
Assert-Eq (Get-VsInstanceAction -Display (V '17.14.30') -Fixed $f17 -ChannelTop (V '17.14.45') -ReleaseTop $null -DevenvRunning $false -ForceCloseVS $false -MoveToReleaseChannel $false) 'Update' 'behind its channel -> Update'
Assert-Eq (Get-VsInstanceAction -Display (V '17.14.45') -Fixed $f17 -ChannelTop (V '17.14.45') -ReleaseTop $null -DevenvRunning $true -ForceCloseVS $false -MoveToReleaseChannel $false) 'Current' 'at channel top -> Current even while VS runs'
Assert-Eq (Get-VsInstanceAction -Display (V '17.14.30') -Fixed $f17 -ChannelTop (V '17.14.45') -ReleaseTop $null -DevenvRunning $true -ForceCloseVS $false -MoveToReleaseChannel $false) 'DeferInUse' 'devenv running -> defer'
Assert-Eq (Get-VsInstanceAction -Display (V '17.14.30') -Fixed $f17 -ChannelTop (V '17.14.45') -ReleaseTop $null -DevenvRunning $true -ForceCloseVS $true -MoveToReleaseChannel $false) 'Update' '-ForceCloseVS -> Update'
Assert-Eq (Get-VsInstanceAction -Display (V '17.14.30') -Fixed $f17 -ChannelTop $null -ReleaseTop $null -DevenvRunning $false -ForceCloseVS $false -MoveToReleaseChannel $false) 'Update' 'unknown channel top -> Update'
Assert-Eq (Get-VsInstanceAction -Display (V '17.12.22') -Fixed $f17 -ChannelTop (V '17.12.22') -ReleaseTop (V '17.14.45') -DevenvRunning $false -ForceCloseVS $false -MoveToReleaseChannel $false) 'Current' 'LTSC at its top without the switch -> Current (still flagged)'
Assert-Eq (Get-VsInstanceAction -Display (V '17.12.10') -Fixed $f17 -ChannelTop (V '17.12.22') -ReleaseTop (V '17.14.45') -DevenvRunning $false -ForceCloseVS $false -MoveToReleaseChannel $false) 'Update' 'LTSC behind without the switch -> Update within LTSC'
Assert-Eq (Get-VsInstanceAction -Display (V '17.12.22') -Fixed $f17 -ChannelTop (V '17.12.22') -ReleaseTop (V '17.14.45') -DevenvRunning $false -ForceCloseVS $false -MoveToReleaseChannel $true) 'MoveChannel' '-MoveToReleaseChannel on LTSC -> MoveChannel'
Assert-Eq (Get-VsInstanceAction -Display (V '17.12.22') -Fixed $f17 -ChannelTop (V '17.12.22') -ReleaseTop $null -DevenvRunning $false -ForceCloseVS $false -MoveToReleaseChannel $true) 'Current' 'no readable release channel -> no move'
Assert-Eq (Get-VsInstanceAction -Display (V '17.12.22') -Fixed $f17 -ChannelTop (V '17.12.22') -ReleaseTop (V '17.14.45') -DevenvRunning $true -ForceCloseVS $false -MoveToReleaseChannel $true) 'DeferInUse' 'channel move still defers to a running VS'

# --- Exit codes and retries ----------------------------------------------------
Assert-Eq (Get-VsExitInfo -Code 0).Class 'Success' '0'
Assert-Eq (Get-VsExitInfo -Code 3010).Class 'Reboot' '3010'
Assert-Eq (Get-VsExitInfo -Code 1001).Class 'Busy' '1001 installer running'
Assert-Eq (Get-VsExitInfo -Code 1618).Class 'Busy' '1618'
Assert-Eq (Get-VsExitInfo -Code 1003).Class 'InUse' '1003 VS in use'
Assert-Eq (Get-VsExitInfo -Code 8006).Class 'InUse' '8006 VS processes running'
Assert-Eq (Get-VsExitInfo -Code 5007).Class 'Failed' '5007 blocked'
Assert-Eq (Get-VsExitInfo -Code -1073720687).Class 'Network' 'connectivity failure'
Assert-Eq (Get-VsExitInfo -Code $null).Class 'Unknown' 'blank exit code is UNKNOWN, not 0'
Assert-Eq (Get-VsExitInfo -Code '').Class 'Unknown' 'empty exit code is UNKNOWN'
Assert-Eq (Get-VsExitInfo -Code 424242).Class 'Failed' 'unlisted code is a failure'
Assert-Eq (Get-VsRetryDelaySeconds -Class 'Busy' -Attempt 1 -MaxAttempts 3) 60 'busy: retry after 60s'
Assert-Eq (Get-VsRetryDelaySeconds -Class 'Busy' -Attempt 2 -MaxAttempts 3) 120 'busy: then 120s'
Assert-Eq (Get-VsRetryDelaySeconds -Class 'Busy' -Attempt 3 -MaxAttempts 3) -1 'busy: give up after 3'
Assert-Eq (Get-VsRetryDelaySeconds -Class 'Network' -Attempt 1 -MaxAttempts 3) 60 'network: one retry'
Assert-Eq (Get-VsRetryDelaySeconds -Class 'Network' -Attempt 2 -MaxAttempts 3) -1 'network: no second retry'
Assert-Eq (Get-VsRetryDelaySeconds -Class 'Failed' -Attempt 1 -MaxAttempts 3) -1 'failure: no retry'

# --- Processes -----------------------------------------------------------------
$procs = @(
    [pscustomobject]@{ Name = 'devenv.exe'; Id = 10; Path = 'c:\program files\microsoft visual studio\2022\professional\Common7\IDE\devenv.exe' },
    [pscustomobject]@{ Name = 'devenv.exe'; Id = 11; Path = 'C:\Program Files\Microsoft Visual Studio\2022\Professional2\Common7\IDE\devenv.exe' },
    [pscustomobject]@{ Name = 'MSBuild.exe'; Id = 12; Path = 'C:\Program Files\Microsoft Visual Studio\2022\Professional\MSBuild\Current\Bin\amd64\MSBuild.exe' },
    [pscustomobject]@{ Name = 'setup.exe'; Id = 13; Path = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\setup.exe' },
    [pscustomobject]@{ Name = 'setup.exe'; Id = 14; Path = 'C:\Temp\other\setup.exe' },
    [pscustomobject]@{ Name = 'vs_installershell.exe'; Id = 15; Path = '' },
    [pscustomobject]@{ Name = 'svchost.exe'; Id = 16; Path = 'C:\Windows\System32\svchost.exe' }
)
$sel = Select-VsInstanceProcesses -InstallPath 'C:\Program Files\Microsoft Visual Studio\2022\Professional' -Procs $procs
Assert-Eq (($sel.Devenv | ForEach-Object { $_.Id }) -join ',') '10' 'devenv match ignores case; Professional2 is another instance'
Assert-Eq (($sel.Other | ForEach-Object { $_.Id }) -join ',') '12' 'other VS processes from this instance'
$ins = @(Select-VsInstallerProcesses -InstallerDir 'C:\Program Files (x86)\Microsoft Visual Studio\Installer' -Procs $procs)
Assert-Eq (($ins | ForEach-Object { $_.Id }) -join ',') '13,15' 'installer processes: VS setup.exe and the Installer window, not other setup.exe'

# --- Outcome -------------------------------------------------------------------
function Item { param([string]$D, [string]$F, [string]$R = '', [bool]$Reboot = $false) [pscustomobject]@{ Display = (V $D); Fixed = $(if ($F) { V $F } else { $null }); Result = $R; RebootRequired = $Reboot } }
Assert-Eq (Get-VsOutcome -Items @()).Exit 0 'nothing installed -> 0'
Assert-Eq (Get-VsOutcome -Items @((Item '17.14.45' '17.14.43'), (Item '18.12.1' '18.11.2'))).Exit 0 'all fixed -> 0'
Assert-Eq (Get-VsOutcome -Items @((Item '17.14.45' '17.14.43' 'Reboot'))).Exit 3010 'fixed, reboot -> 3010'
Assert-Eq (Get-VsOutcome -Items @((Item '17.14.45' '17.14.43' '' $true))).Exit 3010 'isRebootRequired after -> 3010'
Assert-Eq (Get-VsOutcome -Items @((Item '17.14.45' '17.14.43'), (Item '18.3.2' '18.11.2' 'InUse'))).Exit 2 'one deferred -> 2'
Assert-Eq (Get-VsOutcome -Items @((Item '17.12.22' '17.14.43'))).Exit 2 'LTSC left below -> 2'
Assert-Eq (Get-VsOutcome -Items @((Item '17.14.30' '17.14.43' 'Failed'), (Item '18.3.2' '18.11.2' 'InUse'))).Exit 1 'failure wins over deferred -> 1'
Assert-Eq (Get-VsOutcome -Items @((Item '17.14.45' '17.14.43' 'Failed'))).Exit 0 'failed exit but version fixed -> 0'
Assert-Eq (Get-VsOutcome -Items @((Item '19.0.1' '' 'Failed'))).Exit 1 'failure on a major without a floor still fails'
Assert-Eq (Get-VsOutcome -Items @((Item '19.0.1' ''))).Exit 0 'unknown major, no failure -> 0'

# --- Child output digest (CSPC-100 run, 2026-12-07) ---------------------------
# The bootstrapper printed ~90 Preparing lines; setup.exe echoed its engine log.
$noise = @()
foreach ($n in 1..90) { $noise += ('Preparing: C:\ProgramData\Microsoft\VisualStudio\Packages\_bootstrapper\vs_setup_bootstrapper\help' + $n + '.html') }
$noise += 'Package Microsoft.VisualStudio.Component.Foo,version=18.12.1 is not applicable'
$noise += 'Telemetry property VS.Setup.Errors: 0'
$noise += 'Download of https://download.visualstudio.microsoft.com/x.vsix succeeded'
$noise += '   '
Assert-Eq @(Select-VsProblemLines -Lines $noise).Count 5 'success output with no problems -> last 5 lines only'
$bad = $noise + @('Warning: Package Microsoft.Net.4.8 failed to verify signature', 'Error 0x80131500: Operation failed. Unable to connect to the remote server', 'Exit code 1')
$pick = @(Select-VsProblemLines -Lines $bad)
Assert-True ($pick -notcontains 'Telemetry property VS.Setup.Errors: 0') 'a zero error counter is not a problem line'
Assert-Eq $pick.Count 2 'failure: only the error/warning lines'
Assert-Eq $pick[1] 'Error 0x80131500: Operation failed. Unable to connect to the remote server' 'newest problem line last'
$many = @(); foreach ($n in 1..50) { $many += ('Error: step ' + $n) }
$pick = @(Select-VsProblemLines -Lines $many -Max 20)
Assert-Eq $pick.Count 20 'capped at 20'
Assert-Eq $pick[19] 'Error: step 50' 'keeps the last 20'
Assert-Eq @(Select-VsProblemLines -Lines @()).Count 0 'no output -> nothing'
Assert-True (-not (Test-VsDigestNeeded -Code 0)) 'exit 0: no digest'
Assert-True (-not (Test-VsDigestNeeded -Code 3010)) 'exit 3010 is success: no digest'
Assert-True (-not (Test-VsDigestNeeded -Code 1641)) 'exit 1641 is success: no digest'
Assert-True (Test-VsDigestNeeded -Code 5007) 'exit 5007: digest'
Assert-True (Test-VsDigestNeeded -Code 1001) 'exit 1001: digest'
Assert-True (Test-VsDigestNeeded -Code $null) 'no exit code: digest'
Assert-True (Test-VsProblemLine -Line 'Error 0x80131500: Operation failed.') 'error line is a problem'
Assert-True (-not (Test-VsProblemLine -Line 'Package Microsoft.VisualStudio.Component.Foo is not applicable')) 'not applicable is noise'
Assert-Eq @(Select-VsProblemLines -Lines @('Preparing: errorlist.dll')).Count 1 'error inside a file name is not a word match, falls back to tail'

# --- Relaunch ------------------------------------------------------------------
Assert-True (Test-Needs64BitRelaunch -Is64BitOS $true -Is64BitProcess $false) '32-bit EC agent relaunches'
Assert-True (-not (Test-Needs64BitRelaunch -Is64BitOS $true -Is64BitProcess $true)) '64-bit does not'
Assert-Eq ((Get-RelaunchArguments -ScriptPath 'C:\x.ps1' -ForceCloseVS $true -MoveToReleaseChannel $true -DryRun $false) -join ' ') '-NoProfile -ExecutionPolicy Bypass -File C:\x.ps1 -ForceCloseVS -MoveToReleaseChannel' 'relaunch passes switches'

Write-Host ''
if ($failed -gt 0) { Write-Host ('' + $failed + ' FAILED'); exit 1 }
Write-Host 'All tests passed.'
exit 0
