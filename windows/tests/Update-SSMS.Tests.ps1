# Unit tests for Update-SSMS.ps1 helpers.
# Run: pwsh -NoProfile -File windows/tests/Update-SSMS.Tests.ps1
#
# Plugin 344797 SQL Server Management Studio (September 2026), 2026-12-08 export, verbatim:
#   csprxps-03  Path : C:\Program Files (x86)\Microsoft SQL Server Management Studio 20\Common7\IDE\
#               Version : 20.2.37.0   Fixed version : 22.8.2
#   csprlt-116  Path : C:\Program Files\Microsoft SQL Server Management Studio 22\Release\Common7\IDE\
#               Version : 22.1.0      Fixed version : 22.8.2
# Channel manifests read 2026-12-08 (info.id):
#   SSMS.22.SSMS.Release/22.12.1+12412.261   SSMS.21.SSMS.Release/21.6.17+36603.0
# The vswhere and Add/Remove Programs fixtures model those hosts; their other
# field values are illustrative.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$scriptPath = Join-Path (Split-Path -Parent $here) 'Update-SSMS.ps1'
$env:SSMS_UPDATE_DOTSOURCE = '1'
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
function V { param([string]$T) ConvertTo-SsmsVersion -Text $T }
$q = [char]34

# --- Versions and floors -------------------------------------------------------
Assert-Eq (V '22.8.2') '22.8.2.0' 'fixed version parses'
Assert-Eq (V '20.2.37.0') '20.2.37.0' 'csprxps-03 version parses'
Assert-Eq (V '22.13.0 Preview 1.0') '22.13.0.0' 'preview display version parses'
Assert-Eq (Get-SsmsFixedVersion -Major 22) '22.8.2.0' 'SSMS 22 floor 22.8.2'
Assert-Eq (Get-SsmsFixedVersion -Major 21) '22.8.2.0' 'SSMS 21 is held to 22.8.2'
Assert-Eq (Get-SsmsFixedVersion -Major 20) '22.8.2.0' 'SSMS 20 is held to 22.8.2 (as Tenable reports)'
Assert-Eq (Get-SsmsFixedVersion -Major 23) '' 'future major has no floor'
Assert-Eq (Get-SsmsVerdict -Version (V '22.1.0') -Fixed (Get-SsmsFixedVersion -Major 22)) 'Below' 'csprlt-116 22.1.0 is vulnerable'
Assert-Eq (Get-SsmsVerdict -Version (V '20.2.37.0') -Fixed (Get-SsmsFixedVersion -Major 20)) 'Below' 'csprxps-03 20.2.37.0 is vulnerable'
Assert-Eq (Get-SsmsVerdict -Version (V '22.12.1') -Fixed (Get-SsmsFixedVersion -Major 22)) 'OK' '22.12.1 (release channel) clears 344797'
Assert-Eq (Get-SsmsVerdict -Version (V '22.8.2') -Fixed (Get-SsmsFixedVersion -Major 22)) 'OK' 'exactly 22.8.2 is fixed'
Assert-Eq (Get-SsmsVerdict -Version (V '20.2.37.0') -Fixed (Get-SsmsFixedVersion -Major 20) -Present $false) 'Removed' 'removed copy is not flagged'

# --- Channel manifests ---------------------------------------------------------
$c22 = ConvertFrom-SsmsChannelManifest -Text '{"info":{"id":"SSMS.22.SSMS.Release/22.12.1+12412.261","productDisplayVersion":"22.12.1"}}'
$c21 = ConvertFrom-SsmsChannelManifest -Text ([string][char]0xFEFF + '{"info":{"id":"SSMS.21.SSMS.Release/21.6.17+36603.0","productSemanticVersion":"21.6.17+36603.0"}}')
Assert-True ($c22.Version -ge (Get-SsmsFixedVersion -Major 22)) 'SSMS 22 release channel reaches the fix'
Assert-Eq $c21.Version '21.6.17.0' 'SSMS 21 manifest with BOM, semantic fallback'
Assert-True ($c21.Version -lt (Get-SsmsFixedVersion -Major 21)) 'SSMS 21 channel cannot reach 22.8.2'
Assert-Eq (ConvertFrom-SsmsChannelManifest -Text '<html>proxy</html>') '' 'block page is not a manifest'

# --- vswhere -------------------------------------------------------------------
$vswhere = @'
[
  { "instanceId": "s22", "installationPath": "C:\\Program Files\\Microsoft SQL Server Management Studio 22\\Release",
    "installationVersion": "22.1.11201.3", "productId": "Microsoft.VisualStudio.Product.Ssms",
    "displayName": "SQL Server Management Studio 22", "channelId": "SSMS.22.SSMS.Release",
    "channelUri": "https://aka.ms/ssms/22/release/channel", "catalog": { "productDisplayVersion": "22.1.0" } },
  { "instanceId": "s21", "installationPath": "C:\\Program Files\\Microsoft SQL Server Management Studio 21\\Release",
    "installationVersion": "21.6.36603.0", "productId": "Microsoft.VisualStudio.Product.Ssms",
    "displayName": "SQL Server Management Studio 21", "channelId": "SSMS.21.SSMS.Release",
    "channelUri": "https://aka.ms/ssms/21/release/channel", "catalog": { "productSemanticVersion": "21.6.17+36603.0" } },
  { "instanceId": "vs1", "installationPath": "C:\\Program Files\\Microsoft Visual Studio\\2022\\Professional",
    "installationVersion": "17.14.37906.3", "productId": "Microsoft.VisualStudio.Product.Professional",
    "channelId": "VisualStudio.17.Release", "catalog": { "productDisplayVersion": "17.14.45" } }
]
'@
$inv = @(ConvertFrom-SsmsVsWhereJson -Text $vswhere)
Assert-Eq $inv.Count 2 'only SSMS instances kept, Visual Studio ignored'
Assert-Eq $inv[0].VersionText '22.1.0' 'csprlt-116 display version = Tenable version'
Assert-Eq $inv[0].Path 'C:\Program Files\Microsoft SQL Server Management Studio 22\Release' 'csprlt-116 path = Tenable path minus Common7\IDE'
Assert-Eq $inv[0].Major 22 'major from build'
Assert-Eq $inv[1].VersionText '21.6.17' 'SSMS 21 display from semantic version'
Assert-True (Test-SsmsNeedsReplacement -Item $inv[1]) 'SSMS 21 needs replacement'
Assert-True (-not (Test-SsmsNeedsReplacement -Item $inv[0])) 'SSMS 22 is updated, not replaced'
Assert-Eq @(ConvertFrom-SsmsVsWhereJson -Text '').Count 0 'blank vswhere'
Assert-Eq (Get-SsmsBootstrapperUrl -ChannelUri 'https://aka.ms/ssms/22/release/channel') 'https://aka.ms/ssms/22/release/vs_SSMS.exe' 'bootstrapper from channel'
Assert-Eq (Get-SsmsBootstrapperUrl -ChannelUri '\\fs\layout\ChannelManifest.json') 'https://aka.ms/ssms/22/release/vs_SSMS.exe' 'layout falls back to SSMS 22 release'
Assert-Eq (Get-SsmsUpdateArguments -InstallPath $inv[0].Path -Force $false) ('update --installPath ' + $q + 'C:\Program Files\Microsoft SQL Server Management Studio 22\Release' + $q + ' --quiet --norestart') 'update arguments'

# --- Legacy (Add/Remove Programs) ----------------------------------------------
$cache = 'C:\ProgramData\Package Cache\{6b1a3ed0-1d8e-4a25-9f86-3c1e4a4c1c53}\SSMS-Setup-ENU.exe'
$arp = @(
    [pscustomobject]@{ Key = '{6b1a3ed0-1d8e-4a25-9f86-3c1e4a4c1c53}'; DisplayName = 'Microsoft SQL Server Management Studio - 20.2'; DisplayVersion = '20.2.37.0'; Publisher = 'Microsoft Corporation'; BundleCachePath = $cache; QuietUninstallString = ($q + $cache + $q + ' /uninstall /quiet'); UninstallString = ($q + $cache + $q + ' /uninstall'); SystemComponent = '' },
    [pscustomobject]@{ Key = '{11111111-2222-3333-4444-555555555555}'; DisplayName = 'SQL Server Management Studio'; DisplayVersion = '20.2.37.0'; Publisher = 'Microsoft Corporation'; BundleCachePath = ''; QuietUninstallString = ''; UninstallString = 'MsiExec.exe /X{11111111-2222-3333-4444-555555555555}'; SystemComponent = '1' },
    [pscustomobject]@{ Key = 'b0f8a1c2'; DisplayName = 'SQL Server Management Studio 22'; DisplayVersion = '22.1.0'; Publisher = 'Microsoft Corporation'; BundleCachePath = ''; QuietUninstallString = ''; UninstallString = 'setup.exe uninstall'; SystemComponent = '' },
    [pscustomobject]@{ Key = '{6b1a3ed0-1d8e-4a25-9f86-3c1e4a4c1c53}'; DisplayName = 'Microsoft SQL Server Management Studio - 20.2'; DisplayVersion = '20.2.37.0'; Publisher = 'Microsoft Corporation'; BundleCachePath = $cache; QuietUninstallString = ''; UninstallString = ''; SystemComponent = '' },
    [pscustomobject]@{ Key = '{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}'; DisplayName = 'Microsoft SQL Server Management Studio - 18.12.1'; DisplayVersion = '15.0.18424.0'; Publisher = 'Microsoft Corporation'; BundleCachePath = ''; QuietUninstallString = ''; UninstallString = ''; SystemComponent = '' },
    [pscustomobject]@{ Key = 'x'; DisplayName = 'Microsoft SQL Server Management Studio - 20.2'; DisplayVersion = '20.2.37.0'; Publisher = 'Contoso'; BundleCachePath = ''; QuietUninstallString = ''; UninstallString = ''; SystemComponent = '' }
)
$leg = @(Select-SsmsLegacyEntries -Entries $arp)
Assert-Eq $leg.Count 2 'legacy: SSMS 20 bundle (deduped across views) and SSMS 18; child MSI, SSMS 22 and non-Microsoft ignored'
Assert-Eq $leg[0].VersionText '20.2.37.0' 'csprxps-03: registered version = Tenable version'
Assert-Eq $leg[0].Major 20 'SSMS 20 major'
Assert-Eq $leg[1].Major 15 'SSMS 18 bundles carry 15.0 versions: major comes from DisplayVersion'
Assert-True (Test-SsmsNeedsReplacement -Item $leg[0]) 'SSMS 20 needs replacement'
Assert-Eq (Get-SsmsLegacyExePath -ProgramFilesX86 'C:\Program Files (x86)' -Major 20) 'C:\Program Files (x86)\Microsoft SQL Server Management Studio 20\Common7\IDE\Ssms.exe' 'csprxps-03: Ssms.exe in the Tenable path'
$u = Get-SsmsLegacyUninstall -Entry $leg[0].Entry -LogPath 'C:\Logs\u.log'
Assert-Eq $u.Path $cache 'uninstall runs the cached bundle'
Assert-Eq $u.Arguments ('/uninstall /quiet /norestart /log ' + $q + 'C:\Logs\u.log' + $q) 'bundle uninstall is quiet with a log'
$noCache = [pscustomobject]@{ Key = 'k'; BundleCachePath = ''; QuietUninstallString = ''; UninstallString = ($q + 'C:\PC\SSMS-Setup-ENU.exe' + $q + ' /uninstall') }
$u = Get-SsmsLegacyUninstall -Entry $noCache -LogPath ''
Assert-Eq $u.Path 'C:\PC\SSMS-Setup-ENU.exe' 'UninstallString fallback: exe'
Assert-Eq $u.Arguments '/uninstall /quiet /norestart' 'UninstallString fallback gets /quiet /norestart'
$msi = [pscustomobject]@{ Key = '{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}'; BundleCachePath = ''; QuietUninstallString = ''; UninstallString = 'MsiExec.exe /X{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}' }
$u = Get-SsmsLegacyUninstall -Entry $msi -LogPath ''
Assert-Eq ($u.Path + ' ' + $u.Arguments) 'msiexec.exe /x {aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee} /qn /norestart' 'MSI product code -> msiexec /x /qn'
Assert-Eq (Get-SsmsLegacyUninstall -Entry ([pscustomobject]@{ Key = 'k'; BundleCachePath = ''; QuietUninstallString = ''; UninstallString = '' }) -LogPath '') '' 'nothing usable -> null'

# --- Actions, exit codes, processes --------------------------------------------
Assert-Eq (Get-SsmsInstanceAction -Version (V '22.1.0') -ChannelTop (V '22.12.1') -Running $false -ForceClose $false) 'Update' 'csprlt-116 -> Update'
Assert-Eq (Get-SsmsInstanceAction -Version (V '22.1.0') -ChannelTop (V '22.12.1') -Running $true -ForceClose $false) 'DeferInUse' 'Ssms.exe running -> defer'
Assert-Eq (Get-SsmsInstanceAction -Version (V '22.1.0') -ChannelTop (V '22.12.1') -Running $true -ForceClose $true) 'Update' '-ForceClose -> Update'
Assert-Eq (Get-SsmsInstanceAction -Version (V '22.12.1') -ChannelTop (V '22.12.1') -Running $true -ForceClose $false) 'Current' 'at channel top -> Current'
Assert-Eq (Get-SsmsInstanceAction -Version (V '22.1.0') -ChannelTop $null -Running $false -ForceClose $false) 'Update' 'unknown channel -> Update'
Assert-Eq (Get-SsmsExitInfo -Code 3010).Class 'Reboot' 'VS 3010'
Assert-Eq (Get-SsmsExitInfo -Code 1001).Class 'Busy' 'VS 1001'
Assert-Eq (Get-SsmsExitInfo -Code 8006).Class 'InUse' 'VS 8006'
Assert-Eq (Get-SsmsExitInfo -Code $null).Class 'Unknown' 'blank code is UNKNOWN'
Assert-Eq (Get-SsmsExitInfo -Code 1605 -Table 'Burn').Class 'Success' 'Burn 1605 not installed = gone'
Assert-Eq (Get-SsmsExitInfo -Code 1603 -Table 'Burn').Class 'Failed' 'Burn 1603'
Assert-Eq (Get-SsmsExitInfo -Code 1618 -Table 'Burn').Class 'Busy' 'Burn 1618'
Assert-True (-not (Test-SsmsDigestNeeded -Code 3010)) 'no digest for 3010'
Assert-True (Test-SsmsDigestNeeded -Code 1603 -Table 'Burn') 'digest for Burn 1603'
Assert-True (-not (Test-SsmsDigestNeeded -Code 1605 -Table 'Burn')) 'no digest for Burn 1605'
Assert-Eq (Get-SsmsRetryDelaySeconds -Class 'Busy' -Attempt 1 -MaxAttempts 3) 60 'busy retry 60s'
Assert-Eq (Get-SsmsRetryDelaySeconds -Class 'Failed' -Attempt 1 -MaxAttempts 3) -1 'no retry on failure'
$procs = @(
    [pscustomobject]@{ Name = 'Ssms.exe'; Id = 1; Path = 'C:\Program Files (x86)\Microsoft SQL Server Management Studio 20\Common7\IDE\Ssms.exe' },
    [pscustomobject]@{ Name = 'Ssms.exe'; Id = 2; Path = 'C:\Program Files\Microsoft SQL Server Management Studio 22\Release\Common7\IDE\SSMS.exe' },
    [pscustomobject]@{ Name = 'vs_SSMS.exe'; Id = 3; Path = 'C:\ProgramData\CompoSecure\SSMS\vs_SSMS.exe' },
    [pscustomobject]@{ Name = 'setup.exe'; Id = 4; Path = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\setup.exe' }
)
Assert-Eq ((Select-SsmsProcesses -Folder 'C:\Program Files\Microsoft SQL Server Management Studio 22\Release' -Procs $procs | ForEach-Object { $_.Id }) -join ',') '2' 'SSMS 22 process, case-insensitive'
Assert-Eq ((Select-SsmsProcesses -Folder 'C:\Program Files (x86)\Microsoft SQL Server Management Studio 20' -Procs $procs | ForEach-Object { $_.Id }) -join ',') '1' 'SSMS 20 process'
Assert-Eq ((Select-SsmsInstallerProcesses -InstallerDir 'C:\Program Files (x86)\Microsoft Visual Studio\Installer' -Procs $procs | ForEach-Object { $_.Id }) -join ',') '3,4' 'installer processes include vs_SSMS.exe'

# --- Problem lines -------------------------------------------------------------
$out = @('Preparing: help1.html', 'Package Microsoft.SqlServer.Foo is not applicable', 'Telemetry Errors: 0', 'Error 0x80070643: Fatal error during installation')
Assert-Eq ((Select-SsmsProblemLines -Lines $out) -join '|') 'Error 0x80070643: Fatal error during installation' 'only the error line'
Assert-Eq @(Select-SsmsProblemLines -Lines @('a', 'b')).Count 2 'no problems -> tail'

# --- Outcome -------------------------------------------------------------------
function Item { param([string]$K, [string]$Ver, [int]$Major, [bool]$Present = $true, [string]$R = '', [bool]$Reboot = $false) [pscustomobject]@{ Kind = $K; Version = (V $Ver); Fixed = (Get-SsmsFixedVersion -Major $Major); Present = $Present; Result = $R; RebootRequired = $Reboot } }
Assert-Eq (Get-SsmsOutcome -Items @()).Exit 0 'nothing installed -> 0'
Assert-Eq (Get-SsmsOutcome -Items @((Item 'Instance' '22.12.1' 22))).Exit 0 'csprlt-116 after update -> 0'
Assert-Eq (Get-SsmsOutcome -Items @((Item 'Instance' '22.1.0' 22 $true 'InUse'))).Exit 2 'csprlt-116 deferred -> 2'
Assert-Eq (Get-SsmsOutcome -Items @((Item 'Instance' '22.1.0' 22 $true 'Failed'))).Exit 1 'csprlt-116 update failed -> 1'
Assert-Eq (Get-SsmsOutcome -Items @((Item 'Legacy' '20.2.37.0' 20 $true 'NeedsReplace'))).Exit 2 'csprxps-03 without -ReplaceLegacy -> 2'
Assert-Eq (Get-SsmsOutcome -Items @((Item 'Legacy' '20.2.37.0' 20 $false), (Item 'Instance' '22.12.1' 22))).Exit 0 'csprxps-03 replaced -> 0'
Assert-Eq (Get-SsmsOutcome -Items @((Item 'Legacy' '20.2.37.0' 20 $false 'Reboot'), (Item 'Instance' '22.12.1' 22))).Exit 3010 'replaced, reboot -> 3010'
Assert-Eq (Get-SsmsOutcome -Items @((Item 'Legacy' '20.2.37.0' 20 $true 'Failed'), (Item 'Instance' '22.12.1' 22))).Exit 1 'SSMS 22 in, SSMS 20 uninstall failed -> 1'
Assert-Eq (Get-SsmsOutcome -Items @((Item 'Legacy' '20.2.37.0' 20 $false 'Failed'))).Exit 0 'failure code but copy gone -> not a failure'
Assert-Eq (Get-SsmsOutcome -Items @((Item 'Orphan' '20.2.37.0' 20))).Exit 2 'leftover Ssms.exe -> 2'

# --- Relaunch ------------------------------------------------------------------
Assert-Eq ((Get-RelaunchArguments -ScriptPath 'C:\s.ps1' -ReplaceLegacy $true -ForceClose $false -DryRun $true) -join ' ') '-NoProfile -ExecutionPolicy Bypass -File C:\s.ps1 -ReplaceLegacy -DryRun' 'relaunch passes switches'

Write-Host ''
if ($failed -gt 0) { Write-Host ('' + $failed + ' FAILED'); exit 1 }
Write-Host 'All tests passed.'
exit 0
