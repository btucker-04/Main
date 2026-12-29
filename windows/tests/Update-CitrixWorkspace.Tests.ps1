# Unit tests for Update-CitrixWorkspace.ps1 decision helpers.
# Run: pwsh -NoProfile -File windows/tests/Update-CitrixWorkspace.Tests.ps1
#
# CWA 2409 through 2507.1 LTSR CU2 need the x86 .NET Desktop Runtime 8.x;
# 2607 LTSR needs 10.0.9+. .NET 8 may only go once CWA is on a .NET 10 build
# and no other app still binds to an 8.x shared framework.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$scriptPath = Join-Path (Split-Path -Parent $here) 'Update-CitrixWorkspace.ps1'
$env:CITRIX_WORKSPACE_DOTSOURCE = '1'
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

# --- ARP selection -----------------------------------------------------------
$arp = @(
    [pscustomobject]@{ DisplayName = 'Citrix Workspace(DV)'; DisplayVersion = '25.7.1.10' },
    [pscustomobject]@{ DisplayName = 'Citrix Workspace Inside'; DisplayVersion = '25.7.1.10' },
    [pscustomobject]@{ DisplayName = 'Citrix Workspace 2507'; DisplayVersion = '25.7.1.10' },
    [pscustomobject]@{ DisplayName = 'Microsoft Edge'; DisplayVersion = '141.0.1' }
)
$sel = Select-CwaArpEntry -Entries $arp
Assert-Eq $sel.DisplayName 'Citrix Workspace 2507' 'main CWA entry picked over component entries'
Assert-Eq $sel.Version '25.7.1.10' 'CWA version parsed'
Assert-Eq (Select-CwaArpEntry -Entries @($arp[0], $arp[3])) '' 'no main entry -> not installed'
$two = @(
    [pscustomobject]@{ DisplayName = 'Citrix Workspace 2409'; DisplayVersion = '24.9.10.28' },
    [pscustomobject]@{ DisplayName = 'Citrix Workspace 2607'; DisplayVersion = '26.7.0.50' }
)
Assert-Eq (Select-CwaArpEntry -Entries $two).Version '26.7.0.50' 'newest of two registrations wins'

# --- architecture ------------------------------------------------------------
Assert-Eq (ConvertTo-OsArch -ProcessorArchitecture 'AMD64' -ProcessorArchitectureW6432 '') 'x64' 'x64 OS'
Assert-Eq (ConvertTo-OsArch -ProcessorArchitecture 'x86' -ProcessorArchitectureW6432 'AMD64') 'x64' '32-bit EC agent on x64 OS'
Assert-Eq (ConvertTo-OsArch -ProcessorArchitecture 'ARM64' -ProcessorArchitectureW6432 '') 'arm64' 'ARM64 OS'
Assert-Eq (ConvertTo-OsArch -ProcessorArchitecture 'x86' -ProcessorArchitectureW6432 '') 'x86' '32-bit OS'

Assert-Eq (Get-CwaInstalledArch -IsWow $true -InstallLocation '' -OsArch 'x64') 'x86' 'WOW6432Node entry is 32-bit CWA'
Assert-Eq (Get-CwaInstalledArch -IsWow $false -InstallLocation '' -OsArch 'x64') 'x64' 'native entry is 64-bit CWA'
Assert-Eq (Get-CwaInstalledArch -IsWow $true -InstallLocation 'C:\Program Files\Citrix\ICA Client\' -OsArch 'x64') 'x64' 'Program Files folder wins over a WOW entry'
Assert-Eq (Get-CwaInstalledArch -IsWow $false -InstallLocation 'C:\Program Files (x86)\Citrix\ICA Client\' -OsArch 'x64') 'x86' 'Program Files (x86) folder is 32-bit'
Assert-Eq (Get-CwaInstalledArch -IsWow $false -InstallLocation '' -OsArch 'arm64') 'arm64' 'native entry on ARM is ARM64 CWA'
Assert-Eq (Get-CwaInstalledArch -IsWow $false -InstallLocation '' -OsArch 'x86') 'x86' '32-bit OS is always 32-bit CWA'
$wowArp = @([pscustomobject]@{ DisplayName = 'Citrix Workspace 2507'; DisplayVersion = '25.7.1.10'; IsWow = $true; InstallLocation = 'C:\Program Files (x86)\Citrix\ICA Client\' })
Assert-Eq (Select-CwaArpEntry -Entries $wowArp).IsWow 'True' 'ARP view carried through'
Assert-Eq (Select-CwaArpEntry -Entries $wowArp).InstallLocation 'C:\Program Files (x86)\Citrix\ICA Client\' 'InstallLocation carried through'

Assert-Eq (Get-InstallerArch -Name 'CitrixWorkspaceApp.exe' -PeMachine 0x14c) 'x86' 'plain name, x86 PE -> 32-bit'
Assert-Eq (Get-InstallerArch -Name 'CitrixWorkspaceApp.exe' -PeMachine 0) 'x86' 'plain name, unreadable PE -> 32-bit'
Assert-Eq (Get-InstallerArch -Name 'CitrixWorkspaceAppx64.exe' -PeMachine 0x14c) 'x64' 'x64 in name wins over an x86 bootstrapper'
Assert-Eq (Get-InstallerArch -Name 'CitrixWorkspaceApp_amd64.exe' -PeMachine 0) 'x64' 'amd64 in name'
Assert-Eq (Get-InstallerArch -Name 'CitrixWorkspaceApp64bit.exe' -PeMachine 0) 'x64' '64bit in name'
Assert-Eq (Get-InstallerArch -Name 'CitrixWorkspaceAppARM64.exe' -PeMachine 0x8664) 'arm64' 'ARM64 in name'
Assert-Eq (Get-InstallerArch -Name 'CitrixWorkspaceApp.exe' -PeMachine 0x8664) 'x64' 'x64 PE header'
Assert-Eq (Get-InstallerArch -Name 'CitrixWorkspaceApp.exe' -PeMachine 0xAA64) 'arm64' 'ARM64 PE header'

$both = @('x64', 'x86')
$r = Resolve-TargetArch -OsArch 'x64' -InstalledArch 'x86' -MigrateTo64Bit $false -Available $both
Assert-Eq $r.Arch 'x86' '32-bit CWA stays 32-bit by default'
Assert-Eq $r.Error '' '32-bit installer staged'
$r = Resolve-TargetArch -OsArch 'x64' -InstalledArch 'x86' -MigrateTo64Bit $true -Available $both
Assert-Eq $r.Arch 'x64' '-MigrateTo64Bit moves 32-bit CWA to x64'
$r = Resolve-TargetArch -OsArch 'x64' -InstalledArch 'x64' -MigrateTo64Bit $false -Available $both
Assert-Eq $r.Arch 'x64' '64-bit CWA stays 64-bit'
$r = Resolve-TargetArch -OsArch 'x64' -InstalledArch 'x64' -MigrateTo64Bit $false -Available @('x86')
Assert-Eq $r.Arch 'x64' 'never downgrade 64-bit to 32-bit'
Assert-Eq ($r.Error -ne '') 'True' 'missing x64 installer is an error'
$r = Resolve-TargetArch -OsArch 'x64' -InstalledArch '' -MigrateTo64Bit $false -Available $both
Assert-Eq $r.Arch 'x64' 'fresh install on x64 uses x64'
$r = Resolve-TargetArch -OsArch 'x64' -InstalledArch '' -MigrateTo64Bit $false -Available @('x86')
Assert-Eq $r.Arch 'x86' 'fresh install falls back to 32-bit when only that is staged'
Assert-Eq $r.Error '' 'fallback is not an error'
$r = Resolve-TargetArch -OsArch 'x64' -InstalledArch 'x86' -MigrateTo64Bit $false -Available @('x64')
Assert-Eq $r.Arch 'x86' 'only x64 staged: still wants 32-bit without -MigrateTo64Bit'
Assert-Eq ($r.Error -like '*-MigrateTo64Bit*') 'True' 'error suggests -MigrateTo64Bit'
$r = Resolve-TargetArch -OsArch 'x86' -InstalledArch 'x86' -MigrateTo64Bit $true -Available $both
Assert-Eq $r.Arch 'x86' '32-bit Windows ignores -MigrateTo64Bit'
$r = Resolve-TargetArch -OsArch 'x86' -InstalledArch '' -MigrateTo64Bit $false -Available $both
Assert-Eq $r.Arch 'x86' 'fresh install on 32-bit Windows'
$r = Resolve-TargetArch -OsArch 'arm64' -InstalledArch 'x86' -MigrateTo64Bit $true -Available @('arm64', 'x86', 'x64')
Assert-Eq $r.Arch 'arm64' 'ARM device migrates to ARM64'
$r = Resolve-TargetArch -OsArch 'arm64' -InstalledArch '' -MigrateTo64Bit $false -Available $both
Assert-Eq $r.Arch 'x86' 'ARM fresh install without ARM64 staged uses 32-bit (emulated)'

Assert-Eq (Test-SameVersionArchSwitch -InstalledArch 'x86' -InstalledVersion ([version]'26.7.0.50') -TargetArch 'x64' -InstallerVersion ([version]'26.7.0.50')) 'True' 'same-version 32 -> 64 needs an uninstall'
Assert-Eq (Test-SameVersionArchSwitch -InstalledArch 'x86' -InstalledVersion ([version]'25.7.1.10') -TargetArch 'x64' -InstallerVersion ([version]'26.7.0.50')) 'False' 'upgrade + arch change is allowed'
Assert-Eq (Test-SameVersionArchSwitch -InstalledArch 'x64' -InstalledVersion ([version]'26.7.0.50') -TargetArch 'x64' -InstallerVersion ([version]'26.7.0.50')) 'False' 'same arch'

$staged = @(
    [pscustomobject]@{ FullName = 'C:\a\CitrixWorkspaceApp.exe'; Version = [version]'26.7.0.50'; Arch = 'x86' },
    [pscustomobject]@{ FullName = 'C:\a\CitrixWorkspaceAppx64.exe'; Version = [version]'26.7.0.50'; Arch = 'x64' }
)
Assert-Eq (Select-StagedInstaller -Files @($staged | Where-Object { $_.Arch -eq 'x64' })).FullName 'C:\a\CitrixWorkspaceAppx64.exe' 'pick by arch'

# --- .NET 10 confirmation ----------------------------------------------------
Assert-Eq (Test-CwaUsesDotNet10 -Version ([version]'26.7.0.50')) 'True' '2607 is on .NET 10'
Assert-Eq (Test-CwaUsesDotNet10 -Version ([version]'27.1.0.1')) 'True' 'later CWA is on .NET 10'
Assert-Eq (Test-CwaUsesDotNet10 -Version ([version]'25.7.1.10')) 'False' '2507.1 not confirmed'
Assert-Eq (Test-CwaUsesDotNet10 -Version ([version]'24.9.10.28')) 'False' '2409 uses .NET 8'
Assert-Eq (Test-CwaUsesDotNet10 -Version $null) 'False' 'unknown version not confirmed'

# --- staged installer pick ---------------------------------------------------
$files = @(
    [pscustomobject]@{ FullName = 'C:\a\CitrixWorkspaceApp_old.exe'; Version = [version]'25.7.1.10' },
    [pscustomobject]@{ FullName = 'C:\a\CitrixWorkspaceApp.exe'; Version = [version]'26.7.0.50' },
    [pscustomobject]@{ FullName = 'C:\a\CitrixWorkspaceApp_noversion.exe'; Version = $null }
)
Assert-Eq (Select-StagedInstaller -Files $files).FullName 'C:\a\CitrixWorkspaceApp.exe' 'newest staged installer wins'
Assert-Eq (Select-StagedInstaller -Files @()) '' 'no staged installer'

# --- install arguments -------------------------------------------------------
Assert-Eq ((Get-CwaInstallArguments -AutoUpdate $false -SkipThirdPartyVCCheck $false -ForceInstall $false) -join ' ') '/silent AutoUpdateCheck=disabled EnableCEIP=False' 'default arguments'
Assert-Eq ((Get-CwaInstallArguments -AutoUpdate $true -SkipThirdPartyVCCheck $true -ForceInstall $true) -join ' ') '/silent /forceinstall /SkipThirdPartyVCCheck AutoUpdateCheck=auto AutoUpdateStream=LTSR EnableCEIP=False' 'all options'

# --- installer outcome -------------------------------------------------------
Assert-Eq (Get-InstallOutcome -ExitCode 0) 'OK' 'exit 0'
Assert-Eq (Get-InstallOutcome -ExitCode 3010) 'REBOOT' 'exit 3010'
Assert-Eq (Get-InstallOutcome -ExitCode 1641) 'REBOOT' 'exit 1641'
Assert-Eq (Get-InstallOutcome -ExitCode 1603) 'FAIL' 'exit 1603'
Assert-Eq (Get-InstallOutcome -ExitCode -1) 'FAIL' 'timeout'
Assert-Eq (Get-InstallOutcome -ExitCode $null) 'UNKNOWN' 'CSLT-057: blank exit code is not read as 0'
Assert-Eq (Get-InstallOutcome -ExitCode '') 'UNKNOWN' 'empty exit code'

# --- CSLT-057 (2026-10-14): 2603 -> 2607 (x64), .NET 8 x86 only, Dell x64 apps --
Assert-Eq (Get-CwaInstalledArch -DisplayName 'Citrix Workspace 2607 (x64)' -IsWow $true -InstallLocation '' -OsArch 'x64') 'x64' '(x64) in the name wins'
Assert-Eq (Get-CwaInstalledArch -DisplayName 'Citrix Workspace 2607 (ARM64)' -IsWow $false -InstallLocation '' -OsArch 'arm64') 'arm64' '(ARM64) in the name'
Assert-Eq (Get-CwaInstalledArch -DisplayName 'Citrix Workspace 2603' -IsWow $true -InstallLocation '' -OsArch 'x64') 'x86' 'no suffix + WOW entry is 32-bit'
Assert-Eq (Get-InstallerArch -Name 'CitrixWorkspaceFullInstaller_x64.exe' -PeMachine 0x14c) 'x64' 'Citrix full installer x64 file name'
Assert-Eq (ConvertTo-PeArch -Machine 0x14c) 'x86' 'PE x86'
Assert-Eq (ConvertTo-PeArch -Machine 0x8664) 'x64' 'PE x64'
Assert-Eq (ConvertTo-PeArch -Machine 0xAA64) 'arm64' 'PE arm64'
Assert-Eq (ConvertTo-PeArch -Machine 0) '' 'PE unknown'
$cslt057 = @(
    [pscustomobject]@{ Framework = 'Microsoft.NETCore.App'; Version = '8.0.31'; Arch = 'x86' },
    [pscustomobject]@{ Framework = 'Microsoft.WindowsDesktop.App'; Version = '8.0.31'; Arch = 'x86' }
)
Assert-Eq (Test-Net8AppUsesInstalled -Framework 'Microsoft.NETCore.App' -Arch 'x64' -Installed $cslt057) 'False' 'Dell x64 app cannot use x86 .NET 8 -> not a blocker'
Assert-Eq (Test-Net8AppUsesInstalled -Framework 'Microsoft.NETCore.App' -Arch 'x86' -Installed $cslt057) 'True' 'x86 app uses x86 .NET 8'
Assert-Eq (Test-Net8AppUsesInstalled -Framework 'Microsoft.NETCore.App' -Arch '' -Installed $cslt057) 'True' 'no apphost: any architecture counts'
Assert-Eq (Test-Net8AppUsesInstalled -Framework 'Microsoft.AspNetCore.App' -Arch 'x86' -Installed $cslt057) 'False' 'framework not installed'
Assert-Eq (Test-Net8AppUsesInstalled -Framework 'Microsoft.NETCore.App' -Arch 'x64' -Installed @()) 'False' 'no .NET 8 at all'
Assert-Eq (Format-DotNet8Folders -Folders $cslt057) 'Microsoft.NETCore.App 8.0.31 (x86); Microsoft.WindowsDesktop.App 8.0.31 (x86)' 'inventory line'
Assert-Eq (Format-DotNet8Folders -Folders @()) 'none' 'inventory none'

# --- runtimeconfig.json ------------------------------------------------------
$net8 = '{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.WindowsDesktop.App","version":"8.0.0"}}}'
$net8multi = '{"runtimeOptions":{"tfm":"net8.0","frameworks":[{"name":"Microsoft.NETCore.App","version":"8.0.0"},{"name":"Microsoft.AspNetCore.App","version":"8.0.0"}]}}'
$net8roll = '{"runtimeOptions":{"tfm":"net8.0","rollForward":"LatestMajor","framework":{"name":"Microsoft.NETCore.App","version":"8.0.0"}}}'
$net8self = '{"runtimeOptions":{"tfm":"net8.0","includedFrameworks":[{"name":"Microsoft.NETCore.App","version":"8.0.11"}]}}'
$net10 = '{"runtimeOptions":{"tfm":"net10.0","framework":{"name":"Microsoft.WindowsDesktop.App","version":"10.0.0"}}}'
Assert-Eq (Get-RuntimeConfigNet8Need -Json $net8) 'Microsoft.WindowsDesktop.App 8.0.0' 'net8 desktop app needs 8'
Assert-Eq (Get-RuntimeConfigNet8Need -Json $net8multi) 'Microsoft.NETCore.App 8.0.0' 'net8 multi-framework app needs 8'
Assert-Eq (Get-RuntimeConfigNet8Need -Json $net8roll) '' 'rollForward LatestMajor runs on 10'
Assert-Eq (Get-RuntimeConfigNet8Need -Json $net8self) '' 'self-contained app does not need the shared runtime'
Assert-Eq (Get-RuntimeConfigNet8Need -Json $net10) '' 'net10 app'
Assert-Eq (Get-RuntimeConfigNet8Need -Json 'not json') '' 'unparseable file ignored'
Assert-Eq (Get-RuntimeConfigNet8Need -Json '{}') '' 'no runtimeOptions'

# --- Citrix installer cache (CSPC-049, 2026-12: CWA 2610 x64 installed) ------
# Verbatim: needs .NET 8: C:\Program Files (x86)\Citrix\Ctx-9593E7B1-ED9A-4524-8A40-9007BB644303\CWAInstaller.runtimeconfig.json  [Microsoft.NETCore.App 8.0.0, x86]
Assert-Eq (Test-CitrixInstallerCacheConfig -RelativePath '\Citrix\Ctx-9593E7B1-ED9A-4524-8A40-9007BB644303\CWAInstaller.runtimeconfig.json') 'True' 'CSPC-049: Ctx-<GUID> installer cache is not a blocker'
Assert-Eq (Test-CitrixInstallerCacheConfig -RelativePath '\Citrix\Ctx-34FC58C7-AA98-4263-B214-741E3E7901DF\CWAInstaller.runtimeconfig.json') 'True' 'CSPC-050: Ctx-<GUID> installer cache'
Assert-Eq (Test-CitrixInstallerCacheConfig -RelativePath '\Citrix\Citrix Workspace 2511\CWAInstaller.runtimeconfig.json') 'True' 'Citrix Workspace 2511 installer cache'
Assert-Eq (Test-CitrixInstallerCacheConfig -RelativePath '\Citrix\Citrix Workspace 26.3.20.31\CWAInstaller.runtimeconfig.json') 'True' 'Citrix Workspace 26.3.20.31 installer cache'
Assert-Eq (Test-CitrixInstallerCacheConfig -RelativePath '\Citrix\ICA Client\CWAInstaller.runtimeconfig.json') 'False' 'ICA Client is not an installer cache'
Assert-Eq (Test-CitrixInstallerCacheConfig -RelativePath '\Citrix\ICA Client\SelfServicePlugin\SelfService.runtimeconfig.json') 'False' 'ICA Client app still counts'
Assert-Eq (Test-CitrixInstallerCacheConfig -RelativePath '\Citrix\Ctx-9593E7B1-ED9A-4524-8A40-9007BB644303\Other.runtimeconfig.json') 'False' 'only CWAInstaller.runtimeconfig.json in a cache folder'
Assert-Eq (Test-CitrixInstallerCacheConfig -RelativePath '\Citrix\Ctx-9593E7B1-ED9A-4524-8A40-9007BB644303\sub\CWAInstaller.runtimeconfig.json') 'False' 'only directly in the cache folder'
Assert-Eq (Test-CitrixInstallerCacheConfig -RelativePath '\Citrix\Ctx-notaguid\CWAInstaller.runtimeconfig.json') 'False' 'Ctx- without a GUID'
Assert-Eq (Test-CitrixInstallerCacheConfig -RelativePath '\Citrix\Citrix Workspace Inside\CWAInstaller.runtimeconfig.json') 'False' 'Citrix Workspace without a version'
Assert-Eq (Test-CitrixInstallerCacheConfig -RelativePath '\Vendor\CWAInstaller.runtimeconfig.json') 'False' 'CWAInstaller outside Citrix still counts'
Assert-Eq (Test-CitrixInstallerCacheConfig -RelativePath '\Vendor\Citrix\Citrix Workspace 2511\CWAInstaller.runtimeconfig.json') 'False' 'Citrix folder not directly under Program Files'

# Find-Net8Apps on a fixture Program Files tree.
$fx = Join-Path ([IO.Path]::GetTempPath()) ('cwa-net8-' + [guid]::NewGuid().ToString('N'))
$pf = Join-Path $fx 'Program Files'
$pf86 = Join-Path $fx 'Program Files (x86)'
$cfg8 = '{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.NETCore.App","version":"8.0.0"}}}'
$fixtureFiles = @(
    (Join-Path $pf86 'Citrix/Ctx-9593E7B1-ED9A-4524-8A40-9007BB644303/CWAInstaller.runtimeconfig.json'),
    (Join-Path $pf86 'Citrix/Citrix Workspace 2511/CWAInstaller.runtimeconfig.json'),
    (Join-Path $pf86 'Citrix/ICA Client/SelfServicePlugin/SelfService.runtimeconfig.json'),
    (Join-Path $pf 'Vendor/CWAInstaller.runtimeconfig.json')
)
$mappedC = $false
$oldPf = $env:ProgramFiles; $oldPf86 = [Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
try {
    foreach ($f in $fixtureFiles) {
        New-Item -ItemType Directory -Path (Split-Path -Parent $f) -Force | Out-Null
        Set-Content -LiteralPath $f -Value $cfg8
    }
    # Off Windows, C:\Users needs a C: drive; map it to the empty fixture root.
    New-Item -ItemType Directory -Path (Join-Path $fx 'drive') -Force | Out-Null
    if (-not (Get-PSDrive -Name C -ErrorAction SilentlyContinue)) { New-PSDrive -Name C -PSProvider FileSystem -Root (Join-Path $fx 'drive') -Scope Global | Out-Null; $mappedC = $true }
    $env:ProgramFiles = $pf
    [Environment]::SetEnvironmentVariable('ProgramFiles(x86)', $pf86)
    $found = @(Find-Net8Apps)
    $nb = @{}
    foreach ($a in $found) { $nb[(($a.Path -replace '\\', '/').Substring($fx.Length))] = $a.NonBlocker }
    Assert-Eq $found.Count 4 'fixture: every net8 runtimeconfig found'
    Assert-Eq $nb['/Program Files (x86)/Citrix/Ctx-9593E7B1-ED9A-4524-8A40-9007BB644303/CWAInstaller.runtimeconfig.json'] 'Citrix installer cache' 'fixture: Ctx-<GUID> skipped'
    Assert-Eq $nb['/Program Files (x86)/Citrix/Citrix Workspace 2511/CWAInstaller.runtimeconfig.json'] 'Citrix installer cache' 'fixture: Citrix Workspace 2511 skipped'
    Assert-Eq $nb['/Program Files (x86)/Citrix/ICA Client/SelfServicePlugin/SelfService.runtimeconfig.json'] '' 'fixture: ICA Client file still blocks'
    Assert-Eq $nb['/Program Files/Vendor/CWAInstaller.runtimeconfig.json'] '' 'fixture: CWAInstaller outside the cache folders still blocks'
} finally {
    $env:ProgramFiles = $oldPf
    [Environment]::SetEnvironmentVariable('ProgramFiles(x86)', $oldPf86)
    if ($mappedC) { Remove-PSDrive -Name C -Scope Global }
    Remove-Item -LiteralPath $fx -Recurse -Force -ErrorAction SilentlyContinue
}

# --- .NET 8 blockers ---------------------------------------------------------
$b = @(Get-DotNet8Blockers -CwaVersion ([version]'26.7.0.50') -CwaInstalled $true -HasDotNet10Desktop $true -Net8Apps @())
Assert-Eq $b.Count 0 'CWA 2607 + .NET 10 + no apps -> ready'
$b = @(Get-DotNet8Blockers -CwaVersion ([version]'24.9.10.28') -CwaInstalled $true -HasDotNet10Desktop $true -Net8Apps @())
Assert-Eq $b.Count 1 'CWA 2409 blocks removal'
$b = @(Get-DotNet8Blockers -CwaVersion ([version]'26.7.0.50') -CwaInstalled $true -HasDotNet10Desktop $false -Net8Apps @())
Assert-Eq $b.Count 1 'CWA 2607 without .NET 10 x86 blocks removal'
$b = @(Get-DotNet8Blockers -CwaVersion $null -CwaInstalled $false -HasDotNet10Desktop $false -Net8Apps @('C:\Program Files\App\App.runtimeconfig.json'))
Assert-Eq $b.Count 1 'no CWA, but a net8 app blocks removal'
$b = @(Get-DotNet8Blockers -CwaVersion $null -CwaInstalled $false -HasDotNet10Desktop $false -Net8Apps @())
Assert-Eq $b.Count 0 'no CWA and no net8 apps -> ready'

# --- exit code ---------------------------------------------------------------
Assert-Eq (Get-FinalExitCode -Failed $true -NeedsHuman $true -Reboot $true) 1 'failure wins'
Assert-Eq (Get-FinalExitCode -Failed $false -NeedsHuman $true -Reboot $true) 2 'needs human over reboot'
Assert-Eq (Get-FinalExitCode -Failed $false -NeedsHuman $false -Reboot $true) 3010 'reboot'
Assert-Eq (Get-FinalExitCode -Failed $false -NeedsHuman $false -Reboot $false) 0 'clean'

# --- 64-bit relaunch ---------------------------------------------------------
Assert-Eq (Test-Needs64BitRelaunch -Is64BitOS $true -Is64BitProcess $false) 'True' '32-bit EC agent on 64-bit OS relaunches'
Assert-Eq (Test-Needs64BitRelaunch -Is64BitOS $true -Is64BitProcess $true) 'False' 'already 64-bit'
$bound = @{ RemoveDotNet8 = [switch]$true; DryRun = [switch]$false; InstallerPath = 'C:\stage\CitrixWorkspaceApp.exe' }
Assert-Eq ((Get-RelaunchArguments -ScriptPath 'C:\s.ps1' -Bound $bound) -join ' ') '-NoProfile -ExecutionPolicy Bypass -File C:\s.ps1 -InstallerPath C:\stage\CitrixWorkspaceApp.exe -RemoveDotNet8' 'relaunch keeps set switches and values'

# --- PE header ---------------------------------------------------------------
$tmp = [System.IO.Path]::GetTempFileName()
try {
    $bytes = New-Object byte[] 0x90
    $bytes[0] = 0x4D; $bytes[1] = 0x5A
    [BitConverter]::GetBytes([int]0x80).CopyTo($bytes, 0x3C)
    $bytes[0x80] = 0x50; $bytes[0x81] = 0x45
    [BitConverter]::GetBytes([uint16]0x8664).CopyTo($bytes, 0x84)
    [System.IO.File]::WriteAllBytes($tmp, $bytes)
    Assert-Eq (Get-PeMachine -Path $tmp) 0x8664 'PE machine read from header'
    [System.IO.File]::WriteAllBytes($tmp, [byte[]](0x4D, 0x5A, 0x00))
    Assert-Eq (Get-PeMachine -Path $tmp) 0 'truncated file -> 0'
} finally { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }

# --- Install log error lines (CSPRLT-94, exit 101603) -------------------------
$msiLog = @'
MSI (s) (A4:B8) [11:12:30:101]: Product: Citrix Workspace(USB) -- Error 1722. There is a problem with this Windows Installer package.
Action ended 11:12:30: InstallFinalize. Return value 3.
Action ended 11:12:30: InstallFinalize. Return value 3.
MSI (s) (A4:B8) [11:12:31:000]: Product: Citrix Workspace(USB) -- Installation operation failed.
Action ended 11:12:20: CostFinalize. Return value 1.
Property(S): ProductVersion = 26.7.0.269
'@
$el = @(Get-InstallLogErrorLines -Text $msiLog -Max 5)
Assert-Eq $el.Count '3' 'error lines found, duplicates dropped'
Assert-Eq ($el[0] -match 'Error 1722') 'True' 'MSI error number kept'
Assert-Eq (@($el | Where-Object { $_ -match 'Return value 1' }).Count) '0' 'success actions ignored'
Assert-Eq (@(Get-InstallLogErrorLines -Text $msiLog -Max 1).Count) '1' 'max respected'
Assert-Eq (@(Get-InstallLogErrorLines -Text '' -Max 5).Count) '0' 'empty log'
# CWAInstaller-*.log format (2311+), verbatim from Citrix CTX695461.
$cwaLog = @'
CInstallationManager::InstallComponent(1088) - Component Install Status: ID = ReceiverInside, InstallMode = Install, InstallResult = 1603, InstallSuccess = False, InstallRebootRequired = False, InstallSuppressed = False
CInstallationManager::InstallComponent(1088) - Component Install Status: ID = WebHelper, InstallMode = Install, InstallResult = 0, InstallSuccess = True, InstallRebootRequired = False, InstallSuppressed = False
CWAInstallerHelper::CWA_InstallerHelper::WriteLogs(29) - ExitInstance : Exiting Application with error Code : 40034
CWAInstallerHelper::CWA_InstallerHelper::WriteLogs(29) - ExitInstance : Exiting Application with error Code : 0
'@
$cl = @(Get-InstallLogErrorLines -Text $cwaLog -Max 5)
Assert-Eq $cl.Count '2' 'CWAInstaller: failed component and exit code kept, successes dropped'
Assert-Eq ($cl[0] -match 'ID = ReceiverInside') 'True' 'CWAInstaller: failing component named'

# --- Exit code meaning (CSPRLT-94 2026-10-26: exit 101603, no log folder) ----
Assert-Eq (Get-CwaExitCodeMeaning -ExitCode 101603) 'not in Citrix''s exit-code table; likely MSI error 1603 from a component install (fatal error during installation)' 'CSPRLT-94: 101603 explained'
Assert-Eq (Get-CwaExitCodeMeaning -ExitCode 40034) 'CWA 40034: a component MSI install failed' 'Citrix table code'
Assert-Eq (Get-CwaExitCodeMeaning -ExitCode 1618) 'MSI 1618: another installation is already in progress' 'plain MSI code'
Assert-Eq (Get-CwaExitCodeMeaning -ExitCode 101234) 'not in Citrix''s exit-code table; likely MSI error 1234 from a component install' 'unknown inner MSI code'
Assert-Eq (Get-CwaExitCodeMeaning -ExitCode 12345) '' 'unknown code -> empty'
Assert-Eq (Get-CwaExitCodeMeaning -ExitCode $null) '' 'no code -> empty'

# --- Log roots ----------------------------------------------------------------
$roots = @(Get-CwaLogRoots -ProgramFilesX86 'C:\Program Files (x86)' -ProgramW6432 'C:\Program Files' -ProgramFiles 'C:\Program Files' -Temp 'C:\WINDOWS\TEMP\' -WinDir 'C:\WINDOWS')
Assert-Eq ($roots -contains 'C:\WINDOWS\SystemTemp') 'True' 'Windows 11 SYSTEM temp searched'
Assert-Eq ($roots -contains 'C:\WINDOWS\System32\config\systemprofile\AppData\Local\Temp') 'True' 'SYSTEM profile temp searched'
Assert-Eq ($roots -contains 'C:\Program Files\Citrix\Logs') 'True' '64-bit Citrix logs searched'
Assert-Eq (@($roots | Where-Object { $_ -eq 'C:\Program Files\Citrix\Logs' }).Count) '1' 'duplicate roots dropped'
Assert-Eq (@($roots | Where-Object { $_ -like 'C:\WINDOWS\TEMP*' }).Count) '1' 'trailing backslash duplicate dropped'
$roots32 = @(Get-CwaLogRoots -ProgramFilesX86 'C:\Program Files (x86)' -ProgramW6432 'C:\Program Files' -ProgramFiles 'C:\Program Files (x86)' -Temp '' -WinDir 'C:\WINDOWS')
Assert-Eq ($roots32 -contains 'C:\Program Files\Citrix\Logs') 'True' '32-bit process still searches native Program Files'

# --- MsiInstaller events -------------------------------------------------------
$msiEvents = @(
    'Product: Citrix Workspace Inside -- Installation completed successfully.',
    'Windows Installer installed the product. Product Name: Citrix Workspace Inside. Product Version: 26.3.20.4. Product Language: 1033. Manufacturer: Citrix Systems, Inc.. Installation success or error status: 0.',
    "Product: Citrix Workspace(SSON) -- Error 1722. There is a problem with this Windows Installer package.`r`nAction CtxSsonRemoveProvider",
    'Product: Citrix Workspace(SSON) -- Installation operation failed.',
    'Windows Installer installed the product. Product Name: Citrix Workspace(SSON). Product Version: 26.3.20.4. Product Language: 1033. Manufacturer: Citrix Systems, Inc.. Installation success or error status: 1603.',
    'Product: Citrix Workspace(SSON) -- Installation operation failed.',
    $null
)
$mf = @(Select-MsiFailureMessages -Messages $msiEvents -Max 10)
Assert-Eq $mf.Count '3' 'failures kept, successes and duplicates dropped'
Assert-Eq ($mf[0] -match 'Error 1722\. There is a problem with this Windows Installer package\. Action') 'True' 'multi-line message flattened'
Assert-Eq ($mf[2] -match 'error status: 1603') 'True' 'non-zero status kept'
Assert-Eq (@(Select-MsiFailureMessages -Messages $msiEvents -Max 1).Count) '1' 'msi max respected'
Assert-Eq (@(Select-MsiFailureMessages -Messages @() -Max 5).Count) '0' 'no events'

# CSPRLT-94 2026-10-26: verbatim MsiInstaller events behind exit 101603.
$vcEvents = @(
    "Windows Installer installed the product. Product Name: Microsoft Visual C++ 2022 X86 Minimum Runtime - `r`n14.42.34433. Product Version: 14.42.34433. Product Language: 1033. Manufacturer: Microsoft Corporation. `r`nInstallation success or error status: 1603.",
    "Product: Microsoft Visual C++ 2022 X86 Minimum Runtime - 14.42.34433 -- Error 1714. The older version of `r`nMicrosoft Visual C++ 2022 X86 Minimum Runtime - 14.42.34433 cannot be removed.  Contact your technical `r`nsupport group.  System Error 1612."
)
$vcFails = @(Select-MsiFailureMessages -Messages $vcEvents -Max 10)
Assert-Eq $vcFails.Count '2' 'CSPRLT-94: both VC++ failure events kept'
Assert-Eq (Get-MsiFailureHint -Messages $vcFails) 'The installed Microsoft Visual C++ 2022 X86 Minimum Runtime - 14.42.34433 cannot be upgraded: Windows Installer''s cached copy of the old version is missing (MSI 1714 / 1612). Run Update-VCRedist.ps1 to clear it and install the latest runtime, then retry.' 'CSPRLT-94: VC++ 1714/1612 named'
Assert-Eq (Get-MsiFailureHint -Messages $msiEvents) '' 'other failures: no VC++ hint'

# --- CSMEPC-03: program names and key names are not wildcards ------------------
# [1] Current state / Windows architecture : x64, then:
#   Update-CitrixWorkspace.ps1 : Cannot retrieve the dynamic parameters for the cmdlet. The specified wildcard
#   character pattern is not valid: BeyondTrust Remote Support Jump Client [composecure.beyondtrustcloud.com-62729770]
. (Join-Path $here 'LiteralPathAudit.ps1')
$bracketName = 'BeyondTrust Remote Support Jump Client [composecure.beyondtrustcloud.com-62729770]'
$probe = [System.Management.Automation.Language.Parser]::ParseInput('Get-ItemProperty $k.PSPath; Get-ChildItem $r; Test-Path -Path $p; Get-ItemProperty -LiteralPath $k.PSPath; Test-Path ''C:\x''', [ref]$null, [ref]$null)
Assert-Eq (@(Get-WildcardPathCalls -Ast $probe).Count) '3' 'audit flags positional and named -Path built from data'
$tokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
Assert-Eq $parseErrors.Count 0 'script parses'
Assert-Eq ((Get-WildcardPathCalls -Ast $ast) -join ' | ') '' 'CSMEPC-03: every provider cmdlet on a derived path uses -LiteralPath'
Assert-Eq (@($tokens | Where-Object { $_.Text -match [char]34 }).Count) 0 'no literal double quote in the script'
$likeData = @($ast.FindAll({ param($n)
            $n -is [System.Management.Automation.Language.BinaryExpressionAst] -and ('' + $n.Operator) -match '(?i)like' -and
            $n.Right -isnot [System.Management.Automation.Language.StringConstantExpressionAst]
        }, $true) | ForEach-Object { $_.Extent.Text })
Assert-Eq ($likeData -join ' | ') '' '-like / -notlike patterns are only strings we wrote'

if ($IsWindows -or $env:OS -eq 'Windows_NT') {
    $testKey = 'Software\CitrixWorkspaceTests-' + [guid]::NewGuid().ToString('N')
    $sub = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($testKey + '\Uninstall\' + $bracketName)
    $sub.SetValue('DisplayName', $bracketName)
    $sub.SetValue('DisplayVersion', '25.3.0')
    $sub.Close()
    $sub = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($testKey + '\Uninstall\Citrix Workspace 2507')
    $sub.SetValue('DisplayName', 'Citrix Workspace 2507')
    $sub.SetValue('DisplayVersion', '25.7.1.10')
    $sub.Close()
    try {
        $entries = @(Get-ArpEntries -Roots @('HKCU:\' + $testKey + '\Uninstall'))
        Assert-Eq $entries.Count '2' 'CSMEPC-03: bracketed uninstall key is read, not treated as a wildcard'
        Assert-Eq (@($entries | Where-Object { $_.DisplayName -eq $bracketName }).Count) '1' 'CSMEPC-03: bracketed DisplayName returned as-is'
        Assert-Eq (Select-CwaArpEntry -Entries $entries).Version '25.7.1.10' 'CSMEPC-03: CWA still found beside the bracketed entry'
    } finally {
        [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($testKey)
    }
} else {
    Write-Host 'SKIP CSMEPC-03 registry test (Windows only)'
}

if ($failed -gt 0) { Write-Host "$failed test(s) failed"; exit 1 }
Write-Host 'All tests passed'
exit 0
