<#
.SYNOPSIS
    Remediation: SQL Server Management Studio (September 2026), Nessus plugin
    344797 (CVE-2026-65669). Fixed version 22.8.2 for every SSMS line.

.DESCRIPTION
    Tenable 2026-12-08, verbatim:
      csprxps-03  Path : C:\Program Files (x86)\Microsoft SQL Server Management Studio 20\Common7\IDE\
                  Version : 20.2.37.0   Fixed version : 22.8.2
      csprlt-116  Path : C:\Program Files\Microsoft SQL Server Management Studio 22\Release\Common7\IDE\
                  Version : 22.1.0      Fixed version : 22.8.2
    Microsoft's channels on 2026-12-08 (aka.ms/ssms/<n>/release/channel):
      SSMS.22.SSMS.Release 22.12.1 -> an update clears the plugin.
      SSMS.21.SSMS.Release 21.6.17 -> no fixed build on 21.
    SSMS 20 and older are the old Burn/MSI product (Microsoft SQL Server
    Management Studio - 20.2 in Add/Remove Programs) with no fixed build.
    SSMS 21 and 22 are Visual Studio Installer products, listed by vswhere.

      1. Inventory: vswhere -all -prerelease -products *, keeping SSMS
         instances (channel SSMS.*); the channel manifest gives the version
         each channel serves today. Legacy SSMS: Add/Remove Programs bundles
         named Microsoft SQL Server Management Studio - <n> (both registry
         views), plus SSMS <n> folders with Ssms.exe but no registration.
      2. Update the VS Installer itself with the channel's vs_SSMS.exe
         --update --quiet --wait (Microsoft-signed; a staged vs_SSMS*.exe
         beside the script or in C:\ is the fallback).
      3. Each SSMS 21/22 instance below its channel: setup.exe update
         --installPath <path> --quiet --norestart, as in
         Update-VisualStudio.ps1 (busy waits/retries, Ssms.exe running ->
         deferred unless -ForceClose).
      4. -ReplaceLegacy only: when SSMS 20-or-older or SSMS 21 is present,
         install SSMS 22 (vs_SSMS.exe --quiet --norestart --wait) unless an
         SSMS 22 at the fix already exists, verify it with vswhere, and only
         then uninstall the old one: the cached Burn bundle /uninstall
         /quiet /norestart for 20 and older, setup.exe uninstall for 21.
         Without the switch these hosts end with exit 2 and the reason.
      5. Verify: fresh vswhere and Add/Remove Programs, plus the Ssms.exe
         Tenable reads in each old folder.

    Child stdout/stderr go to VSUpdate-style per-run file
    SSMSUpdate_<timestamp>_installer-output.log, not the console. A failed
    exit (not 0, 3010, 1641), or exit 0 with nothing changed, prints its last
    20 error/warning lines and that path.

.PARAMETER ReplaceLegacy
    Install SSMS 22 and, once it is verified, uninstall SSMS 20-or-older and
    SSMS 21. Users get a new SSMS 22 shortcut; SSMS 20 settings are not
    migrated by this script.

.PARAMETER ForceClose
    Close a running Ssms.exe for the copy being updated or removed.
    WARNING: unsaved queries are lost.

.PARAMETER DryRun
    Report what is installed and what would be done; change nothing.

.NOTES
    Deploy via Endpoint Central (SYSTEM), bare switches only. The 32-bit EC
    agent is relaunched into 64-bit PowerShell. Needs aka.ms and
    download.visualstudio.microsoft.com.
    Log: C:\Logs\CompoSecure\SSMSUpdate_<timestamp>.log, child output in
    SSMSUpdate_<timestamp>_installer-output.log, installer dd_*.log files of a
    failed step in SSMSUpdate_<timestamp>_ddlogs\.
    Exit: 0 = every SSMS at 22.8.2 or later (or none installed);
          3010 = same, a reboot finishes it;
          2 = a copy is still below: SSMS 20/21 without -ReplaceLegacy, SSMS
              running, installer busy or still running, files left behind;
          1 = an install, update or uninstall failed.
    EC success codes 0,3010.
#>

[CmdletBinding()]
param(
    [switch]$ReplaceLegacy,
    [switch]$ForceClose,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$Q = [char]34
$FixedText = '22.8.2'
$NewMajor = 22
$NewChannelUri = 'https://aka.ms/ssms/22/release/channel'
$NewBootstrapperUrl = 'https://aka.ms/ssms/22/release/vs_SSMS.exe'
$InstallerUpdateTimeoutMinutes = 20
$InstanceTimeoutMinutes = 60
$InstallTimeoutMinutes = 60
$UninstallTimeoutMinutes = 30
$InstallerIdleWaitMinutes = 15
$BusyAttempts = 3

# Source: Microsoft Learn, Use command-line parameters to install Visual
# Studio (exit codes); SSMS 21+ uses the same installer.
$VsExitCodes = @{
    0           = @('Success', 'success')
    3010        = @('Reboot', 'success; a reboot is required')
    1641        = @('Reboot', 'success; a reboot was started')
    740         = @('Failed', 'elevation required')
    1001        = @('Busy', 'the Visual Studio Installer is already running')
    1003        = @('InUse', 'SSMS is in use')
    1602        = @('Failed', 'cancelled')
    1618        = @('Busy', 'another installation is running')
    5003        = @('Network', 'the bootstrapper could not download the installer')
    5004        = @('Failed', 'cancelled')
    5005        = @('Failed', 'command-line parse error')
    5007        = @('Failed', 'blocked: the computer does not meet the requirements (the dd_ log names the failed check)')
    8006        = @('InUse', 'SSMS processes are running')
    8010        = @('Failed', 'operating system not supported')
    -1073720687 = @('Network', 'connectivity failure (proxy / Zscaler / CDN blocked?)')
    -1073741510 = @('Failed', 'the installer was terminated')
}
$BurnExitCodes = @{
    0    = @('Success', 'success')
    3010 = @('Reboot', 'success; a reboot is required')
    1641 = @('Reboot', 'success; a reboot was started')
    1602 = @('Failed', 'cancelled')
    1603 = @('Failed', 'fatal error during uninstall (see the bundle log)')
    1605 = @('Success', 'not installed')
    1612 = @('Failed', 'the installation source is not available (cached package missing)')
    1618 = @('Busy', 'another installation is running')
}

function Test-Needs64BitRelaunch {
    param([bool]$Is64BitOS, [bool]$Is64BitProcess)
    return ($Is64BitOS -and -not $Is64BitProcess)
}

function Get-RelaunchArguments {
    param([string]$ScriptPath, [bool]$ReplaceLegacy, [bool]$ForceClose, [bool]$DryRun)
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ScriptPath)
    if ($ReplaceLegacy) { $a += '-ReplaceLegacy' }
    if ($ForceClose) { $a += '-ForceClose' }
    if ($DryRun) { $a += '-DryRun' }
    return $a
}

function ConvertTo-SsmsVersion {
    # '22.8.2', '20.2.37.0', '22.13.0 Preview 1.0' -> 4-part [version]; $null when unreadable.
    param([string]$Text)
    if ($Text -match '^\s*(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?') {
        $maj = $matches[1]; $min = $matches[2]
        $b = $(if ($matches[3]) { $matches[3] } else { '0' })
        $r = $(if ($matches[4]) { $matches[4] } else { '0' })
        return [version]($maj + '.' + $min + '.' + $b + '.' + $r)
    }
    return $null
}

function Get-SsmsFixedVersion {
    # Plugin 344797 names 22.8.2 for every line, including 20; a major past
    # 22 has no floor yet.
    param([int]$Major)
    if ($Major -le $NewMajor) { return (ConvertTo-SsmsVersion -Text $FixedText) }
    return $null
}

function Get-SsmsVerdict {
    param([version]$Version, [version]$Fixed, [bool]$Present = $true)
    if (-not $Present) { return 'Removed' }
    if (-not $Fixed) { return 'NoFloor' }
    if ($Version -and $Version -ge $Fixed) { return 'OK' }
    return 'Below'
}

function Test-SsmsInstanceRaw {
    param($Raw)
    return (('' + $Raw.channelId) -match '^(?i)SSMS\.' -or ('' + $Raw.productId) -match '(?i)\bSsms\b|\.Ssms$')
}

function ConvertTo-SsmsInstance {
    param($Raw)
    $build = ConvertTo-SsmsVersion -Text ('' + $Raw.installationVersion)
    $cat = $Raw.catalog
    $dispText = $(if ($cat -and $cat.productDisplayVersion) { '' + $cat.productDisplayVersion }
                  elseif ($cat -and $cat.productSemanticVersion) { ('' + $cat.productSemanticVersion).Split('+')[0] }
                  elseif (('' + $Raw.installationName) -match '/([^+]+)') { $matches[1] }
                  else { '' + $Raw.installationVersion })
    $major = $(if ($build) { $build.Major } else { 0 })
    return [pscustomobject]@{
        Kind             = 'Instance'
        Id               = '' + $Raw.instanceId
        Name             = $(if ($Raw.displayName) { '' + $Raw.displayName } else { 'SQL Server Management Studio ' + $major })
        Path             = ('' + $Raw.installationPath).TrimEnd('\')
        Major            = $major
        BuildText        = '' + $Raw.installationVersion
        Version          = (ConvertTo-SsmsVersion -Text $dispText)
        VersionText      = $dispText
        ChannelId        = '' + $Raw.channelId
        ChannelUri       = $(if ($Raw.channelUri) { '' + $Raw.channelUri } else { '' + $Raw.installedChannelUri })
        IsRebootRequired = [bool]$Raw.isRebootRequired
        Fixed            = (Get-SsmsFixedVersion -Major $major)
    }
}

function ConvertFrom-SsmsVsWhereJson {
    param([string]$Text)
    if (-not $Text -or -not $Text.Trim()) { return @() }
    $parsed = ConvertFrom-Json -InputObject $Text
    return @(@($parsed) | Where-Object { $_ -and $_.installationPath -and (Test-SsmsInstanceRaw -Raw $_) } | ForEach-Object { ConvertTo-SsmsInstance -Raw $_ })
}

function ConvertFrom-SsmsChannelManifest {
    param([string]$Text)
    if (-not $Text) { return $null }
    try { $m = ConvertFrom-Json -InputObject ($Text.TrimStart([char]0xFEFF)) } catch { return $null }
    if (-not $m -or -not $m.info) { return $null }
    $t = $(if ($m.info.productDisplayVersion) { '' + $m.info.productDisplayVersion } else { ('' + $m.info.productSemanticVersion).Split('+')[0] })
    $v = ConvertTo-SsmsVersion -Text $t
    if (-not $v) { return $null }
    return [pscustomobject]@{ Version = $v; Id = '' + $m.info.id }
}

function Get-SsmsBootstrapperUrl {
    # aka.ms/ssms/22/release/channel -> aka.ms/ssms/22/release/vs_SSMS.exe.
    param([string]$ChannelUri)
    if ($ChannelUri -match '^(?i)(https://aka\.ms/ssms/.+/)channel$') { return ($matches[1] + 'vs_SSMS.exe') }
    return $NewBootstrapperUrl
}

function Select-SsmsLegacyEntries {
    # Add/Remove Programs entries -> SSMS 20 and older bundles (the
    # Microsoft SQL Server Management Studio - <n> entry, not its hidden
    # child MSIs). Entries: Key, DisplayName, DisplayVersion, Publisher,
    # BundleCachePath, QuietUninstallString, UninstallString, SystemComponent.
    param($Entries)
    $out = @()
    $seen = @{}
    foreach ($e in @($Entries | Where-Object { $_ })) {
        if (('' + $e.DisplayName) -notmatch '^(?i)Microsoft SQL Server Management Studio - (\d+)') { continue }
        $nameMajor = [int]$matches[1]
        if (('' + $e.Publisher) -notmatch '(?i)Microsoft') { continue }
        if (('' + $e.SystemComponent) -eq '1') { continue }
        $v = ConvertTo-SsmsVersion -Text ('' + $e.DisplayVersion)
        $major = $(if ($v) { $v.Major } else { $nameMajor })
        if ($major -gt 20) { continue }
        $k = ('' + $e.DisplayName + '|' + $e.DisplayVersion).ToLowerInvariant()
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        $out += [pscustomobject]@{
            Kind        = 'Legacy'
            Name        = '' + $e.DisplayName
            Major       = $major
            Version     = $v
            VersionText = '' + $e.DisplayVersion
            Entry       = $e
            Fixed       = (Get-SsmsFixedVersion -Major $major)
        }
    }
    return $out
}

function Get-SsmsLegacyExePath {
    # The Ssms.exe Tenable reads for an SSMS 18-20 install.
    param([string]$ProgramFilesX86, [int]$Major)
    return ($ProgramFilesX86 + '\Microsoft SQL Server Management Studio ' + $Major + '\Common7\IDE\Ssms.exe')
}

function Get-SsmsLegacyUninstall {
    # Path + Arguments to remove a legacy bundle quietly; $null when there is
    # no usable uninstaller.
    param($Entry, [string]$LogPath)
    $logArg = $(if ($LogPath) { ' /log ' + $Q + $LogPath + $Q } else { '' })
    if ($Entry.BundleCachePath) {
        return [pscustomobject]@{ Path = '' + $Entry.BundleCachePath; Arguments = ('/uninstall /quiet /norestart' + $logArg) }
    }
    $cmd = $(if ($Entry.QuietUninstallString) { '' + $Entry.QuietUninstallString } else { '' + $Entry.UninstallString })
    $quoted = '^\s*' + $Q + '([^' + $Q + ']+)' + $Q + '\s*(.*)$'
    if ($cmd -match $quoted) {
        $exe = $matches[1]; $rest = $matches[2]
        if ($exe -match '(?i)msiexec\.exe$') { $cmd = '' } else {
            if ($rest -notmatch '(?i)/uninstall') { $rest = ('/uninstall ' + $rest).Trim() }
            if ($rest -notmatch '(?i)/quiet') { $rest += ' /quiet' }
            if ($rest -notmatch '(?i)/norestart') { $rest += ' /norestart' }
            return [pscustomobject]@{ Path = $exe; Arguments = ($rest.Trim() + $logArg) }
        }
    }
    if (('' + $Entry.Key) -match '^\{[0-9A-Fa-f-]{36}\}$') {
        $msiLog = $(if ($LogPath) { ' /l*v ' + $Q + $LogPath + $Q } else { '' })
        return [pscustomobject]@{ Path = 'msiexec.exe'; Arguments = ('/x ' + $Entry.Key + ' /qn /norestart' + $msiLog) }
    }
    return $null
}

function Get-SsmsInstanceAction {
    # Current | DeferInUse | Update. Unknown channel -> Update (no-op if current).
    param([version]$Version, [version]$ChannelTop, [bool]$Running, [bool]$ForceClose)
    $behind = (-not $ChannelTop -or -not $Version -or $Version -lt $ChannelTop)
    if (-not $behind) { return 'Current' }
    if ($Running -and -not $ForceClose) { return 'DeferInUse' }
    return 'Update'
}

function Test-SsmsNeedsReplacement {
    # A copy whose own line has no fix: SSMS 20-or-older, or a 21 whose
    # channel tops out below the fix.
    param($Item)
    if ($Item.Kind -eq 'Legacy' -or $Item.Kind -eq 'Orphan') { return $true }
    return ($Item.Major -lt $NewMajor -and $Item.Fixed -and (-not $Item.Version -or $Item.Version -lt $Item.Fixed))
}

function Get-SsmsUpdateArguments {
    param([string]$InstallPath, [bool]$Force)
    $a = 'update --installPath ' + $Q + $InstallPath + $Q + ' --quiet --norestart'
    if ($Force) { $a += ' --force' }
    return $a
}

function Get-SsmsExitInfo {
    param($Code, [string]$Table = 'Vs')
    if ($null -eq $Code -or ('' + $Code) -eq '') { return [pscustomobject]@{ Class = 'Unknown'; Meaning = 'no exit code; judged by what is installed afterwards' } }
    $c = [int]$Code
    $t = $(if ($Table -eq 'Burn') { $BurnExitCodes } else { $VsExitCodes })
    if ($t.ContainsKey($c)) { return [pscustomobject]@{ Class = $t[$c][0]; Meaning = $t[$c][1] } }
    return [pscustomobject]@{ Class = 'Failed'; Meaning = 'unlisted code; see the installer output' }
}

function Get-SsmsRetryDelaySeconds {
    param([string]$Class, [int]$Attempt, [int]$MaxAttempts)
    if ($Attempt -ge $MaxAttempts) { return -1 }
    switch ($Class) {
        'Busy'    { return (60 * $Attempt) }
        'Network' { if ($Attempt -eq 1) { return 60 } else { return -1 } }
        default   { return -1 }
    }
}

function Select-SsmsProcesses {
    # Ssms.exe running from a folder (an instance path or a legacy folder).
    param([string]$Folder, $Procs)
    $prefix = $Folder.TrimEnd('\') + '\'
    return @($Procs | Where-Object { $_ -and $_.Name -ieq 'Ssms.exe' -and $_.Path -and $_.Path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) })
}

function Select-SsmsInstallerProcesses {
    param([string]$InstallerDir, $Procs)
    $prefix = $InstallerDir.TrimEnd('\') + '\'
    $names = '^(?i)(vs_installer|vs_installershell|vs_setup_bootstrapper|vs_bootstrapper|vs_ssms|vs_community|vs_professional|vs_enterprise|vs_buildtools)\.exe$'
    return @($Procs | Where-Object {
        $_ -and (($_.Name -match $names) -or ($_.Name -ieq 'setup.exe' -and $_.Path -and $_.Path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)))
    })
}

function Test-SsmsProblemLine {
    param([string]$Line)
    return ($Line -match '(?i)\b(error|errors|warn|warning|fail|failed|failure|exception|denied|blocked|cannot|unable)\b' -and
            $Line -notmatch '(?i)\b(errors?|warnings?|failures?)\s*[:=]\s*0\b')
}

function Select-SsmsProblemLines {
    param([string[]]$Lines, [int]$Max = 20)
    $all = @($Lines | Where-Object { $_ -and $_.Trim() } | ForEach-Object { $_.TrimEnd() })
    $hits = @($all | Where-Object { Test-SsmsProblemLine -Line $_ })
    if ($hits.Count -gt 0) { return @($hits | Select-Object -Last $Max) }
    return @($all | Select-Object -Last 5)
}

function Test-SsmsDigestNeeded {
    # 3010 / 1641 are successes (reboot pending), not failures to explain.
    param($Code, [string]$Table = 'Vs')
    $class = (Get-SsmsExitInfo -Code $Code -Table $Table).Class
    return ($class -ne 'Success' -and $class -ne 'Reboot')
}

function Get-SsmsOutcome {
    # Items: Kind, Version (after), Fixed, Present (after), Result ('' |
    # Reboot | Failed | InUse | Busy | Running | NeedsReplace), RebootRequired.
    param($Items)
    $all = @($Items | Where-Object { $_ })
    if ($all.Count -eq 0) { return [pscustomobject]@{ Exit = 0; Summary = 'SQL Server Management Studio is not installed.' } }
    $below = @($all | Where-Object { (Get-SsmsVerdict -Version $_.Version -Fixed $_.Fixed -Present $_.Present) -eq 'Below' })
    $failed = @($below | Where-Object { $_.Result -eq 'Failed' })
    $reboot = @($all | Where-Object { $_.Result -eq 'Reboot' -or $_.RebootRequired })
    if ($failed.Count -gt 0) { return [pscustomobject]@{ Exit = 1; Summary = ('' + $failed.Count + ' SSMS install/update/uninstall step(s) failed; see the lines above.') } }
    if ($below.Count -gt 0) { return [pscustomobject]@{ Exit = 2; Summary = ('' + $below.Count + ' SSMS copy/copies still below ' + $FixedText + '; see the reasons above.') } }
    if ($reboot.Count -gt 0) { return [pscustomobject]@{ Exit = 3010; Summary = ('Every SSMS is at ' + $FixedText + ' or later; a reboot finishes it.') } }
    return [pscustomobject]@{ Exit = 0; Summary = ('Every SSMS is at ' + $FixedText + ' or later.') }
}

if ($env:SSMS_UPDATE_DOTSOURCE -eq '1') { return }

if (Test-Needs64BitRelaunch -Is64BitOS ([Environment]::Is64BitOperatingSystem) -Is64BitProcess ([Environment]::Is64BitProcess)) {
    $ps64 = $env:WINDIR + '\Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path $ps64) {
        $relaunchArgs = Get-RelaunchArguments -ScriptPath $PSCommandPath -ReplaceLegacy $ReplaceLegacy -ForceClose $ForceClose -DryRun $DryRun
        & $ps64 @relaunchArgs
        exit $LASTEXITCODE
    }
}

$Stamp    = Get-Date -Format 'yyyyMMdd_HHmmss'
$LogDir   = 'C:\Logs\CompoSecure'
$LogFile  = $LogDir + '\SSMSUpdate_' + $Stamp + '.log'
$ChildLog = $LogDir + '\SSMSUpdate_' + $Stamp + '_installer-output.log'
$DdLogDir = $LogDir + '\SSMSUpdate_' + $Stamp + '_ddlogs'
$WorkDir  = $env:ProgramData + '\CompoSecure\SSMS'
$PF86     = $(if (${env:ProgramFiles(x86)}) { ${env:ProgramFiles(x86)} } else { 'C:\Program Files (x86)' })
$InstallerDir = $PF86 + '\Microsoft Visual Studio\Installer'
$VsWhere  = $InstallerDir + '\vswhere.exe'
$SetupExe = $InstallerDir + '\setup.exe'
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Write-Log {
    param([string]$Msg, [string]$Level = 'INFO')
    $line = '[' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '] [' + $Level + '] ' + $Msg
    Write-Host $line
    Add-Content -Path $LogFile -Value $line -ErrorAction SilentlyContinue
}

function Get-SsmsInstances {
    if (-not (Test-Path -LiteralPath $VsWhere)) { return @() }
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $text = ((& $VsWhere -all -prerelease -products '*' -format json 2>$null) | Out-String) } finally { $ErrorActionPreference = $old }
    return @(ConvertFrom-SsmsVsWhereJson -Text $text)
}

function Get-UninstallEntries {
    $out = @()
    foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
        foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
            if (-not $p -or -not $p.DisplayName) { continue }
            $out += [pscustomobject]@{
                Key = $k.PSChildName; DisplayName = '' + $p.DisplayName; DisplayVersion = '' + $p.DisplayVersion
                Publisher = '' + $p.Publisher; BundleCachePath = '' + $p.BundleCachePath
                QuietUninstallString = '' + $p.QuietUninstallString; UninstallString = '' + $p.UninstallString
                SystemComponent = '' + $p.SystemComponent
            }
        }
    }
    return $out
}

function Get-FileVersionText {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return '' }
    $vi = (Get-Item -LiteralPath $Path).VersionInfo
    return ('' + $vi.FileMajorPart + '.' + $vi.FileMinorPart + '.' + $vi.FileBuildPart + '.' + $vi.FilePrivatePart)
}

function Get-LegacyItems {
    # Registered bundles, plus SSMS <= 20 folders that still hold Ssms.exe
    # with no registration (Tenable reads the file, so they stay flagged).
    $items = @(Select-SsmsLegacyEntries -Entries @(Get-UninstallEntries))
    foreach ($i in $items) { $i | Add-Member -NotePropertyName ExePath -NotePropertyValue (Get-SsmsLegacyExePath -ProgramFilesX86 $PF86 -Major $i.Major) -Force }
    $pfDirs = $(if (Test-Path -LiteralPath $PF86) { @(Get-ChildItem -LiteralPath $PF86 -Directory -Filter 'Microsoft SQL Server Management Studio *' -ErrorAction SilentlyContinue) } else { @() })
    foreach ($d in $pfDirs) {
        if ($d.Name -notmatch '(\d+)$') { continue }
        $m = [int]$matches[1]
        if ($m -gt 20) { continue }
        $exe = Get-SsmsLegacyExePath -ProgramFilesX86 $PF86 -Major $m
        if (-not (Test-Path -LiteralPath $exe)) { continue }
        if (@($items | Where-Object { $_.Major -eq $m }).Count -gt 0) { continue }
        $fv = Get-FileVersionText -Path $exe
        $items += [pscustomobject]@{ Kind = 'Orphan'; Name = ('SSMS ' + $m + ' files (no registration)'); Major = $m; Version = (ConvertTo-SsmsVersion -Text $fv); VersionText = $fv; Entry = $null; Fixed = (Get-SsmsFixedVersion -Major $m); ExePath = $exe }
    }
    return $items
}

function Get-ProcessList {
    $out = @()
    foreach ($p in @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)) {
        $out += [pscustomobject]@{ Name = '' + $p.Name; Id = [int]$p.ProcessId; Path = '' + $p.ExecutablePath }
    }
    return $out
}

function Get-ProcessOwner {
    param([int]$Id)
    try {
        $p = Get-CimInstance -ClassName Win32_Process -Filter ('ProcessId = ' + $Id) -ErrorAction Stop
        $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop
        if ($o.User) { return ($o.Domain + '\' + $o.User) }
    } catch { }
    return 'unknown user'
}

function Format-Procs {
    param($Procs)
    return ((@($Procs) | ForEach-Object { $_.Name + ' PID ' + $_.Id + ' (' + (Get-ProcessOwner -Id $_.Id) + ')' }) -join ', ')
}

function Stop-SsmsIn {
    # -ForceClose: true when nothing of this copy is left running.
    param([string]$Folder)
    $running = @(Select-SsmsProcesses -Folder $Folder -Procs @(Get-ProcessList))
    if ($running.Count -eq 0) { return $true }
    if (-not $ForceClose) { Write-Log ('    Ssms.exe running: ' + (Format-Procs -Procs $running) + '. Deferred; re-run when closed or pass -ForceClose.') -Level WARN; return $false }
    foreach ($p in $running) {
        Write-Log ('    -ForceClose: closing Ssms.exe PID ' + $p.Id + ' (' + (Get-ProcessOwner -Id $p.Id) + ')') -Level WARN
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Seconds 5
    return $true
}

function Wait-InstallerIdle {
    param([int]$Minutes)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $logged = $false
    while ($true) {
        $busy = @(Select-SsmsInstallerProcesses -InstallerDir $InstallerDir -Procs @(Get-ProcessList))
        if ($busy.Count -eq 0) { return $true }
        if (-not $logged) { Write-Log ('    Installer busy: ' + (Format-Procs -Procs $busy) + '. Waiting up to ' + $Minutes + ' min...') -Level WARN; $logged = $true }
        if ($sw.Elapsed.TotalMinutes -ge $Minutes) { Write-Log ('    Still busy after ' + $Minutes + ' min.') -Level WARN; return $false }
        Start-Sleep -Seconds 15
    }
}

function Write-ChildDigest {
    param([string[]]$Lines, [string]$Why)
    $pick = @(Select-SsmsProblemLines -Lines $Lines -Max 20)
    $kind = $(if (@($pick | Where-Object { Test-SsmsProblemLine -Line $_ }).Count -gt 0) { ' error/warning line(s)' } else { ' line(s) (none matched error/warning)' })
    Write-Log ('    ' + $Why + '; last ' + $pick.Count + $kind + ' of its output:') -Level WARN
    foreach ($l in $pick) { Write-Log ('      | ' + $l) -Level WARN }
    Write-Log ('    Full output: ' + $ChildLog) -Level WARN
}

function Invoke-Bounded {
    # Code = exit code or $null; TimedOut = still running at the limit (left
    # running: killing setup mid-way breaks the install). Child stdout/stderr
    # go to $ChildLog via temp files (Start-Process cannot send both to one).
    param([string]$Path, [string]$Arguments, [int]$TimeoutMinutes, [string]$Label, [string]$Table = 'Vs')
    Write-Log ('    Running: ' + $Path + ' ' + $Arguments)
    $base = $LogDir + '\SSMSUpdate_' + $Stamp + '_' + $Label + '_' + (Get-Date -Format 'HHmmss')
    $outFile = $base + '.stdout.tmp'
    $errFile = $base + '.stderr.tmp'
    $exe = $(if ($Path -ieq 'msiexec.exe') { $env:WINDIR + '\System32\msiexec.exe' } else { $Path })
    try {
        $p = Start-Process -FilePath $exe -ArgumentList $Arguments -NoNewWindow -PassThru -RedirectStandardOutput $outFile -RedirectStandardError $errFile
    } catch {
        Write-Log ('    Could not start: ' + $_.Exception.Message) -Level ERROR
        return [pscustomobject]@{ Code = $null; TimedOut = $false; Pid = 0; Error = $_.Exception.Message; Lines = @() }
    }
    $null = $p.Handle
    if (-not $p.WaitForExit($TimeoutMinutes * 60 * 1000)) {
        Write-Log ('    Its output is still being written to ' + $outFile + ' / ' + $errFile) -Level WARN
        return [pscustomobject]@{ Code = $null; TimedOut = $true; Pid = $p.Id; Error = ''; Lines = @() }
    }
    $p.WaitForExit()
    $code = $(if ($null -eq $p.ExitCode -or ('' + $p.ExitCode) -eq '') { $null } else { [int]$p.ExitCode })
    $lines = @()
    foreach ($f in @($outFile, $errFile)) { if (Test-Path -LiteralPath $f) { $lines += @(Get-Content -LiteralPath $f -ErrorAction SilentlyContinue) } }
    $block = @('===== ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ' + $Label + ': ' + $exe + ' ' + $Arguments) + $lines + @('===== exit ' + $code, '')
    Add-Content -LiteralPath $ChildLog -Value $block -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $outFile, $errFile -Force -ErrorAction SilentlyContinue
    if (Test-SsmsDigestNeeded -Code $code -Table $Table) { Write-ChildDigest -Lines $lines -Why ($Label + ' exited ' + $(if ($null -eq $code) { 'with no code' } else { '' + $code })) }
    return [pscustomobject]@{ Code = $code; TimedOut = $false; Pid = $p.Id; Error = ''; Lines = $lines }
}

function Save-SetupLogs {
    param([datetime]$Since)
    $dirs = @($env:TEMP, ($env:WINDIR + '\Temp')) | Where-Object { $_ } | Sort-Object -Unique
    $logs = @()
    foreach ($d in $dirs) { $logs += @(Get-ChildItem -LiteralPath $d -Filter 'dd_*.log' -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since.AddMinutes(-1) }) }
    if ($logs.Count -eq 0) { Write-Log '    No dd_*.log written by this step (checked TEMP and C:\Windows\Temp).' -Level WARN; return }
    if (-not (Test-Path $DdLogDir)) { New-Item -ItemType Directory -Path $DdLogDir -Force | Out-Null }
    foreach ($l in $logs) { Copy-Item -LiteralPath $l.FullName -Destination $DdLogDir -Force -ErrorAction SilentlyContinue }
    Write-Log ('    Installer logs copied to ' + $DdLogDir)
}

$ChannelCache = @{}
function Get-ChannelTop {
    param([string]$Uri)
    if (-not $Uri) { return $null }
    if ($ChannelCache.ContainsKey($Uri)) { return $ChannelCache[$Uri] }
    $text = ''
    try {
        if ($Uri -match '^(?i)https?://') {
            if (-not (Test-Path $WorkDir)) { New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null }
            $tmp = $WorkDir + '\channel.tmp'
            Invoke-WebRequest -Uri $Uri -OutFile $tmp -UseBasicParsing -TimeoutSec 60
            $text = Get-Content -LiteralPath $tmp -Raw -Encoding UTF8
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        } elseif (Test-Path -LiteralPath $Uri) {
            $text = Get-Content -LiteralPath $Uri -Raw -Encoding UTF8
        }
    } catch {
        Write-Log ('  Channel ' + $Uri + ' could not be read: ' + $_.Exception.Message) -Level WARN
    }
    $top = ConvertFrom-SsmsChannelManifest -Text $text
    $ChannelCache[$Uri] = $top
    return $top
}

function Test-MicrosoftSigned {
    param([string]$Path)
    $sig = Get-AuthenticodeSignature -FilePath $Path
    $subject = $(if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' })
    if (('' + $sig.Status) -eq 'Valid' -and $subject -match 'O=Microsoft Corporation') { return $true }
    Write-Log ('    ' + $Path + ' signature: ' + $sig.Status + ' ' + $subject) -Level WARN
    return $false
}

function Get-Bootstrapper {
    param([string]$Url)
    if (-not (Test-Path $WorkDir)) { New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null }
    $dest = $WorkDir + '\vs_SSMS.exe'
    foreach ($attempt in 1..2) {
        try {
            Write-Log ('  Download: ' + $Url + ' (attempt ' + $attempt + ' of 2)')
            Invoke-WebRequest -Uri $Url -OutFile $dest -UseBasicParsing -TimeoutSec 300
            if (Test-MicrosoftSigned -Path $dest) { return $dest }
        } catch {
            Write-Log ('    Download failed: ' + $_.Exception.Message) -Level WARN
        }
        Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
    }
    foreach ($d in @(@($PSScriptRoot, 'C:\') | Where-Object { $_ } | Sort-Object -Unique)) {
        foreach ($f in @(Get-ChildItem -LiteralPath $d -Filter 'vs_SSMS*.exe' -File -ErrorAction SilentlyContinue)) {
            Write-Log ('  Staged: ' + $f.FullName)
            if (Test-MicrosoftSigned -Path $f.FullName) { return $f.FullName }
        }
    }
    return ''
}

function Invoke-VsInstallerStep {
    # One installer run with busy waits and retries. Returns Result: '' |
    # Reboot | Failed | Busy | InUse | Running, plus Reason and Lines.
    param([string]$Path, [string]$Arguments, [int]$TimeoutMinutes, [string]$Label)
    $res = [pscustomobject]@{ Result = ''; Reason = ''; Lines = @() }
    foreach ($attempt in 1..$BusyAttempts) {
        if (-not (Wait-InstallerIdle -Minutes $InstallerIdleWaitMinutes)) {
            $res.Result = 'Busy'; $res.Reason = 'the VS Installer stayed busy for ' + $InstallerIdleWaitMinutes + ' min'; return $res
        }
        $started = Get-Date
        $r = Invoke-Bounded -Path $Path -Arguments $Arguments -TimeoutMinutes $TimeoutMinutes -Label $Label
        $res.Lines = $r.Lines
        if ($r.Error) { $res.Result = 'Failed'; $res.Reason = $Label + ' could not start: ' + $r.Error; return $res }
        if ($r.TimedOut) { $res.Result = 'Running'; $res.Reason = $Label + ' still running after ' + $TimeoutMinutes + ' min (PID ' + $r.Pid + ', left running); re-run later'; Write-Log ('    ' + $res.Reason) -Level WARN; return $res }
        $info = Get-SsmsExitInfo -Code $r.Code
        $ok = ($info.Class -eq 'Success' -or $info.Class -eq 'Reboot')
        Write-Log ('    Attempt ' + $attempt + ': exit ' + $r.Code + ' = ' + $info.Meaning) -Level $(if ($ok) { 'INFO' } else { 'WARN' })
        if ($ok) { if ($info.Class -eq 'Reboot') { $res.Result = 'Reboot' }; return $res }
        if ($info.Class -eq 'Unknown') { return $res }
        if ($info.Class -eq 'InUse') { $res.Result = 'InUse'; $res.Reason = 'the installer reported SSMS in use (' + $r.Code + '); re-run when closed or pass -ForceClose'; return $res }
        $delay = Get-SsmsRetryDelaySeconds -Class $info.Class -Attempt $attempt -MaxAttempts $BusyAttempts
        if ($delay -lt 0) {
            Save-SetupLogs -Since $started
            if ($info.Class -eq 'Busy') { $res.Result = 'Busy'; $res.Reason = 'the installer stayed busy (' + $r.Code + ')' }
            else { $res.Result = 'Failed'; $res.Reason = $Label + ' exit ' + $r.Code + ': ' + $info.Meaning }
            return $res
        }
        Write-Log ('    Retrying in ' + $delay + 's...') -Level WARN
        Start-Sleep -Seconds $delay
    }
    return $res
}

function Write-Item {
    param($It, [string]$Prefix)
    $state = Get-SsmsVerdict -Version $It.Version -Fixed $It.Fixed
    $label = $(if ($state -eq 'Below') { 'VULNERABLE' } elseif ($state -eq 'OK') { 'ok' } else { 'no plugin floor' })
    $where = $(if ($It.Kind -eq 'Instance') { $It.Path + '  channel ' + $It.ChannelId } else { $It.ExePath })
    Write-Log ($Prefix + $It.Name + ' ' + $It.VersionText + $(if ($It.Kind -eq 'Instance') { ' (build ' + $It.BuildText + ')' } else { '' }) + ', required ' + $FixedText + ' -> ' + $label) -Level $(if ($state -eq 'Below') { 'WARN' } else { 'INFO' })
    Write-Log ($Prefix + '  ' + $where)
}

Write-Log '=============================================='
Write-Log (' SQL Server Management Studio -- plugin 344797 (CVE-2026-65669), fixed ' + $FixedText)
Write-Log (' Host          : ' + $env:COMPUTERNAME)
Write-Log (' ReplaceLegacy : ' + $ReplaceLegacy)
Write-Log (' ForceClose    : ' + $ForceClose)
Write-Log (' DryRun        : ' + $DryRun)
if ($MyInvocation.Line) { Write-Log (' Invoked as    : ' + $MyInvocation.Line.Trim()) }
Write-Log '=============================================='

# ==============================================================
# 1. Inventory
# ==============================================================
Write-Log ''
Write-Log '[1/5] Inventory'
try { $instances = @(Get-SsmsInstances) } catch { Write-Log ('  vswhere output could not be parsed: ' + $_.Exception.Message) -Level ERROR; exit 1 }
$legacy = @(Get-LegacyItems)
$state = @{}
foreach ($i in $instances) {
    Write-Log ''
    Write-Item -It $i -Prefix '  '
    $top = Get-ChannelTop -Uri $i.ChannelUri
    $ct = $(if ($top) { $top.Version } else { $null })
    if ($top) {
        Write-Log ('    Channel serves ' + $top.Version.ToString(3) + $(if ($i.Fixed -and $top.Version -lt $i.Fixed) { ': BELOW ' + $FixedText + '; only SSMS 22 is fixed (-ReplaceLegacy).' } else { '.' })) -Level $(if ($i.Fixed -and $top.Version -lt $i.Fixed) { 'WARN' } else { 'INFO' })
    } else {
        Write-Log '    Channel version unknown; the update will run and the result is checked afterwards.' -Level WARN
    }
    $running = @(Select-SsmsProcesses -Folder $i.Path -Procs @(Get-ProcessList))
    if ($running.Count -gt 0) { Write-Log ('    Ssms.exe running: ' + (Format-Procs -Procs $running)) -Level WARN }
    $action = Get-SsmsInstanceAction -Version $i.Version -ChannelTop $ct -Running ($running.Count -gt 0) -ForceClose ([bool]$ForceClose)
    $state[$i.Id] = [pscustomobject]@{ Action = $action; Result = ''; Reason = ''; Lines = @() }
    Write-Log ('    Action: ' + $action)
}
foreach ($l in $legacy) {
    Write-Log ''
    Write-Item -It $l -Prefix '  '
    $fv = Get-FileVersionText -Path $l.ExePath
    if ($l.Kind -eq 'Legacy' -and $fv) { Write-Log ('    Ssms.exe file version ' + $fv) }
    if ($l.Kind -eq 'Orphan') { Write-Log '    Leftover files with no uninstaller: Tenable still reads this Ssms.exe. Delete the folder after checking it.' -Level WARN; continue }
    Write-Log ('    No fixed SSMS ' + $l.Major + ' build exists; ' + $(if ($ReplaceLegacy) { 'will install SSMS 22, then remove it.' } else { 'needs -ReplaceLegacy (install SSMS 22, then remove it).' })) -Level WARN
}
if ($instances.Count -eq 0 -and $legacy.Count -eq 0) {
    Write-Log '  No SQL Server Management Studio found (vswhere, Add/Remove Programs, Program Files (x86)).'
    Write-Log '=============================================='
    exit 0
}

$replace = @(@($instances) + @($legacy) | Where-Object { Test-SsmsNeedsReplacement -Item $_ })
if ($DryRun) {
    if ($replace.Count -gt 0 -and $ReplaceLegacy) { Write-Log ('[DRYRUN] Would install SSMS 22 if needed, then remove: ' + (($replace | ForEach-Object { $_.Name + ' ' + $_.VersionText }) -join ', ')) }
    Write-Log '[DRYRUN] No changes made.'
    Write-Log '=============================================='
    exit 0
}

$todo = @($instances | Where-Object { $state[$_.Id].Action -eq 'Update' })
$needNew = ($ReplaceLegacy -and $replace.Count -gt 0 -and @($instances | Where-Object { $_.Major -eq $NewMajor -and (Get-SsmsVerdict -Version $_.Version -Fixed $_.Fixed) -eq 'OK' }).Count -eq 0)
$boot = ''

# ==============================================================
# 2. Visual Studio Installer self-update
# ==============================================================
Write-Log ''
Write-Log '[2/5] Visual Studio Installer'
if ($todo.Count -eq 0) {
    Write-Log '  No SSMS 21/22 instance to update here.'
} elseif (-not (Test-Path -LiteralPath $SetupExe)) {
    Write-Log ('  ' + $SetupExe + ' is missing; instance updates will fail.') -Level ERROR
} else {
    $lead = @($todo | Sort-Object -Property Major -Descending)[0]
    $boot = Get-Bootstrapper -Url (Get-SsmsBootstrapperUrl -ChannelUri $lead.ChannelUri)
    if (-not $boot) {
        Write-Log '  No bootstrapper (download failed, nothing staged); continuing with the installed installer.' -Level WARN
    } elseif (Wait-InstallerIdle -Minutes $InstallerIdleWaitMinutes) {
        $was = Get-FileVersionText -Path $SetupExe
        $r = Invoke-Bounded -Path $boot -Arguments '--update --quiet --wait' -TimeoutMinutes $InstallerUpdateTimeoutMinutes -Label 'bootstrapper'
        if (-not $r.Error -and -not $r.TimedOut) { Write-Log ('  Installer update exit ' + $r.Code + ': ' + (Get-SsmsExitInfo -Code $r.Code).Meaning) }
        $null = Wait-InstallerIdle -Minutes $InstallerIdleWaitMinutes
        Write-Log ('  Installer setup.exe: ' + $was + ' -> ' + (Get-FileVersionText -Path $SetupExe))
    }
}

# ==============================================================
# 3. Update SSMS 21/22 instances
# ==============================================================
Write-Log ''
Write-Log '[3/5] Updating SSMS instances'
foreach ($i in $instances) {
    $s = $state[$i.Id]
    Write-Log ('  ' + $i.Name + ' (' + $i.VersionText + ') : ' + $s.Action)
    if ($s.Action -eq 'Current') { continue }
    if ($s.Action -eq 'DeferInUse') { $s.Result = 'InUse'; $s.Reason = 'Ssms.exe was running (deferred; re-run or -ForceClose)'; Write-Log ('    ' + $s.Reason) -Level WARN; continue }
    if (-not (Stop-SsmsIn -Folder $i.Path)) { $s.Result = 'InUse'; $s.Reason = 'Ssms.exe was running'; continue }
    $step = Invoke-VsInstallerStep -Path $SetupExe -Arguments (Get-SsmsUpdateArguments -InstallPath $i.Path -Force ([bool]$ForceClose)) -TimeoutMinutes $InstanceTimeoutMinutes -Label 'setup'
    $s.Result = $step.Result; $s.Reason = $step.Reason; $s.Lines = $step.Lines
}

# ==============================================================
# 4. Replace SSMS lines with no fix (-ReplaceLegacy)
# ==============================================================
Write-Log ''
Write-Log '[4/5] Replacing SSMS 20-or-older / 21'
$legacyState = @{}
foreach ($l in $replace) { $legacyState[$l.Name] = [pscustomobject]@{ Result = ''; Reason = '' } }
if ($replace.Count -eq 0) {
    Write-Log '  Nothing to replace.'
} elseif (-not $ReplaceLegacy) {
    foreach ($l in $replace) {
        $legacyState[$l.Name].Result = 'NeedsReplace'
        $legacyState[$l.Name].Reason = $(if ($l.Kind -eq 'Orphan') { 'leftover Ssms.exe with no uninstaller; delete the folder after checking it' } else { 'no fixed SSMS ' + $l.Major + ' build; re-run with -ReplaceLegacy' })
    }
    Write-Log '  Not run: -ReplaceLegacy was not passed.' -Level WARN
} else {
    $haveNew = -not $needNew
    if ($needNew) {
        Write-Log '  Installing SSMS 22 (no SSMS 22 at the fix yet).'
        if (-not $boot -or $boot -notmatch '(?i)vs_SSMS') { $boot = Get-Bootstrapper -Url $NewBootstrapperUrl }
        if (-not $boot) {
            Write-Log '  No vs_SSMS.exe (download failed, nothing staged); SSMS 22 cannot be installed.' -Level ERROR
        } else {
            $step = Invoke-VsInstallerStep -Path $boot -Arguments '--quiet --norestart --wait' -TimeoutMinutes $InstallTimeoutMinutes -Label 'ssms22-install'
            if ($step.Result -eq 'Reboot') { foreach ($k in @($legacyState.Keys)) { $legacyState[$k].Result = 'Reboot' } }
            $new = @(Get-SsmsInstances | Where-Object { $_.Major -eq $NewMajor -and (Get-SsmsVerdict -Version $_.Version -Fixed $_.Fixed) -eq 'OK' })
            if ($new.Count -gt 0) {
                $haveNew = $true
                Write-Log ('  SSMS 22 installed and verified: ' + $new[0].VersionText + ' at ' + $new[0].Path)
            } else {
                Write-Log ('  SSMS 22 is not present at ' + $FixedText + '+ after the install (' + $(if ($step.Reason) { $step.Reason } else { 'exit reported success' }) + ').') -Level ERROR
                if ($step.Result -eq '' -or $step.Result -eq 'Reboot') { Write-ChildDigest -Lines $step.Lines -Why 'vs_SSMS.exe reported success but no SSMS 22 instance appeared' }
            }
        }
    }
    foreach ($l in $replace) {
        $ls = $legacyState[$l.Name]
        Write-Log ''
        Write-Log ('  Remove ' + $l.Name + ' ' + $l.VersionText)
        if (-not $haveNew) { $ls.Result = 'Failed'; $ls.Reason = 'SSMS 22 is not installed, so the old SSMS was kept'; Write-Log ('    ' + $ls.Reason) -Level ERROR; continue }
        if ($l.Kind -eq 'Orphan') { $ls.Reason = 'files at ' + (Split-Path (Split-Path (Split-Path $l.ExePath))) + ' have no uninstaller; delete the folder after checking it'; Write-Log ('    ' + $ls.Reason) -Level WARN; continue }
        $folder = $(if ($l.Kind -eq 'Instance') { $l.Path } else { Split-Path (Split-Path (Split-Path $l.ExePath)) })
        if (-not (Stop-SsmsIn -Folder $folder)) { $ls.Result = 'InUse'; $ls.Reason = 'Ssms.exe was running (deferred; re-run or -ForceClose)'; continue }
        if ($l.Kind -eq 'Instance') {
            $step = Invoke-VsInstallerStep -Path $SetupExe -Arguments ('uninstall --installPath ' + $Q + $l.Path + $Q + ' --quiet --norestart' + $(if ($ForceClose) { ' --force' } else { '' })) -TimeoutMinutes $UninstallTimeoutMinutes -Label 'ssms21-uninstall'
            if ($step.Result -ne '') { $ls.Result = $step.Result; $ls.Reason = $step.Reason }
            continue
        }
        $u = Get-SsmsLegacyUninstall -Entry $l.Entry -LogPath ($LogDir + '\SSMSUpdate_' + $Stamp + '_uninstall_ssms' + $l.Major + '.log')
        if (-not $u) { $ls.Result = 'Failed'; $ls.Reason = 'no uninstall command registered'; Write-Log ('    ' + $ls.Reason) -Level ERROR; continue }
        if ($u.Path -ine 'msiexec.exe' -and -not (Test-Path -LiteralPath $u.Path)) {
            $ls.Result = 'Failed'; $ls.Reason = 'the cached bundle ' + $u.Path + ' is missing (Package Cache cleaned); uninstall SSMS ' + $l.Major + ' manually from Settings > Apps or with the original SSMS-Setup-ENU.exe /uninstall'
            Write-Log ('    ' + $ls.Reason) -Level ERROR
            continue
        }
        $r = Invoke-Bounded -Path $u.Path -Arguments $u.Arguments -TimeoutMinutes $UninstallTimeoutMinutes -Label ('ssms' + $l.Major + '-uninstall') -Table 'Burn'
        if ($r.Error) { $ls.Result = 'Failed'; $ls.Reason = 'uninstaller could not start: ' + $r.Error; continue }
        if ($r.TimedOut) { $ls.Result = 'Running'; $ls.Reason = 'uninstall still running after ' + $UninstallTimeoutMinutes + ' min; re-run later'; continue }
        $info = Get-SsmsExitInfo -Code $r.Code -Table 'Burn'
        Write-Log ('    Uninstall exit ' + $r.Code + ' = ' + $info.Meaning) -Level $(if ($info.Class -eq 'Success' -or $info.Class -eq 'Reboot') { 'INFO' } else { 'WARN' })
        if ($info.Class -eq 'Reboot') { $ls.Result = 'Reboot' }
        elseif ($info.Class -eq 'Busy') { $ls.Result = 'Busy'; $ls.Reason = 'another installation was running (' + $r.Code + '); re-run' }
        elseif ($info.Class -ne 'Success' -and $info.Class -ne 'Unknown') { $ls.Result = 'Failed'; $ls.Reason = 'uninstall exit ' + $r.Code + ': ' + $info.Meaning }
    }
}

# ==============================================================
# 5. Verify
# ==============================================================
Write-Log ''
Write-Log '[5/5] Verification'
Start-Sleep -Seconds 3
try { $nowInst = @(Get-SsmsInstances) } catch { Write-Log ('  vswhere output could not be parsed: ' + $_.Exception.Message) -Level ERROR; $nowInst = @() }
$nowLegacy = @(Get-LegacyItems)
$outcome = @()
foreach ($i in $instances) {
    $a = @($nowInst | Where-Object { $_.Id -eq $i.Id })[0]
    $present = [bool]$a
    $after = $(if ($a) { $a } else { $i })
    $s = $state[$i.Id]
    $ls = $(if ($legacyState.ContainsKey($i.Name)) { $legacyState[$i.Name] } else { $null })
    $res = $(if ($ls -and $ls.Result) { $ls.Result } else { $s.Result })
    $why = $(if ($ls -and $ls.Reason) { $ls.Reason } else { $s.Reason })
    $verdict = Get-SsmsVerdict -Version $after.Version -Fixed $after.Fixed -Present $present
    if ($s.Action -eq 'Update' -and ($s.Result -eq '' -or $s.Result -eq 'Reboot') -and $verdict -eq 'Below' -and -not (Test-SsmsNeedsReplacement -Item $after)) {
        $res = 'Failed'; $why = 'setup.exe reported success but the version is still ' + $after.VersionText
        Write-ChildDigest -Lines $s.Lines -Why 'setup.exe exited 0 but the version did not move'
    }
    if ($ReplaceLegacy -and $ls -and $ls.Result -eq '' -and $present -and (Test-SsmsNeedsReplacement -Item $after)) {
        $res = 'Failed'; $why = 'setup.exe uninstall reported success but the instance is still registered'
    }
    Write-Log ('  ' + $i.Name + ': ' + $i.VersionText + ' -> ' + $(if ($present) { $after.VersionText } else { 'removed' }) + '  [' + $verdict + ']') -Level $(if ($verdict -eq 'Below') { 'WARN' } else { 'INFO' })
    if ($verdict -eq 'Below' -and $why) { Write-Log ('    Still flagged because ' + $why) -Level WARN }
    $outcome += [pscustomobject]@{ Kind = 'Instance'; Version = $after.Version; Fixed = $after.Fixed; Present = $present; Result = $res; RebootRequired = ($present -and $after.IsRebootRequired) }
}
foreach ($n in @($nowInst | Where-Object { $nid = $_.Id; @($instances | Where-Object { $_.Id -eq $nid }).Count -eq 0 })) {
    Write-Log ('  ' + $n.Name + ': new, ' + $n.VersionText + ' at ' + $n.Path + '  [' + (Get-SsmsVerdict -Version $n.Version -Fixed $n.Fixed) + ']')
    $outcome += [pscustomobject]@{ Kind = 'Instance'; Version = $n.Version; Fixed = $n.Fixed; Present = $true; Result = ''; RebootRequired = $n.IsRebootRequired }
}
foreach ($l in $legacy) {
    $still = @($nowLegacy | Where-Object { $_.Major -eq $l.Major })
    $exeLeft = Test-Path -LiteralPath $l.ExePath
    $present = ($still.Count -gt 0 -or $exeLeft)
    $ls = $legacyState[$l.Name]
    $res = $ls.Result; $why = $ls.Reason
    if ($present -and $ReplaceLegacy -and $res -eq '' -and $l.Kind -eq 'Legacy') { $res = 'Failed'; $why = 'the uninstaller reported success but ' + $(if ($still.Count -gt 0 -and $still[0].Kind -eq 'Legacy') { 'the registration is still there' } else { $l.ExePath + ' is still on disk' }) }
    $verdict = Get-SsmsVerdict -Version $l.Version -Fixed $l.Fixed -Present $present
    Write-Log ('  ' + $l.Name + ' ' + $l.VersionText + ': ' + $(if ($present) { 'still present' } else { 'removed' }) + '  [' + $verdict + ']') -Level $(if ($verdict -eq 'Below') { 'WARN' } else { 'INFO' })
    if ($verdict -eq 'Below' -and $why) { Write-Log ('    Still flagged because ' + $why) -Level WARN }
    $outcome += [pscustomobject]@{ Kind = $l.Kind; Version = $l.Version; Fixed = $l.Fixed; Present = $present; Result = $res; RebootRequired = $false }
}

$o = Get-SsmsOutcome -Items $outcome
Write-Log ''
Write-Log '=============================================='
Write-Log (' ' + $o.Summary) -Level $(if ($o.Exit -eq 0) { 'INFO' } elseif ($o.Exit -eq 1) { 'ERROR' } else { 'WARN' })
if ($o.Exit -eq 0 -or $o.Exit -eq 3010) { Write-Log ' Re-run a Nessus scan to confirm plugin 344797 clears.' }
if (Test-Path -LiteralPath $ChildLog) { Write-Log (' Installer output: ' + $ChildLog) }
Write-Log '=============================================='
exit $o.Exit
