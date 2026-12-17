<#
.SYNOPSIS
    Remediation: Zoom Workplace for Windows below the release Zoom currently
    ships (Tenable ZSB advisories, e.g. plugins 365307 ZSB-26020 /
    365308 ZSB-26022, fixed in 7.2.0).

.DESCRIPTION
    No pinned version. The target is the release Zoom's machine-wide MSI link
    serves: https://zoom.us/client/latest/ZoomInstallerFull.msi?archType=x64
    redirects to https://cdn.zoom.us/prod/<N.N.N.build>/x64/ZoomInstallerFull.msi
    (7.2.5.51704 on 2026-12-16).

    Zoom writes one version three ways, and Tenable reports the middle one:
      Zoom.exe file version    7.2.5.51704
      MSI / Add-Remove entry   7.2.51704   (major.minor.build; Tenable: 7.0.38856)
      latest-link folder       7.2.5.51704
    ConvertTo-ZmVersion reads all of them; a third field of 1000+ is a build.

      1. Inventory machine copies (Program Files\Zoom\bin, Program Files
         (x86)\Zoom\bin) and per-user copies (<profile>\AppData\Roaming\Zoom\bin*).
         A copy's version is the lower of Zoom.exe and its Add/Remove entry
         (HKLM for machine copies, the user's ZoomUMX entry when their hive is
         loaded).
      2. Read the latest version from the redirect, download the MSI for this
         architecture, or use a ZoomInstallerFull*.msi staged beside this script
         (EC Dependency File) or in C:\. It must be a real MSI, Authenticode
         signed by Zoom (O=Zoom Communications, Inc. / Zoom Video
         Communications, Inc.), the 64-bit (or ARM64) Zoom Workplace product,
         and not older than the latest version. The 32-bit line ended at 6.6.x;
         on 64-bit Windows the x64 MSI replaces a 32-bit copy (same
         UpgradeCode {C819B794-A45C-4F27-9860-0C86492A52CC}). 32-bit Windows
         has no fixed build (exit 2).
      3. Update the machine copy with msiexec as SYSTEM. Deferred while a
         meeting is in progress (CptHost.exe running) unless -ForceClose. An
         open Zoom with no meeting is closed first and reopened for its user
         afterwards.
         A Zoom Workplace MSI still registered after its program files were
         deleted counts as an old machine copy (Tenable reads the
         registration). If it has no Zoom.exe or its cached MSI in
         C:\Windows\Installer is gone, the upgrade cannot remove it (Error
         1714 / System Error 1612), so it is first repaired (msiexec /fvomus)
         from its own build's MSI on cdn.zoom.us, saved under the package name
         Windows registered and checked against the registered product and
         package codes.
      4. Per-user copies: SYSTEM cannot upgrade a user's own Zoom. Once the
         machine copy is verified current, an older per-user copy that is not
         running is removed (its bin folder and ZoomUMX entry; the user's data
         folder is kept). With no machine copy, per-user copies are reported
         (Zoom updates itself when the user opens it), or -InstallMachineWide
         installs the machine copy first and then removes them.
      5. Re-read every copy. The msiexec exit code is not proof.

.PARAMETER ForceClose
    Install even during a meeting. Zoom is closed first, which ends the call.

.PARAMETER KeepUserCopies
    Report older per-user copies instead of removing them.

.PARAMETER InstallMachineWide
    When only per-user copies exist, install the machine-wide copy and then
    remove the older per-user copies.

.PARAMETER DryRun
    Report the inventory and what would be done; change nothing.

.NOTES
    Deploy via Endpoint Central (SYSTEM), bare switches only. The 32-bit EC
    agent is relaunched into 64-bit PowerShell so Program Files is the 64-bit
    folder. Log: C:\Logs\CompoSecure\Zoom_<timestamp>.log; msiexec log
    C:\Logs\CompoSecure\Zoom_<timestamp>_msiexec.log
    Exit: 0 = every copy is at the latest version (or Zoom is not installed);
          3010 = updated, a reboot finishes it;
          2 = a copy is still old: meeting in progress, per-user copy left,
              latest version not confirmed online, or 32-bit Windows;
          1 = no usable installer, the install failed, or a broken old copy
              could not be repaired.
    EC success codes 0,3010.
#>

[CmdletBinding()]
param(
    [switch]$ForceClose,
    [switch]$KeepUserCopies,
    [switch]$InstallMachineWide,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$MsiTimeoutSeconds = 900
$DownloadTimeoutSeconds = 900
$MeetingProcesses = @('CptHost', 'aomhost', 'aomhost64')
$ZoomProcesses = @('Zoom')
$UpgradeCode = '{C819B794-A45C-4F27-9860-0C86492A52CC}'
$MaxSourcePatch = 15

function Test-Needs64BitRelaunch {
    param([bool]$Is64BitOS, [bool]$Is64BitProcess)
    return ($Is64BitOS -and -not $Is64BitProcess)
}

function Get-RelaunchArguments {
    param([string]$ScriptPath, [bool]$ForceClose, [bool]$KeepUserCopies, [bool]$InstallMachineWide, [bool]$DryRun)
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ScriptPath)
    if ($ForceClose) { $a += '-ForceClose' }
    if ($KeepUserCopies) { $a += '-KeepUserCopies' }
    if ($InstallMachineWide) { $a += '-InstallMachineWide' }
    if ($DryRun) { $a += '-DryRun' }
    return $a
}

function Get-ZmArch {
    # PROCESSOR_ARCHITEW6432 is set only inside a 32-bit process on 64-bit
    # Windows and holds the real architecture.
    param([string]$ProcArch, [string]$ProcArchW6432)
    $a = $(if ($ProcArchW6432) { $ProcArchW6432 } else { $ProcArch })
    switch -Regex ($a) {
        '^(?i)AMD64$' { return 'x64' }
        '^(?i)ARM64$' { return 'arm64' }
        '^(?i)x86$'   { return 'x86' }
    }
    return 'x64'
}

function Get-ZmLatestUrl {
    # $null: Zoom's 32-bit line ended at 6.6.x, below every 7.x fix.
    param([string]$Arch)
    switch ($Arch) {
        'x64'   { return 'https://zoom.us/client/latest/ZoomInstallerFull.msi?archType=x64' }
        'arm64' { return 'https://zoom.us/client/latest/ZoomInstallerFull.msi?archType=arm64' }
        'x86'   { return $null }
        default { throw ('Unknown architecture ' + $Arch) }
    }
}

function ConvertTo-ZmVersion {
    # '7.2.5.51704', '7,2,5,51704', '7.2.5 (51704)' -> 7 / 2 / 5 / 51704.
    # '7.0.38856' (MSI / Add-Remove form) -> 7 / 0 / patch unknown / 38856.
    # '7.2.0' -> 7 / 2 / 0 / build unknown. $null when unreadable.
    param([string]$Text)
    $t = ('' + $Text).Trim() -replace ',', '.'
    if ($t -match '^(\d+)\.(\d+)\.(\d+)\s*\((\d+)\)') {
        $m = $matches
        return [pscustomobject]@{ Major = [int]$m[1]; Minor = [int]$m[2]; Patch = [int]$m[3]; Build = [int]$m[4]; Text = $t }
    }
    if ($t -match '^(\d+)\.(\d+)\.(\d+)\.(\d+)$') {
        $m = $matches
        return [pscustomobject]@{ Major = [int]$m[1]; Minor = [int]$m[2]; Patch = [int]$m[3]; Build = [int]$m[4]; Text = $t }
    }
    if ($t -match '^(\d+)\.(\d+)\.(\d+)$') {
        $m = $matches
        if ([int]$m[3] -ge 1000) {
            return [pscustomobject]@{ Major = [int]$m[1]; Minor = [int]$m[2]; Patch = $null; Build = [int]$m[3]; Text = $t }
        }
        return [pscustomobject]@{ Major = [int]$m[1]; Minor = [int]$m[2]; Patch = [int]$m[3]; Build = $null; Text = $t }
    }
    if ($t -match '^(\d+)\.(\d+)$') {
        $m = $matches
        return [pscustomobject]@{ Major = [int]$m[1]; Minor = [int]$m[2]; Patch = $null; Build = $null; Text = $t }
    }
    return $null
}

function Compare-ZmVersion {
    # -1 / 0 / 1. Major and minor first, then patch when both sides have it,
    # then build when both have it. A field one side lacks never makes a copy
    # older: 7.2.51704 equals 7.2.5.51704, and 7.2.0 equals 7.2.51704.
    param($A, $B)
    foreach ($f in @('Major', 'Minor', 'Patch', 'Build')) {
        $x = $A.$f; $y = $B.$f
        if ($null -eq $x -or $null -eq $y) { continue }
        if ($x -lt $y) { return -1 }
        if ($x -gt $y) { return 1 }
    }
    return 0
}

function Get-ZmVersionFromUrl {
    # 'https://cdn.zoom.us/prod/7.2.5.51704/x64/ZoomInstallerFull.msi' -> '7.2.5.51704'
    param([string]$Url)
    if ($Url -match '/prod/(\d+(?:\.\d+){2,3})/') { return $matches[1] }
    return ''
}

function Get-ZmLowerVersion {
    # The lower of two readings; either may be $null.
    param($A, $B)
    if (-not $A) { return $B }
    if (-not $B) { return $A }
    if ((Compare-ZmVersion $A $B) -le 0) { return $A }
    return $B
}

function Get-ZmReadVersion {
    # A copy's version: the lower of Zoom.exe and its Add/Remove entry. When
    # neither is readable it is 0.0 (text 'unreadable'), so it counts as old.
    param([string]$FileVersion, [string]$RegVersion)
    $v = Get-ZmLowerVersion (ConvertTo-ZmVersion -Text $FileVersion) (ConvertTo-ZmVersion -Text $RegVersion)
    if ($v) { return $v }
    return [pscustomobject]@{ Major = 0; Minor = 0; Patch = $null; Build = $null; Text = 'unreadable' }
}

function Test-ZmMsiHeader {
    # OLE compound file signature D0 CF 11 E0 A1 B1 1A E1.
    param([byte[]]$Bytes)
    $sig = @(0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1)
    if (-not $Bytes -or $Bytes.Length -lt 8) { return $false }
    for ($i = 0; $i -lt 8; $i++) { if ($Bytes[$i] -ne $sig[$i]) { return $false } }
    return $true
}

function Test-ZmSigner {
    param([string]$Status, [string]$Subject)
    return ($Status -eq 'Valid' -and $Subject -match 'O=.?Zoom (Video )?Communications, Inc\.')
}

function Test-ZmProductArch {
    # ProductName 'Zoom Workplace (64-bit)' / '(32-bit)' / ARM64.
    param([string]$ProductName, [string]$Arch)
    if ($ProductName -notmatch '^Zoom') { return $false }
    switch ($Arch) {
        'x64'   { return ($ProductName -match '\(64-bit\)') }
        'arm64' { return ($ProductName -match '(?i)arm') }
        default { return $false }
    }
}

function Select-ZmInstaller {
    # Newest candidate that is a signed Zoom MSI for this architecture and not
    # older than $Minimum (the latest version, or $null when it is unknown).
    # Candidates: Path, IsMsi, Signed, ProductName, Version, Source.
    param($Candidates, $Minimum, [string]$Arch)
    $ok = @($Candidates | Where-Object {
        $_ -and $_.IsMsi -and $_.Signed -and $_.Version -and (Test-ZmProductArch -ProductName $_.ProductName -Arch $Arch) -and
        (-not $Minimum -or (Compare-ZmVersion $_.Version $Minimum) -ge 0)
    })
    if ($ok.Count -eq 0) { return $null }
    $best = $ok[0]
    foreach ($c in $ok) { if ((Compare-ZmVersion $c.Version $best.Version) -gt 0) { $best = $c } }
    return $best
}

function Get-ZmMachinePlan {
    # What to do about the machine-wide copy. Machine: the machine copy
    # (Version, or $null when absent); UserOld: count of old per-user copies.
    param($Machine, $Target, [int]$UserOld, [bool]$InMeeting, [bool]$ForceClose, [bool]$InstallMachineWide)
    $need = $false
    if ($Machine) { $need = ((Compare-ZmVersion $Machine.Version $Target) -lt 0) }
    elseif ($UserOld -gt 0 -and $InstallMachineWide) { $need = $true }
    if (-not $need) { return 'None' }
    if ($InMeeting -and -not $ForceClose) { return 'DeferMeeting' }
    return 'Install'
}

function Get-ZmUserCopyAction {
    # One per-user copy, judged after the machine step.
    param($Version, $Target, [bool]$MachineCurrent, [bool]$Running, [bool]$KeepUserCopies)
    if ((Compare-ZmVersion $Version $Target) -ge 0) { return 'Current' }
    if (-not $MachineCurrent) { return 'ReportNoMachine' }
    if ($KeepUserCopies) { return 'Report' }
    if ($Running) { return 'DeferInUse' }
    return 'Remove'
}

function Get-ZmMachineArguments {
    param([string]$Msi, [string]$Log)
    $q = [char]34
    return ('/i ' + $q + $Msi + $q + ' /qn /norestart /l*v ' + $q + $Log + $q)
}

function Get-ZmMsiExitMeaning {
    param([string]$Code)
    switch ($Code) {
        ''      { return 'UNKNOWN (no exit code; the state check decides)' }
        '0'     { return 'success' }
        '3010'  { return 'success, reboot required' }
        '1602'  { return 'cancelled' }
        '1603'  { return 'fatal error during installation (see the msiexec log)' }
        '1618'  { return 'another installation is in progress' }
        '1625'  { return 'blocked by system policy' }
        '1638'  { return 'another version of this product is already installed' }
        '-1'    { return 'timed out; msiexec was stopped' }
        default { return 'unknown (look it up; do not assume)' }
    }
}

function Select-ZmRegistrationVersion {
    # Add/Remove version for a machine copy: the Zoom entry whose
    # InstallLocation is the folder, else the one whose name has the folder's
    # bitness ((64-bit) / ARM64 in Program Files, (32-bit) in Program Files (x86)).
    # Entries: DisplayName, DisplayVersion, Publisher, InstallLocation.
    param($Entries, [string]$Dir, [bool]$IsX86Dir)
    $zoom = @($Entries | Where-Object { $_ -and ('' + $_.DisplayName) -match '^Zoom' -and ('' + $_.Publisher) -match 'Zoom' })
    $want = $Dir.TrimEnd('\')
    foreach ($e in $zoom) {
        $loc = ('' + $e.InstallLocation).TrimEnd('\')
        if ($loc -and ($loc -ieq $want -or ($loc + '\bin') -ieq $want)) { return ('' + $e.DisplayVersion) }
    }
    foreach ($e in $zoom) {
        $n = '' + $e.DisplayName
        if ($IsX86Dir -and $n -match '\(32-bit\)') { return ('' + $e.DisplayVersion) }
        if (-not $IsX86Dir -and ($n -match '\(64-bit\)' -or $n -match '(?i)arm')) { return ('' + $e.DisplayVersion) }
    }
    return ''
}

function ConvertTo-ZmPackedGuid {
    # Windows Installer's registry form of a GUID ({3DC6B3F0-0AD7-4B51-AFA2-
    # 59605590EAC5} -> 0F3B6CD37DA015B4FA2A95065509AE5C). The same shuffle
    # turns a packed GUID back into plain hex. '' when not a GUID.
    param([string]$Guid)
    $h = ($Guid -replace '[{}-]', '').ToUpper()
    if ($h -notmatch '^[0-9A-F]{32}$') { return '' }
    $out = (-join $h.Substring(0, 8).ToCharArray()[7..0]) + (-join $h.Substring(8, 4).ToCharArray()[3..0]) + (-join $h.Substring(12, 4).ToCharArray()[3..0])
    for ($i = 16; $i -lt 32; $i += 2) { $out += ([string]$h[$i + 1] + [string]$h[$i]) }
    return $out
}

function ConvertFrom-ZmPackedGuid {
    param([string]$Packed)
    $h = ConvertTo-ZmPackedGuid -Guid $Packed
    if (-not $h) { return '' }
    return ('{' + $h.Substring(0, 8) + '-' + $h.Substring(8, 4) + '-' + $h.Substring(12, 4) + '-' + $h.Substring(16, 4) + '-' + $h.Substring(20, 12) + '}')
}

function Get-ZmProductArch {
    # Architecture of a registered Zoom Workplace product, from its name.
    param([string]$Name)
    if ($Name -match '\(32-bit\)') { return 'x86' }
    if ($Name -match '(?i)arm') { return 'arm64' }
    return 'x64'
}

function Test-ZmNeedsRepair {
    # Why a registered Zoom MSI must be repaired before the upgrade can remove
    # it ('' = it need not be). Without Zoom.exe its uninstall custom actions
    # have nothing to run; without the cached MSI in C:\Windows\Installer the
    # upgrade fails with Error 1714 / System Error 1612 (CSLT-217, 2026-12-17).
    param([bool]$ExeExists, [bool]$CacheExists)
    $why = @()
    if (-not $ExeExists) { $why += 'Zoom.exe is missing' }
    if (-not $CacheExists) { $why += 'its cached installer is missing' }
    return ($why -join ', ')
}

function Get-ZmSourceUrls {
    # cdn.zoom.us URLs that may hold a registered build's own MSI. The
    # registration has major.minor.build (7.0.38856) but the CDN folder needs
    # the patch too (7.0.5.38856), so patches 0..MaxPatch are tried; a patch
    # read from the registered package name (359321-ZoomInstallerFull_
    # 7.0.5.38856_x64.msi) goes first.
    param([string]$RegVersion, [string]$PackageName, [string]$Arch, [int]$MaxPatch)
    $v = ConvertTo-ZmVersion -Text $RegVersion
    if (-not $v -or $null -eq $v.Build) { return @() }
    $tail = '/x64/ZoomInstallerFull.msi'
    if ($Arch -eq 'x86') { $tail = '/ZoomInstallerFull.msi' }
    elseif ($Arch -eq 'arm64') { $tail = '/arm64/ZoomInstallerFull.msi' }
    $patches = @(0..$MaxPatch)
    if ($null -ne $v.Patch) { $patches = @($v.Patch) }
    elseif ($PackageName -match '(\d+)\.(\d+)\.(\d+)\.(\d+)') {
        $m = $matches
        if ([int]$m[1] -eq $v.Major -and [int]$m[2] -eq $v.Minor -and [int]$m[4] -eq $v.Build) {
            $first = [int]$m[3]
            $patches = @($first) + @($patches | Where-Object { $_ -ne $first })
        }
    }
    return @($patches | ForEach-Object { 'https://cdn.zoom.us/prod/' + $v.Major + '.' + $v.Minor + '.' + $_ + '.' + $v.Build + $tail })
}

function Get-ZmRepairArguments {
    # /fvomus: re-cache the package from this file (v), restore missing files
    # (o), machine and user registry (m, u), shortcuts (s). Windows accepts
    # the file only under the name it registered (SourceList PackageName).
    param([string]$Msi, [string]$Log)
    $q = [char]34
    return ('/fvomus ' + $q + $Msi + $q + ' /qn /norestart /l*v ' + $q + $Log + $q)
}

function Get-ZmOutcome {
    # Items (after): Scope, Version, Action, Result ('' | 'Failed' | 'Reboot').
    param($Items, $Target, [bool]$InstallerMissing, [bool]$NoFixedBuild, [bool]$TargetConfirmed)
    $all = @($Items | Where-Object { $_ })
    $old = @($all | Where-Object { (Compare-ZmVersion $_.Version $Target) -lt 0 })
    $failed = @($all | Where-Object { $_.Result -eq 'Failed' })
    $reboot = @($all | Where-Object { $_.Result -eq 'Reboot' })
    if ($all.Count -eq 0) { return [pscustomobject]@{ Exit = 0; Summary = 'Zoom Workplace is not installed.' } }
    if ($NoFixedBuild) { return [pscustomobject]@{ Exit = 2; Summary = '32-bit Windows: Zoom ships no 7.x build for it (the 32-bit line ended at 6.6). Uninstall Zoom or move the user to a 64-bit machine.' } }
    if ($InstallerMissing -and $old.Count -gt 0) { return [pscustomobject]@{ Exit = 1; Summary = 'No usable installer: allow zoom.us / cdn.zoom.us, or stage ZoomInstallerFull.msi (x64) as a Dependency File.' } }
    if ($failed.Count -gt 0) { return [pscustomobject]@{ Exit = 1; Summary = ('' + $failed.Count + ' step(s) failed. See the lines above.') } }
    if ($old.Count -gt 0) { return [pscustomobject]@{ Exit = 2; Summary = ('' + $old.Count + ' copy/copies still below ' + $Target.Text + ': meeting in progress, Zoom open in that user session, or a per-user copy was left. Re-run to confirm.') } }
    if (-not $TargetConfirmed) { return [pscustomobject]@{ Exit = 2; Summary = ('Every copy is at ' + $Target.Text + ' (from a staged MSI); the latest Zoom version could not be checked online.') } }
    if ($reboot.Count -gt 0) { return [pscustomobject]@{ Exit = 3010; Summary = ('Every copy is at ' + $Target.Text + '; a reboot finishes the install.') } }
    return [pscustomobject]@{ Exit = 0; Summary = ('Every copy is at ' + $Target.Text + ' (Zoom' + [char]39 + 's latest).') }
}

if ($env:ZOOM_UPDATE_DOTSOURCE -eq '1') { return }

if (Test-Needs64BitRelaunch -Is64BitOS ([Environment]::Is64BitOperatingSystem) -Is64BitProcess ([Environment]::Is64BitProcess)) {
    $ps64 = $env:WINDIR + '\Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path $ps64) {
        $relaunchArgs = Get-RelaunchArguments -ScriptPath $PSCommandPath -ForceClose $ForceClose -KeepUserCopies $KeepUserCopies -InstallMachineWide $InstallMachineWide -DryRun $DryRun
        & $ps64 @relaunchArgs
        exit $LASTEXITCODE
    }
}

$LogDir   = 'C:\Logs\CompoSecure'
$LogFile  = $LogDir + '\Zoom_' + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.log'
$StageDir = $env:ProgramData + '\CompoSecure\Zoom'
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }

function Write-Log {
    param([string]$Msg, [string]$Level = 'INFO')
    $line = '[' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '] [' + $Level + '] ' + $Msg
    Write-Host $line
    Add-Content -Path $LogFile -Value $line -ErrorAction SilentlyContinue
}

function Get-FileVersionText {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    $vi = (Get-Item -LiteralPath $Path).VersionInfo
    return ('' + $vi.FileMajorPart + '.' + $vi.FileMinorPart + '.' + $vi.FileBuildPart + '.' + $vi.FilePrivatePart)
}

function Get-UserProfiles {
    $out = @()
    Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue | ForEach-Object {
        $sid = $_.PSChildName
        if ($sid -notmatch '^S-1-5-21-[\d-]+$') { return }
        $path = [Environment]::ExpandEnvironmentVariables('' + (Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue).ProfileImagePath)
        if (-not $path) { return }
        $name = $sid
        try { $name = (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { }
        $out += [pscustomobject]@{ Sid = $sid; ProfilePath = $path; Name = $name }
    }
    return $out
}

function Get-ZmMachineRegistrations {
    $out = @()
    foreach ($base in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
        foreach ($k in @(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue)) {
            $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
            if (-not $p -or ('' + $p.DisplayName) -notmatch '^Zoom') { continue }
            $out += [pscustomobject]@{ DisplayName = ('' + $p.DisplayName); DisplayVersion = ('' + $p.DisplayVersion); Publisher = ('' + $p.Publisher); InstallLocation = ('' + $p.InstallLocation) }
        }
    }
    return $out
}

function Get-ZmUserRegistrationVersion {
    # The user's ZoomUMX entry, readable only while their hive is loaded
    # (signed in). '' otherwise.
    param([string]$Sid)
    $k = 'Registry::HKEY_USERS\' + $Sid + '\Software\Microsoft\Windows\CurrentVersion\Uninstall\ZoomUMX'
    $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
    if ($p) { return ('' + $p.DisplayVersion) }
    return ''
}

function Get-ZmMsiProducts {
    # Per-machine Zoom Workplace MSIs registered under Zoom's UpgradeCode,
    # with what a repair needs: product and package codes, the package name
    # Windows registered, and its cached copy.
    $out = @()
    $uc = Get-Item -LiteralPath ('HKLM:\SOFTWARE\Classes\Installer\UpgradeCodes\' + (ConvertTo-ZmPackedGuid -Guid $UpgradeCode)) -ErrorAction SilentlyContinue
    if (-not $uc) { return $out }
    foreach ($packed in @($uc.GetValueNames() | Where-Object { $_ -match '^[0-9A-Fa-f]{32}$' })) {
        $ip = Get-ItemProperty -LiteralPath ('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products\' + $packed + '\InstallProperties') -ErrorAction SilentlyContinue
        if (-not $ip) { continue }
        $pp = Get-ItemProperty -LiteralPath ('HKLM:\SOFTWARE\Classes\Installer\Products\' + $packed) -ErrorAction SilentlyContinue
        $src = Get-ItemProperty -LiteralPath ('HKLM:\SOFTWARE\Classes\Installer\Products\' + $packed + '\SourceList') -ErrorAction SilentlyContinue
        $name = '' + $ip.DisplayName
        $arch = Get-ZmProductArch -Name $name
        $dir = $(if ($arch -eq 'x86' -and ${env:ProgramFiles(x86)}) { ${env:ProgramFiles(x86)} + '\Zoom\bin' } else { $env:ProgramFiles + '\Zoom\bin' })
        $out += [pscustomobject]@{
            ProductCode = (ConvertFrom-ZmPackedGuid -Packed $packed); Name = $name; Version = ('' + $ip.DisplayVersion); Arch = $arch; Dir = $dir
            PackageCode = $(if ($pp) { '' + $pp.PackageCode } else { '' }); PackageName = $(if ($src) { '' + $src.PackageName } else { '' }); LocalPackage = ('' + $ip.LocalPackage)
        }
    }
    return $out
}

function Get-ZmInstalls {
    param($Profiles)
    $items = @()
    $regs = @(Get-ZmMachineRegistrations)
    $machineDirs = @([pscustomobject]@{ Dir = ($env:ProgramFiles + '\Zoom\bin'); X86 = $false })
    if (${env:ProgramFiles(x86)}) { $machineDirs += [pscustomobject]@{ Dir = (${env:ProgramFiles(x86)} + '\Zoom\bin'); X86 = $true } }
    foreach ($m in $machineDirs) {
        $exe = $m.Dir + '\Zoom.exe'
        if (-not (Test-Path -LiteralPath $exe)) { continue }
        $fv = Get-FileVersionText -Path $exe
        $rv = Select-ZmRegistrationVersion -Entries $regs -Dir $m.Dir -IsX86Dir $m.X86
        $v = Get-ZmReadVersion -FileVersion $fv -RegVersion $rv
        $items += [pscustomobject]@{ Scope = 'Machine'; Dir = $m.Dir; Version = $v; FileVersion = $fv; RegVersion = $rv; User = $null; Action = ''; Result = ''; Broken = $false }
    }
    foreach ($pr in @(Get-ZmMsiProducts)) {
        if (@($items | Where-Object { $_.Dir -ieq $pr.Dir }).Count -gt 0) { continue }
        $v = Get-ZmReadVersion -FileVersion '' -RegVersion $pr.Version
        $items += [pscustomobject]@{ Scope = 'Machine'; Dir = $pr.Dir; Version = $v; FileVersion = ''; RegVersion = $pr.Version; User = $null; Action = ''; Result = ''; Broken = $true }
    }
    foreach ($p in @($Profiles)) {
        $root = $p.ProfilePath + '\AppData\Roaming\Zoom'
        foreach ($d in @(Get-ChildItem -LiteralPath $root -Directory -Filter 'bin*' -ErrorAction SilentlyContinue)) {
            $exe = $d.FullName + '\Zoom.exe'
            if (-not (Test-Path -LiteralPath $exe)) { continue }
            $fv = Get-FileVersionText -Path $exe
            $rv = $(if ($d.Name -ieq 'bin') { Get-ZmUserRegistrationVersion -Sid $p.Sid } else { '' })
            $v = Get-ZmReadVersion -FileVersion $fv -RegVersion $rv
            $items += [pscustomobject]@{ Scope = 'User'; Dir = $d.FullName; Version = $v; FileVersion = $fv; RegVersion = $rv; User = $p; Action = ''; Result = '' }
        }
    }
    return $items
}

function Write-ZmInstalls {
    param($Items, $Target)
    if (@($Items).Count -eq 0) { Write-Log '  No Zoom Workplace found (no Zoom.exe in Program Files or any AppData\Roaming\Zoom\bin, and no Zoom Workplace MSI registered).'; return }
    foreach ($i in $Items) {
        $who = $(if ($i.User) { '  [' + $i.User.Name + ']' } else { '' })
        $ver = $(if ($i.Version) { $i.Version.Text } else { 'unreadable' })
        $src = ' (Zoom.exe ' + $(if ($i.FileVersion) { $i.FileVersion } else { '-' }) + ', Add/Remove ' + $(if ($i.RegVersion) { $i.RegVersion } else { '-' }) + ')'
        $state = ''
        if ($Target) { $state = $(if ($i.Version -and (Compare-ZmVersion $i.Version $Target) -ge 0) { '  ok' } else { '  OLD' }) }
        if ($i.Broken) { $src += ' -- registered, but its program files are gone' }
        Write-Log ('  ' + $i.Scope.PadRight(7) + ' ' + $i.Dir + '  ' + $ver + $src + $state + $who) -Level $(if ($state -eq '  OLD') { 'WARN' } else { 'INFO' })
    }
}

function Get-ZmProcesses {
    # Running Zoom / meeting processes with their path and owner SID.
    $out = @()
    $names = @($ZoomProcesses + $MeetingProcesses | ForEach-Object { 'Name = ' + [char]39 + $_ + '.exe' + [char]39 })
    foreach ($p in @(Get-CimInstance -ClassName Win32_Process -Filter ($names -join ' OR ') -ErrorAction SilentlyContinue)) {
        $sid = $null
        try { $sid = (Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid -ErrorAction Stop).Sid } catch { }
        $out += [pscustomobject]@{ Name = ('' + $p.Name) -replace '\.exe$', ''; Id = [int]$p.ProcessId; Sid = $sid; Path = ('' + $p.ExecutablePath) }
    }
    return $out
}

function Get-SignedInUsers {
    # SID -> DOMAIN\user for every interactive explorer.exe.
    $map = @{}
    $filter = 'Name = ' + [char]39 + 'explorer.exe' + [char]39
    foreach ($p in @(Get-CimInstance -ClassName Win32_Process -Filter $filter -ErrorAction SilentlyContinue)) {
        try {
            $sid = (Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid -ErrorAction Stop).Sid
            $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop
            if ($sid -and $o.User) { $map[$sid] = ($o.Domain + '\' + $o.User) }
        } catch { }
    }
    return $map
}

function Get-ZmLatestDownloadUrl {
    # Follows the latest link's redirects by hand (up to 5) to the
    # cdn.zoom.us/prod/<version>/ URL. '' when it cannot be read.
    param([string]$Url)
    $u = $Url
    for ($hop = 0; $hop -lt 5; $hop++) {
        if (Get-ZmVersionFromUrl -Url $u) { return $u }
        $resp = $null
        try {
            $req = [System.Net.HttpWebRequest]::Create($u)
            $req.Method = 'HEAD'
            $req.AllowAutoRedirect = $false
            $req.Timeout = 60000
            $req.UserAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'
            $resp = $req.GetResponse()
            $loc = '' + $resp.Headers['Location']
        } catch [System.Net.WebException] {
            $loc = ''
            if ($_.Exception.Response) { $loc = '' + $_.Exception.Response.Headers['Location'] }
            if (-not $loc) { Write-Log ('    ' + $u + ' : ' + $_.Exception.Message) -Level WARN; return '' }
        } finally {
            if ($resp) { $resp.Close() }
        }
        if (-not $loc) { return '' }
        $u = ([Uri]::new([Uri]$u, $loc)).AbsoluteUri
    }
    return ''
}

function Get-MsiProperty {
    param([string]$Path, [string]$Name)
    $installer = $null; $db = $null; $view = $null; $rec = $null
    try {
        $installer = New-Object -ComObject WindowsInstaller.Installer
        $db = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @($Path, 0))
        $sql = 'SELECT Value FROM Property WHERE Property = ' + [char]39 + $Name + [char]39
        $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @($sql))
        $null = $view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
        $rec = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
        if (-not $rec) { return '' }
        return ('' + $rec.GetType().InvokeMember('StringData', 'GetProperty', $null, $rec, @(1)))
    } catch {
        return ''
    } finally {
        if ($view) { try { $null = $view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null) } catch { } }
        foreach ($o in @($rec, $view, $db, $installer)) { if ($o) { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($o) } }
    }
}

function Get-MsiPackageCode {
    # Summary information property 9 (revision number) is the package code.
    param([string]$Path)
    $installer = $null; $si = $null
    try {
        $installer = New-Object -ComObject WindowsInstaller.Installer
        $si = $installer.GetType().InvokeMember('SummaryInformation', 'GetProperty', $null, $installer, @($Path, 0))
        return ('' + $si.GetType().InvokeMember('Property', 'GetProperty', $null, $si, @(9)))
    } catch {
        return ''
    } finally {
        foreach ($o in @($si, $installer)) { if ($o) { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($o) } }
    }
}

function Test-ZmUrlExists {
    # HEAD: cdn.zoom.us answers 403 for a build folder it does not have.
    param([string]$Url)
    $resp = $null
    try {
        $req = [System.Net.HttpWebRequest]::Create($Url)
        $req.Method = 'HEAD'
        $req.Timeout = 30000
        $req.UserAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'
        $resp = $req.GetResponse()
        return ([int]$resp.StatusCode -eq 200)
    } catch {
        return $false
    } finally {
        if ($resp) { $resp.Close() }
    }
}

function Repair-ZmProduct {
    # Repairs a broken registered Zoom MSI from its own build's installer so
    # the upgrade can remove it. Returns $true when the repair succeeded.
    param($Product, [string]$Reason)
    Write-Log ('  ' + $Product.Name + ' ' + $Product.Version + ' ' + $Product.ProductCode + ': ' + $Reason + '.') -Level WARN
    Write-Log '    The upgrade cannot remove it like this (Error 1714 / 1612). Repairing it from its original installer first.' -Level WARN
    $dir = $StageDir + '\repair'
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $name = $(if ($Product.PackageName) { $Product.PackageName } else { 'ZoomInstallerFull.msi' })
    $path = $dir + '\' + $name
    foreach ($u in @(Get-ZmSourceUrls -RegVersion $Product.Version -PackageName $Product.PackageName -Arch $Product.Arch -MaxPatch $MaxSourcePatch)) {
        if (-not (Test-ZmUrlExists -Url $u)) { continue }
        Write-Log ('    Download: ' + $u + ' -> ' + $path)
        try {
            Invoke-WebRequest -Uri $u -OutFile $path -UseBasicParsing -TimeoutSec $DownloadTimeoutSeconds -UserAgent 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'
        } catch {
            Write-Log ('    Download failed: ' + $_.Exception.Message) -Level WARN
            Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
            continue
        }
        $c = Get-InstallerCandidate -Path $path -Source 'repair'
        $pc = Get-MsiProperty -Path $path -Name 'ProductCode'
        $pkg = ConvertTo-ZmPackedGuid -Guid (Get-MsiPackageCode -Path $path)
        if (-not ($c.IsMsi -and $c.Signed -and $pc -ieq $Product.ProductCode -and $pkg -ieq $Product.PackageCode)) {
            Write-Log ('    Not the registered build (product ' + $pc + ', package ' + $pkg + '; registered ' + $Product.ProductCode + ', ' + $Product.PackageCode + ').') -Level WARN
            Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
            continue
        }
        $log = $LogFile -replace '\.log$', '_repair.log'
        $rc = Invoke-Msi -Arguments (Get-ZmRepairArguments -Msi $path -Log $log)
        $ok = ($rc -eq '0' -or $rc -eq '3010')
        Write-Log ('    Repair exit ' + $(if ($rc) { $rc } else { '(blank)' }) + ': ' + (Get-ZmMsiExitMeaning -Code $rc) + ' (log: ' + $log + ')') -Level $(if ($ok) { 'INFO' } else { 'ERROR' })
        return $ok
    }
    Write-Log ('    No installer for ' + $Product.Name + ' ' + $Product.Version + ' was found on cdn.zoom.us (patches 0-' + $MaxSourcePatch + ').') -Level ERROR
    return $false
}

function Get-InstallerCandidate {
    param([string]$Path, [string]$Source)
    $bytes = New-Object byte[] 8
    $fs = [IO.File]::OpenRead($Path)
    try { $null = $fs.Read($bytes, 0, 8) } finally { $fs.Close() }
    $isMsi = Test-ZmMsiHeader -Bytes $bytes
    $c = [pscustomobject]@{ Path = $Path; IsMsi = $isMsi; Signed = $false; ProductName = ''; Version = $null; Source = $Source }
    if (-not $isMsi) {
        Write-Log ('    ' + $Path + ' : not an MSI (' + (Get-Item -LiteralPath $Path).Length + ' bytes)') -Level WARN
        return $c
    }
    $sig = Get-AuthenticodeSignature -FilePath $Path
    $subject = $(if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' })
    $c.Signed = Test-ZmSigner -Status ('' + $sig.Status) -Subject $subject
    $c.ProductName = Get-MsiProperty -Path $Path -Name 'ProductName'
    $c.Version = ConvertTo-ZmVersion -Text (Get-MsiProperty -Path $Path -Name 'ProductVersion')
    $vt = $(if ($c.Version) { $c.Version.Text } else { '?' })
    Write-Log ('    ' + $Path + ' : ' + $c.ProductName + ' ' + $vt + ', signature ' + $sig.Status + $(if ($c.Signed) { '' } else { ' ' + $subject }))
    return $c
}

function Get-ZmInstaller {
    # Returns Path, Version (MSI form), Source, or $null.
    param([string]$Arch, [string]$DownloadUrl, $Latest)
    if (-not (Test-Path $StageDir)) { New-Item -ItemType Directory -Path $StageDir -Force | Out-Null }
    $candidates = @()
    if ($DownloadUrl) {
        $dl = $StageDir + '\ZoomInstallerFull_' + (Get-ZmVersionFromUrl -Url $DownloadUrl) + '_' + $Arch + '.msi'
        if (Test-Path -LiteralPath $dl) {
            Write-Log ('  Cached: ' + $dl)
            $c = Get-InstallerCandidate -Path $dl -Source 'cache'
            if ($c.Signed -and $c.IsMsi) { $candidates += $c } else { Remove-Item -LiteralPath $dl -Force -ErrorAction SilentlyContinue }
        }
        if ($candidates.Count -eq 0) {
            Write-Log ('  Download: ' + $DownloadUrl)
            foreach ($attempt in 1..2) {
                try {
                    Invoke-WebRequest -Uri $DownloadUrl -OutFile $dl -UseBasicParsing -TimeoutSec $DownloadTimeoutSeconds -UserAgent 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'
                    $candidates += (Get-InstallerCandidate -Path $dl -Source 'download')
                    break
                } catch {
                    $ex = $_.Exception; $msgs = @()
                    while ($ex) { $msgs += $ex.Message; $ex = $ex.InnerException }
                    Write-Log ('    Download attempt ' + $attempt + ' of 2 failed: ' + ($msgs -join ' | ')) -Level WARN
                    Remove-Item -LiteralPath $dl -Force -ErrorAction SilentlyContinue
                }
            }
        }
    }
    foreach ($d in @(@($PSScriptRoot, 'C:\') | Where-Object { $_ } | Sort-Object -Unique)) {
        foreach ($f in @(Get-ChildItem -LiteralPath $d -Filter 'ZoomInstallerFull*.msi' -File -ErrorAction SilentlyContinue)) {
            Write-Log ('  Staged: ' + $f.FullName)
            $candidates += (Get-InstallerCandidate -Path $f.FullName -Source 'staged')
        }
    }
    $pick = Select-ZmInstaller -Candidates $candidates -Minimum $Latest -Arch $Arch
    Get-ChildItem -LiteralPath $StageDir -Filter 'ZoomInstallerFull_*.msi' -File -ErrorAction SilentlyContinue |
        Where-Object { -not $pick -or $_.FullName -ne $pick.Path } | Remove-Item -Force -ErrorAction SilentlyContinue
    return $pick
}

function Invoke-Msi {
    # Full path + -NoNewWindow: a bare msiexec.exe goes through ShellExecute
    # under EC SYSTEM and fails. 1618 = installer busy, retry. Returns the
    # exit code as text, '' when blank, '-1' on timeout.
    param([string]$Arguments)
    $msiexec = $env:SystemRoot + '\System32\msiexec.exe'
    $code = ''
    foreach ($attempt in 1..4) {
        $p = Start-Process -FilePath $msiexec -ArgumentList $Arguments -PassThru -NoNewWindow
        $null = $p.Handle
        if (-not $p.WaitForExit($MsiTimeoutSeconds * 1000)) {
            Write-Log ('    msiexec still running after ' + $MsiTimeoutSeconds + 's; stopping it.') -Level ERROR
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
            return '-1'
        }
        $p.WaitForExit()
        $code = '' + $p.ExitCode
        if ($code -ne '1618') { return $code }
        Write-Log ('    1618 = installer busy. Waiting ' + (30 * $attempt) + 's, retry ' + $attempt + '/4...') -Level WARN
        Start-Sleep -Seconds (30 * $attempt)
    }
    return $code
}

function Start-ZmForUser {
    # Reopens Zoom in a signed-in user session after it was closed for the
    # install. Best effort: a one-time interactive task that is not awaited.
    param([string]$Account, [string]$Exe)
    $name = 'CompoSecure-ZoomReopen-' + ([guid]::NewGuid().ToString('N').Substring(0, 8))
    try {
        $action = New-ScheduledTaskAction -Execute $Exe
        $principal = New-ScheduledTaskPrincipal -UserId $Account -LogonType Interactive -RunLevel Limited
        Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Force | Out-Null
        Start-ScheduledTask -TaskName $name
        Start-Sleep -Seconds 5
        Write-Log ('    Reopened Zoom for ' + $Account + '.')
    } catch {
        Write-Log ('    Could not reopen Zoom for ' + $Account + ': ' + $_.Exception.Message) -Level WARN
    } finally {
        Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
    }
}

function Remove-ZmUserCopy {
    # Deletes one per-user bin folder, and the user's ZoomUMX entry when it is
    # the main bin folder and their hive is loaded. The data folder is kept.
    param($Item)
    Remove-Item -LiteralPath $Item.Dir -Recurse -Force -ErrorAction Stop
    Write-Log ('    Removed ' + $Item.Dir)
    if ((Split-Path -Leaf $Item.Dir) -ieq 'bin') {
        $k = 'Registry::HKEY_USERS\' + $Item.User.Sid + '\Software\Microsoft\Windows\CurrentVersion\Uninstall\ZoomUMX'
        if (Test-Path -LiteralPath $k) {
            Remove-Item -LiteralPath $k -Recurse -Force -ErrorAction SilentlyContinue
            Write-Log ('    Removed the Add/Remove entry ZoomUMX for ' + $Item.User.Name)
        } else {
            Write-Log ('    ' + $Item.User.Name + ' is not signed in: their ZoomUMX Add/Remove entry (if any) stays until Zoom is next opened.')
        }
    }
}

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$arch = Get-ZmArch -ProcArch $env:PROCESSOR_ARCHITECTURE -ProcArchW6432 $env:PROCESSOR_ARCHITEW6432

Write-Log '=============================================='
Write-Log ' Zoom Workplace -- update to the latest release'
Write-Log (' Host               : ' + $env:COMPUTERNAME + ' (' + $arch + ')')
Write-Log (' ForceClose         : ' + $ForceClose)
Write-Log (' KeepUserCopies     : ' + $KeepUserCopies)
Write-Log (' InstallMachineWide : ' + $InstallMachineWide)
Write-Log (' DryRun             : ' + $DryRun)
if ($MyInvocation.Line) { Write-Log (' Invoked as         : ' + $MyInvocation.Line.Trim()) }
Write-Log '=============================================='

Write-Log ''
Write-Log '[1/5] Inventory'
$profiles = @(Get-UserProfiles)
$items = @(Get-ZmInstalls -Profiles $profiles)
Write-ZmInstalls -Items $items -Target $null
if ($items.Count -eq 0) {
    Write-Log ''
    Write-Log 'Zoom Workplace is not installed. Nothing to do.'
    Write-Log '=============================================='
    exit 0
}

Write-Log ''
Write-Log '[2/5] Latest version and installer'
$latestUrl = Get-ZmLatestUrl -Arch $arch
if (-not $latestUrl) {
    $o = Get-ZmOutcome -Items $items -Target (ConvertTo-ZmVersion -Text '7.0') -InstallerMissing $false -NoFixedBuild $true -TargetConfirmed $false
    Write-Log $o.Summary -Level WARN
    Write-Log '=============================================='
    exit $o.Exit
}
$dlUrl = Get-ZmLatestDownloadUrl -Url $latestUrl
$latestText = Get-ZmVersionFromUrl -Url $dlUrl
$latest = $(if ($latestText) { ConvertTo-ZmVersion -Text $latestText } else { $null })
if ($latest) { Write-Log ('  Latest: ' + $latest.Text + '  (' + $dlUrl + ')') }
else { Write-Log ('  Could not read the latest version from ' + $latestUrl + '; only a staged MSI can be used.') -Level WARN }

$machine = @($items | Where-Object { $_.Scope -eq 'Machine' })
$userItems = @($items | Where-Object { $_.Scope -eq 'User' })
if ($latest) {
    $oldNow = @($items | Where-Object { -not $_.Version -or (Compare-ZmVersion $_.Version $latest) -lt 0 })
    if ($oldNow.Count -eq 0) {
        Write-ZmInstalls -Items $items -Target $latest
        $o = Get-ZmOutcome -Items $items -Target $latest -InstallerMissing $false -NoFixedBuild $false -TargetConfirmed $true
        Write-Log ''
        Write-Log $o.Summary
        Write-Log '=============================================='
        exit $o.Exit
    }
}

$needMsi = ($machine.Count -gt 0 -or $InstallMachineWide)
$msi = $null
if ($needMsi) {
    $msi = Get-ZmInstaller -Arch $arch -DownloadUrl $dlUrl -Latest $latest
    if ($msi) { Write-Log ('  Using ' + $msi.Path + ' (' + $msi.Version.Text + ', ' + $msi.Source + ')') }
}
$target = $(if ($latest) { $latest } elseif ($msi) { $msi.Version } else { $null })
if (-not $target -and -not $needMsi) {
    Write-Log '  Only per-user copies, and the latest version could not be read: nothing judged.' -Level WARN
    Write-Log 'Latest Zoom version unknown; per-user copies were not checked. Re-run when zoom.us is reachable.' -Level WARN
    Write-Log '=============================================='
    exit 2
}
if (-not $target) {
    Write-Log '  No latest version and no usable staged MSI.' -Level ERROR
    $o = Get-ZmOutcome -Items $items -Target (ConvertTo-ZmVersion -Text '999.0') -InstallerMissing $true -NoFixedBuild $false -TargetConfirmed $false
    Write-Log $o.Summary -Level ERROR
    Write-Log '=============================================='
    exit $o.Exit
}
Write-ZmInstalls -Items $items -Target $target
if ($needMsi -and -not $msi) {
    Write-Log ('  No Zoom-signed ' + $arch + ' MSI at ' + $target.Text + ' or later was found.') -Level ERROR
    $o = Get-ZmOutcome -Items $items -Target $target -InstallerMissing $true -NoFixedBuild $false -TargetConfirmed ([bool]$latest)
    Write-Log $o.Summary -Level ERROR
    Write-Log '=============================================='
    exit $o.Exit
}

Write-Log ''
Write-Log '[3/5] Machine-wide copy'
$procs = @(Get-ZmProcesses)
$meeting = @($procs | Where-Object { $MeetingProcesses -contains $_.Name })
$userOld = @($userItems | Where-Object { -not $_.Version -or (Compare-ZmVersion $_.Version $target) -lt 0 }).Count
$machineItem = $(if ($machine.Count -gt 0) { $machine[0] } else { $null })
foreach ($m in $machine) { if ((Compare-ZmVersion $m.Version $machineItem.Version) -lt 0) { $machineItem = $m } }
$plan = Get-ZmMachinePlan -Machine $machineItem -Target $target -UserOld $userOld -InMeeting ($meeting.Count -gt 0) -ForceClose ([bool]$ForceClose) -InstallMachineWide ([bool]$InstallMachineWide)
$machineResult = ''
$reopen = @()
switch ($plan) {
    'None' {
        if ($machineItem) { Write-Log ('  ' + $machineItem.Dir + ' is current.') }
        elseif ($userOld -gt 0) { Write-Log '  No machine-wide copy; per-user copies are handled in step 4 (pass -InstallMachineWide to install one).' }
    }
    'DeferMeeting' {
        Write-Log ('  A meeting is in progress (' + (($meeting | ForEach-Object { $_.Name + ' PID ' + $_.Id }) -join ', ') + '). Not installing;') -Level WARN
        Write-Log '  re-run after the meeting, or pass -ForceClose.' -Level WARN
    }
    'Install' {
        $from = $(if ($machineItem) { $machineItem.Version.Text } else { 'none' })
        Write-Log ('  ' + $from + ' -> ' + $msi.Version.Text)
        $repairs = @()
        foreach ($pr in @(Get-ZmMsiProducts)) {
            $prVer = ConvertTo-ZmVersion -Text $pr.Version
            if ($prVer -and (Compare-ZmVersion $prVer $target) -ge 0) { continue }
            $why = Test-ZmNeedsRepair -ExeExists (Test-Path -LiteralPath ($pr.Dir + '\Zoom.exe')) -CacheExists ([bool]($pr.LocalPackage -and (Test-Path -LiteralPath $pr.LocalPackage)))
            if ($why) { $repairs += [pscustomobject]@{ Product = $pr; Reason = $why } }
        }
        if ($DryRun) {
            foreach ($r in $repairs) { Write-Log ('  [DRYRUN] would first repair ' + $r.Product.Name + ' ' + $r.Product.Version + ' (' + $r.Reason + ') from its original installer.') }
            Write-Log '  [DRYRUN] would close Zoom and run msiexec.'
        } else {
            $signedIn = Get-SignedInUsers
            foreach ($p in $procs) {
                if ($ZoomProcesses -contains $p.Name -and $p.Sid -and $signedIn.ContainsKey($p.Sid) -and $p.Path -notmatch '\\AppData\\') { $reopen += $signedIn[$p.Sid] }
                $why = $(if ($meeting.Count -gt 0) { ' -- -ForceClose, ends the meeting' } else { ' -- no meeting in progress' })
                Write-Log ('    Closing ' + $p.Name + ' (PID ' + $p.Id + ')' + $why + '.') -Level WARN
                Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
            }
            if ($procs.Count -gt 0) { Start-Sleep -Seconds 3 }
            foreach ($r in $repairs) {
                if (-not (Repair-ZmProduct -Product $r.Product -Reason $r.Reason)) { $machineResult = 'Failed' }
            }
            if ($machineResult -eq 'Failed') {
                Write-Log '  Not upgrading: it would fail the same way. Repair or remove the old Zoom registration by hand (see docs/SCRIPT-ARGUMENTS.md).' -Level ERROR
            } else {
                $log = $LogFile -replace '\.log$', '_msiexec.log'
                $rc = Invoke-Msi -Arguments (Get-ZmMachineArguments -Msi $msi.Path -Log $log)
                Write-Log ('    msiexec exit ' + $(if ($rc) { $rc } else { '(blank)' }) + ': ' + (Get-ZmMsiExitMeaning -Code $rc) + ' (log: ' + $log + ')') -Level $(if ($rc -eq '0' -or $rc -eq '3010') { 'INFO' } else { 'WARN' })
                if ($rc -eq '3010') { $machineResult = 'Reboot' } elseif ($rc -ne '0') { $machineResult = 'Failed' }
            }
            Remove-Item -LiteralPath ($StageDir + '\repair') -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    default { throw ('Unhandled plan ' + $plan) }
}

Write-Log ''
Write-Log '[4/5] Per-user copies'
Start-Sleep -Seconds 2
$now = @(Get-ZmInstalls -Profiles $profiles)
$machineNow = @($now | Where-Object { $_.Scope -eq 'Machine' })
$machineCurrent = ($machineNow.Count -gt 0 -and @($machineNow | Where-Object { -not $_.Version -or (Compare-ZmVersion $_.Version $target) -lt 0 }).Count -eq 0)
if ($DryRun -and $plan -eq 'Install') { $machineCurrent = $true }
$procs = @(Get-ZmProcesses)
$userResults = @{}
$anyUser = $false
foreach ($u in @($now | Where-Object { $_.Scope -eq 'User' })) {
    $anyUser = $true
    $running = @($procs | Where-Object { $_.Path -and $_.Path.StartsWith($u.Dir + '\', [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
    $ver = $(if ($u.Version) { $u.Version } else { ConvertTo-ZmVersion -Text '0.0' })
    $u.Action = Get-ZmUserCopyAction -Version $ver -Target $target -MachineCurrent $machineCurrent -Running $running -KeepUserCopies ([bool]$KeepUserCopies)
    $label = $u.Dir + ' [' + $u.User.Name + ']'
    switch ($u.Action) {
        'Current'         { Write-Log ('  ' + $label + ' is current.') }
        'ReportNoMachine' { Write-Log ('  ' + $label + ' is old and there is no current machine-wide copy. Zoom updates it when ' + $u.User.Name + ' opens Zoom; or re-run with -InstallMachineWide.') -Level WARN }
        'Report'          { Write-Log ('  ' + $label + ' is old (-KeepUserCopies: left in place).') -Level WARN }
        'DeferInUse'      { Write-Log ('  ' + $label + ' is old but Zoom is running from it; removed on a later run.') -Level WARN }
        'Remove'          {
            if ($DryRun) { Write-Log ('  [DRYRUN] would remove ' + $label + ' (machine-wide copy is current).') }
            else {
                try { Remove-ZmUserCopy -Item $u } catch { Write-Log ('    FAILED to remove ' + $u.Dir + ': ' + $_.Exception.Message) -Level ERROR; $userResults[$u.Dir] = 'Failed' }
            }
        }
        default           { throw ('Unhandled action ' + $u.Action) }
    }
}
if (-not $anyUser) { Write-Log '  None.' }

if ($DryRun) {
    Write-Log '=============================================='
    exit 0
}

foreach ($acct in @($reopen | Sort-Object -Unique)) {
    $exe = @($machineNow | Where-Object { $_.Dir -like ($env:ProgramFiles + '*') })[0]
    if ($exe) { Start-ZmForUser -Account $acct -Exe ($exe.Dir + '\Zoom.exe') }
}

Write-Log ''
Write-Log '[5/5] Verification'
$after = @(Get-ZmInstalls -Profiles $profiles)
foreach ($a in $after) {
    if (-not $a.Version) { $a.Version = ConvertTo-ZmVersion -Text '0.0' }
    if ($a.Scope -eq 'Machine') { $a.Result = $machineResult }
    elseif ($userResults.ContainsKey($a.Dir)) { $a.Result = $userResults[$a.Dir] }
    if ($a.Result -eq 'Failed' -and (Compare-ZmVersion $a.Version $target) -ge 0) { $a.Result = '' }
}
Write-ZmInstalls -Items $after -Target $target
if ($machineResult -eq 'Failed' -and @($after | Where-Object { $_.Scope -eq 'Machine' }).Count -eq 0) {
    $after += [pscustomobject]@{ Scope = 'Machine'; Dir = ''; Version = (ConvertTo-ZmVersion -Text '0.0'); Result = 'Failed' }
}
$o = Get-ZmOutcome -Items $after -Target $target -InstallerMissing $false -NoFixedBuild $false -TargetConfirmed ([bool]$latest)
if ($msi -and $msi.Source -eq 'staged') { Write-Log ('  Installed from a staged file: ' + $msi.Path + ' (patch level not checked online).') -Level WARN }
Write-Log ''
Write-Log $o.Summary -Level $(if ($o.Exit -eq 0) { 'INFO' } elseif ($o.Exit -eq 1) { 'ERROR' } else { 'WARN' })
if ($o.Exit -eq 0 -or $o.Exit -eq 3010) { Write-Log 'Re-run a Nessus scan to confirm the Zoom findings clear.' }
Write-Log '=============================================='
exit $o.Exit
