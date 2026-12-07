<#
.SYNOPSIS
    Remediation: Microsoft Visual Studio security updates (v3).
    Nessus plugins 375491 (Brotli decoder, CVE-2026-111497: 15.9 < 15.9.84,
    16.11 < 16.11.61, 17.14 < 17.14.43, 18.x < 18.11.2), 344292 (September
    2026, 17.14 < 17.14.40) and 338059 (August 2026, 17.14 < 17.14.38).
    Older plugins 307350/307351/307352/314647/298992 are covered by the same
    floors.

.DESCRIPTION
    Tenable reports each instance by its devenv.exe and the instance build
    (installationVersion), against a fixed DISPLAY version:
      cspc-100  ...\Microsoft Visual Studio\18\Community\...\devenv.exe
                Installed version : 18.3.11520.95    Fixed version : 18.11.2
      cslt-135  ...(x86)\Microsoft Visual Studio\2017\Professional\...\devenv.exe
                Installed version : 15.9.36631.12    Fixed version : 15.9.84
      cslt-174  ...\Microsoft Visual Studio\2022\Professional\...\devenv.exe
                Installed version : 17.14.37301.10   Fixed version : 17.14.38 / 17.14.40
    A build number (37301) cannot be compared with a display version (38),
    so every comparison here uses the catalog productDisplayVersion vswhere
    reports; the build is logged beside it.

    Required (display) version per line, the highest across the plugins:
      VS 2017 (15.x) 15.9.84   VS 2019 (16.x) 16.11.61
      VS 2022 (17.x) 17.14.43  VS 2026 (18.x) 18.11.2
    Microsoft's channels on 2026-12-07 (aka.ms/vs/<n>/<channel>/channel):
      15/release 15.9.85   16/release 16.11.63   17/release 17.14.45
      18/stable  18.12.1   -> an update on each of these clears the plugins.
      17/release.ltsc.17.12 17.12.22, 17/release.ltsc.17.10 17.10.21 -> an
      LTSC instance cannot reach 17.14.43 on its own channel; it needs
      -MoveToReleaseChannel. Both LTSC channels are out of support.
    VS 2015 and older are not in these plugins, have no setup engine and are
    out of support; they are logged and never change the exit code.

      1. Inventory: vswhere -all -prerelease -products * (Build Tools and
         Test Agent are only listed with -products *), plus vswhere -legacy
         for VS 2015 and older. For each instance, read the version its own
         channel serves today from the channel manifest.
      2. Update the Visual Studio Installer itself: the channel's
         bootstrapper (aka.ms/vs/<n>/<channel>/vs_<edition>.exe, signed by
         Microsoft, or a staged vs_*.exe beside the script or in C:\) with
         --update --quiet --wait.
      3. Per instance below its channel: setup.exe update --installPath
         <path> --quiet --norestart. Waits for other installer processes
         first and retries 1001/1618 (installer busy) and connectivity
         failures. An instance whose devenv.exe is running is deferred
         unless -ForceCloseVS. A run that outlives its time limit is left
         running, not killed (killing setup mid-update breaks the instance).
      4. Verify with a fresh vswhere: before and after display version and
         build per instance, against the required version.

.PARAMETER ForceCloseVS
    Close a running devenv.exe for an instance and pass --force so the
    installer closes other VS processes. WARNING: unsaved work is lost.

.PARAMETER MoveToReleaseChannel
    When an instance's channel (LTSC or a stale offline layout) cannot reach
    the required version but the major's release channel can, update it with
    --channelUri set to the release channel (17 -> aka.ms/vs/17/release).

.PARAMETER DryRun
    Report instances, channel versions and intended actions; change nothing.

.NOTES
    Deploy via Endpoint Central (SYSTEM), bare switches only. The 32-bit EC
    agent is relaunched into 64-bit PowerShell. Needs download.visualstudio.
    microsoft.com and aka.ms. Each instance update typically takes 10-60 min.
    Log: C:\Logs\CompoSecure\VSUpdate_<timestamp>.log. The bootstrapper's and
    setup.exe's own stdout/stderr (hundreds of Preparing / not applicable /
    telemetry lines) go to VSUpdate_<timestamp>_installer-output.log, not the
    console; a failed exit (not 0, 3010, 1641), or exit 0 with the version unchanged, prints its
    last 20 error/warning lines and that path. The installer's dd_*.log files
    from a failed step are copied to VSUpdate_<timestamp>_ddlogs\.
    Exit: 0 = every instance at or above its required version (or none
          installed); 3010 = same, a reboot finishes it; 2 = an instance is
          still below: VS was running, the installer stayed busy or is still
          running, or its channel cannot reach the fix; re-run or see the
          summary; 1 = an update failed or the installer is missing.
    EC success codes 0,3010.
#>

[CmdletBinding()]
param(
    [switch]$ForceCloseVS,
    [switch]$MoveToReleaseChannel,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$Q = [char]34
$InstallerUpdateTimeoutMinutes = 20
$InstanceTimeoutMinutes = 90
$InstallerIdleWaitMinutes = 15
$BusyAttempts = 3
$RunBudgetMinutes = 240

$FixedVersions = @{
    15 = '15.9.84'
    16 = '16.11.61'
    17 = '17.14.43'
    18 = '18.11.2'
}
$ReleaseChannels = @{
    15 = 'https://aka.ms/vs/15/release/channel'
    16 = 'https://aka.ms/vs/16/release/channel'
    17 = 'https://aka.ms/vs/17/release/channel'
    18 = 'https://aka.ms/vs/18/stable/channel'
}
$LegacyNames = @{ 14 = '2015'; 12 = '2013'; 11 = '2012'; 10 = '2010' }

# Class: Success | Reboot | Busy | InUse | Network | Failed. Source: Microsoft
# Learn, Use command-line parameters to install Visual Studio (exit codes).
$VsExitCodes = @{
    0           = @('Success', 'success')
    3010        = @('Reboot', 'success; a reboot is required before VS can be used')
    1641        = @('Reboot', 'success; a reboot was started')
    740         = @('Failed', 'elevation required')
    1001        = @('Busy', 'the Visual Studio Installer is already running')
    1003        = @('InUse', 'Visual Studio is in use')
    1602        = @('Failed', 'cancelled')
    1618        = @('Busy', 'another installation is running')
    5003        = @('Network', 'the bootstrapper could not download the installer')
    5004        = @('Failed', 'cancelled')
    5005        = @('Failed', 'command-line parse error')
    5007        = @('Failed', 'blocked: the computer does not meet the requirements (the dd_ log names the failed check)')
    8001        = @('Failed', 'ARM machine check failure')
    8002        = @('Failed', 'background download precheck failure')
    8003        = @('Failed', 'a selected component is out of support')
    8004        = @('Failed', 'target directory failure')
    8005        = @('Failed', 'verifying source payloads failed')
    8006        = @('InUse', 'Visual Studio processes are running')
    8010        = @('Failed', 'operating system not supported')
    -1073720687 = @('Network', 'connectivity failure (proxy / Zscaler / CDN blocked?)')
    -1073741510 = @('Failed', 'the installer was terminated')
}

function Test-Needs64BitRelaunch {
    param([bool]$Is64BitOS, [bool]$Is64BitProcess)
    return ($Is64BitOS -and -not $Is64BitProcess)
}

function Get-RelaunchArguments {
    param([string]$ScriptPath, [bool]$ForceCloseVS, [bool]$MoveToReleaseChannel, [bool]$DryRun)
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ScriptPath)
    if ($ForceCloseVS) { $a += '-ForceCloseVS' }
    if ($MoveToReleaseChannel) { $a += '-MoveToReleaseChannel' }
    if ($DryRun) { $a += '-DryRun' }
    return $a
}

function ConvertTo-VsVersion {
    # '17.14.38', '17.14.37301.10', '18.0.0 Insiders [11010.157]' -> 4-part
    # [version] (so 17.14.38 equals 17.14.38.0); $null when unreadable.
    param([string]$Text)
    if ($Text -match '^\s*(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?') {
        $maj = $matches[1]; $min = $matches[2]
        $b = $(if ($matches[3]) { $matches[3] } else { '0' })
        $r = $(if ($matches[4]) { $matches[4] } else { '0' })
        return [version]($maj + '.' + $min + '.' + $b + '.' + $r)
    }
    return $null
}

function Get-VsFixedVersion {
    param([int]$Major)
    if ($FixedVersions.ContainsKey($Major)) { return (ConvertTo-VsVersion -Text $FixedVersions[$Major]) }
    return $null
}

function Get-VsEdition {
    # Microsoft.VisualStudio.Product.Professional -> professional
    param([string]$ProductId)
    if ($ProductId -match '^Microsoft\.VisualStudio\.Product\.([A-Za-z]+)$') { return $matches[1].ToLowerInvariant() }
    return ''
}

function Get-VsDisplayVersionText {
    param($Raw)
    $cat = $Raw.catalog
    if ($cat -and $cat.productDisplayVersion) { return ('' + $cat.productDisplayVersion) }
    if ($cat -and $cat.productSemanticVersion) { return ('' + $cat.productSemanticVersion).Split('+')[0] }
    if (('' + $Raw.installationName) -match '/([^+]+)') { return $matches[1] }
    return ''
}

function ConvertTo-VsInstance {
    # One vswhere JSON object -> the fields this script uses.
    param($Raw)
    $build = ConvertTo-VsVersion -Text ('' + $Raw.installationVersion)
    $dispText = Get-VsDisplayVersionText -Raw $Raw
    $major = $(if ($build) { $build.Major } else { 0 })
    return [pscustomobject]@{
        Id               = '' + $Raw.instanceId
        Name             = '' + $Raw.displayName
        ProductId        = '' + $Raw.productId
        Edition          = (Get-VsEdition -ProductId ('' + $Raw.productId))
        Path             = ('' + $Raw.installationPath).TrimEnd('\')
        ProductPath      = '' + $Raw.productPath
        Major            = $major
        Build            = $build
        BuildText        = '' + $Raw.installationVersion
        Display          = (ConvertTo-VsVersion -Text $dispText)
        DisplayText      = $dispText
        ChannelId        = '' + $Raw.channelId
        ChannelUri       = $(if ($Raw.channelUri) { '' + $Raw.channelUri } else { '' + $Raw.installedChannelUri })
        IsComplete       = ($null -eq $Raw.isComplete -or [bool]$Raw.isComplete)
        IsRebootRequired = [bool]$Raw.isRebootRequired
        Fixed            = (Get-VsFixedVersion -Major $major)
    }
}

function ConvertFrom-VsWhereJson {
    param([string]$Text)
    if (-not $Text -or -not $Text.Trim()) { return @() }
    $parsed = ConvertFrom-Json -InputObject $Text
    return @(@($parsed) | Where-Object { $_ -and $_.installationPath } | ForEach-Object { ConvertTo-VsInstance -Raw $_ })
}

function Select-VsLegacy {
    # vswhere -legacy lists 2017+ too; keep VS 2015 and older (major < 15).
    param([string]$Text)
    if (-not $Text -or -not $Text.Trim()) { return @() }
    $out = @()
    try { $parsed = @(ConvertFrom-Json -InputObject $Text) } catch { return @() }
    foreach ($r in $parsed) {
        if (-not $r) { continue }
        $v = ConvertTo-VsVersion -Text ('' + $r.installationVersion)
        if (-not $v -or $v.Major -ge 15) { continue }
        $year = $(if ($LegacyNames.ContainsKey($v.Major)) { ' (' + $LegacyNames[$v.Major] + ')' } else { '' })
        $out += [pscustomobject]@{ Name = ('Visual Studio ' + $v.Major + '.' + $v.Minor + $year); Path = ('' + $r.installationPath).TrimEnd('\'); Version = $v }
    }
    return $out
}

function ConvertFrom-VsChannelManifest {
    # Channel manifest JSON -> the version that channel installs today.
    param([string]$Text)
    if (-not $Text) { return $null }
    try { $m = ConvertFrom-Json -InputObject ($Text.TrimStart([char]0xFEFF)) } catch { return $null }
    if (-not $m -or -not $m.info) { return $null }
    $t = $(if ($m.info.productDisplayVersion) { '' + $m.info.productDisplayVersion } else { ('' + $m.info.productSemanticVersion).Split('+')[0] })
    $v = ConvertTo-VsVersion -Text $t
    if (-not $v) { return $null }
    return [pscustomobject]@{ Version = $v; Build = (ConvertTo-VsVersion -Text ('' + $m.info.buildVersion)); Id = '' + $m.info.id }
}

function Get-VsBootstrapperUrl {
    # aka.ms/vs/17/release/channel -> aka.ms/vs/17/release/vs_professional.exe.
    # A layout channel (file share) falls back to the major's release channel.
    param([string]$ChannelUri, [int]$Major, [string]$Edition)
    $ed = $(if ($Edition) { $Edition } else { 'buildtools' })
    if ($ChannelUri -match '^(?i)(https://aka\.ms/vs/.+/)channel$') { return ($matches[1] + 'vs_' + $ed + '.exe') }
    if ($ReleaseChannels.ContainsKey($Major)) { return ($ReleaseChannels[$Major] -replace 'channel$', ('vs_' + $ed + '.exe')) }
    return ''
}

function Get-VsInstanceAction {
    # Current | DeferInUse | MoveChannel | Update. Unknown channel or display
    # version -> Update (the installer no-ops when there is nothing newer).
    param([version]$Display, [version]$Fixed, [version]$ChannelTop, [version]$ReleaseTop, [bool]$DevenvRunning, [bool]$ForceCloseVS, [bool]$MoveToReleaseChannel)
    $move = ($MoveToReleaseChannel -and $Fixed -and $ChannelTop -and $ChannelTop -lt $Fixed -and $ReleaseTop -and $ReleaseTop -ge $Fixed -and (-not $Display -or $Display -lt $Fixed))
    $behind = (-not $ChannelTop -or -not $Display -or $Display -lt $ChannelTop)
    if (-not $move -and -not $behind) { return 'Current' }
    if ($DevenvRunning -and -not $ForceCloseVS) { return 'DeferInUse' }
    if ($move) { return 'MoveChannel' }
    return 'Update'
}

function Get-VsUpdateArguments {
    param([string]$InstallPath, [bool]$Force, [string]$ChannelUri)
    $a = 'update --installPath ' + $Q + $InstallPath + $Q + ' --quiet --norestart'
    if ($ChannelUri) { $a += ' --channelUri ' + $Q + $ChannelUri + $Q }
    if ($Force) { $a += ' --force' }
    return $a
}

function Get-VsExitInfo {
    param($Code)
    if ($null -eq $Code -or ('' + $Code) -eq '') {
        return [pscustomobject]@{ Class = 'Unknown'; Meaning = 'no exit code; judged by the version vswhere reports' }
    }
    $c = [int]$Code
    if ($VsExitCodes.ContainsKey($c)) { return [pscustomobject]@{ Class = $VsExitCodes[$c][0]; Meaning = $VsExitCodes[$c][1] } }
    return [pscustomobject]@{ Class = 'Failed'; Meaning = 'unlisted code; see the dd_ logs' }
}

function Get-VsRetryDelaySeconds {
    # Seconds to wait before another attempt, or -1 for no retry.
    param([string]$Class, [int]$Attempt, [int]$MaxAttempts)
    if ($Attempt -ge $MaxAttempts) { return -1 }
    switch ($Class) {
        'Busy'    { return (60 * $Attempt) }
        'Network' { if ($Attempt -eq 1) { return 60 } else { return -1 } }
        default   { return -1 }
    }
}

function Select-VsInstanceProcesses {
    # Processes running from this instance's folder; devenv.exe separately.
    param([string]$InstallPath, $Procs)
    $prefix = $InstallPath.TrimEnd('\') + '\'
    $mine = @($Procs | Where-Object { $_ -and $_.Path -and $_.Path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) })
    return [pscustomobject]@{
        Devenv = @($mine | Where-Object { $_.Name -ieq 'devenv.exe' })
        Other  = @($mine | Where-Object { $_.Name -ine 'devenv.exe' })
    }
}

function Select-VsInstallerProcesses {
    # A VS setup operation in progress (or the Installer window left open).
    param([string]$InstallerDir, $Procs)
    $prefix = $InstallerDir.TrimEnd('\') + '\'
    $names = '^(?i)(vs_installer|vs_installershell|vs_setup_bootstrapper|vs_bootstrapper|vs_community|vs_professional|vs_enterprise|vs_buildtools|vs_testagent|vs_testcontroller|vs_teamexplorer)\.exe$'
    return @($Procs | Where-Object {
        $_ -and (($_.Name -match $names) -or ($_.Name -ieq 'setup.exe' -and $_.Path -and $_.Path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)))
    })
}

function Get-VsVerdict {
    # One instance after the run: OK | Below | NoFloor.
    param([version]$Display, [version]$Fixed)
    if (-not $Fixed) { return 'NoFloor' }
    if ($Display -and $Display -ge $Fixed) { return 'OK' }
    return 'Below'
}

function Test-VsProblemLine {
    # Counters such as errors: 0 are not problems.
    param([string]$Line)
    return ($Line -match '(?i)\b(error|errors|warn|warning|fail|failed|failure|exception|denied|blocked|cannot|unable)\b' -and
            $Line -notmatch '(?i)\b(errors?|warnings?|failures?)\s*[:=]\s*0\b')
}

function Test-VsDigestNeeded {
    # 3010 / 1641 are successes (reboot pending), not failures to explain.
    param($Code)
    $class = (Get-VsExitInfo -Code $Code).Class
    return ($class -ne 'Success' -and $class -ne 'Reboot')
}

function Select-VsProblemLines {
    # Child output -> its last $Max error/warning lines. No match -> the last
    # 5 lines, so a failure never prints nothing.
    param([string[]]$Lines, [int]$Max = 20)
    $all = @($Lines | Where-Object { $_ -and $_.Trim() } | ForEach-Object { $_.TrimEnd() })
    $hits = @($all | Where-Object { Test-VsProblemLine -Line $_ })
    if ($hits.Count -gt 0) { return @($hits | Select-Object -Last $Max) }
    return @($all | Select-Object -Last 5)
}

function Get-VsOutcome {
    # Items: Display (after), Fixed, Result ('' | Reboot | Failed | InUse |
    # Busy | Running | NotRun), RebootRequired.
    param($Items)
    $all = @($Items | Where-Object { $_ })
    if ($all.Count -eq 0) { return [pscustomobject]@{ Exit = 0; Summary = 'No Visual Studio 2017 or later instance is installed.' } }
    $below = @($all | Where-Object { (Get-VsVerdict -Display $_.Display -Fixed $_.Fixed) -eq 'Below' })
    $failed = @($all | Where-Object { $_.Result -eq 'Failed' -and (Get-VsVerdict -Display $_.Display -Fixed $_.Fixed) -ne 'OK' })
    $reboot = @($all | Where-Object { $_.Result -eq 'Reboot' -or $_.RebootRequired })
    if ($failed.Count -gt 0) { return [pscustomobject]@{ Exit = 1; Summary = ('' + $failed.Count + ' instance update(s) failed; see the exit code and dd_ log lines above.') } }
    if ($below.Count -gt 0) { return [pscustomobject]@{ Exit = 2; Summary = ('' + $below.Count + ' instance(s) still below the required version; see the reasons above. Re-run or act on them.') } }
    if ($reboot.Count -gt 0) { return [pscustomobject]@{ Exit = 3010; Summary = 'Every instance is at or above its required version; a reboot finishes the update.' } }
    return [pscustomobject]@{ Exit = 0; Summary = 'Every instance is at or above its required version.' }
}

if ($env:VS_UPDATE_DOTSOURCE -eq '1') { return }

if (Test-Needs64BitRelaunch -Is64BitOS ([Environment]::Is64BitOperatingSystem) -Is64BitProcess ([Environment]::Is64BitProcess)) {
    $ps64 = $env:WINDIR + '\Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path $ps64) {
        $relaunchArgs = Get-RelaunchArguments -ScriptPath $PSCommandPath -ForceCloseVS $ForceCloseVS -MoveToReleaseChannel $MoveToReleaseChannel -DryRun $DryRun
        & $ps64 @relaunchArgs
        exit $LASTEXITCODE
    }
}

$Stamp    = Get-Date -Format 'yyyyMMdd_HHmmss'
$LogDir   = 'C:\Logs\CompoSecure'
$LogFile  = $LogDir + '\VSUpdate_' + $Stamp + '.log'
$DdLogDir = $LogDir + '\VSUpdate_' + $Stamp + '_ddlogs'
$ChildLog = $LogDir + '\VSUpdate_' + $Stamp + '_installer-output.log'
$WorkDir  = $env:ProgramData + '\CompoSecure\VisualStudio'
$InstallerDir = ${env:ProgramFiles(x86)} + '\Microsoft Visual Studio\Installer'
$VsWhere  = $InstallerDir + '\vswhere.exe'
$SetupExe = $InstallerDir + '\setup.exe'
$RunStart = Get-Date
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Write-Log {
    param([string]$Msg, [string]$Level = 'INFO')
    $line = '[' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '] [' + $Level + '] ' + $Msg
    Write-Host $line
    Add-Content -Path $LogFile -Value $line -ErrorAction SilentlyContinue
}

function Invoke-VsWhere {
    # Native stderr must not become a terminating error (PS 5.1 + Stop).
    param([string[]]$Arguments)
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { return ((& $VsWhere @Arguments 2>$null) | Out-String) } finally { $ErrorActionPreference = $old }
}

function Get-VsInstances {
    return @(ConvertFrom-VsWhereJson -Text (Invoke-VsWhere -Arguments @('-all', '-prerelease', '-products', '*', '-format', 'json')))
}

function Get-FileVersionText {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return '' }
    $vi = (Get-Item -LiteralPath $Path).VersionInfo
    return ('' + $vi.FileMajorPart + '.' + $vi.FileMinorPart + '.' + $vi.FileBuildPart + '.' + $vi.FilePrivatePart)
}

function Get-VsProcesses {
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

function Wait-VsInstallerIdle {
    # $true once no installer process runs; $false after $Minutes.
    param([int]$Minutes)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $logged = $false
    while ($true) {
        $busy = @(Select-VsInstallerProcesses -InstallerDir $InstallerDir -Procs @(Get-VsProcesses))
        if ($busy.Count -eq 0) { return $true }
        if (-not $logged) { Write-Log ('    Installer busy: ' + (Format-Procs -Procs $busy) + '. Waiting up to ' + $Minutes + ' min...') -Level WARN; $logged = $true }
        if ($sw.Elapsed.TotalMinutes -ge $Minutes) {
            Write-Log ('    Still busy after ' + $Minutes + ' min: ' + (Format-Procs -Procs $busy)) -Level WARN
            return $false
        }
        Start-Sleep -Seconds 15
    }
}

function Write-VsChildDigest {
    param([string[]]$Lines, [string]$Why)
    $pick = @(Select-VsProblemLines -Lines $Lines -Max 20)
    $kind = $(if (@($pick | Where-Object { Test-VsProblemLine -Line $_ }).Count -gt 0) { ' error/warning line(s)' } else { ' line(s) (none matched error/warning)' })
    Write-Log ('    ' + $Why + '; last ' + $pick.Count + $kind + ' of its output:') -Level WARN
    foreach ($l in $pick) { Write-Log ('      | ' + $l) -Level WARN }
    Write-Log ('    Full output: ' + $ChildLog) -Level WARN
}

function Invoke-Bounded {
    # Code = exit code or $null; TimedOut = still running at the limit. The
    # process is left running: killing VS setup mid-update breaks the instance.
    # Child stdout/stderr go to $ChildLog, not the console (the bootstrapper
    # and engine print hundreds of progress lines). Start-Process cannot send
    # both streams to one file, so each lands in a temp file first.
    param([string]$Path, [string]$Arguments, [int]$TimeoutMinutes, [string]$Label)
    Write-Log ('    Running: ' + $Path + ' ' + $Arguments)
    $base = $LogDir + '\VSUpdate_' + $Stamp + '_' + $Label + '_' + (Get-Date -Format 'HHmmss')
    $outFile = $base + '.stdout.tmp'
    $errFile = $base + '.stderr.tmp'
    try {
        $p = Start-Process -FilePath $Path -ArgumentList $Arguments -NoNewWindow -PassThru -RedirectStandardOutput $outFile -RedirectStandardError $errFile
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
    foreach ($f in @($outFile, $errFile)) {
        if (Test-Path -LiteralPath $f) { $lines += @(Get-Content -LiteralPath $f -ErrorAction SilentlyContinue) }
    }
    $block = @('===== ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ' + $Label + ': ' + $Path + ' ' + $Arguments) + $lines + @('===== exit ' + $code, '')
    Add-Content -LiteralPath $ChildLog -Value $block -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $outFile, $errFile -Force -ErrorAction SilentlyContinue
    if (Test-VsDigestNeeded -Code $code) { Write-VsChildDigest -Lines $lines -Why ($Label + ' exited ' + $(if ($null -eq $code) { 'with no code' } else { '' + $code })) }
    return [pscustomobject]@{ Code = $code; TimedOut = $false; Pid = $p.Id; Error = ''; Lines = $lines }
}

function Save-VsSetupLogs {
    # Copies the installer's dd_*.log files written since $Since and logs
    # their last error lines. SYSTEM's TEMP is C:\Windows\Temp.
    param([datetime]$Since)
    $dirs = @($env:TEMP, ($env:WINDIR + '\Temp')) | Where-Object { $_ } | Sort-Object -Unique
    $logs = @()
    foreach ($d in $dirs) { $logs += @(Get-ChildItem -LiteralPath $d -Filter 'dd_*.log' -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since.AddMinutes(-1) }) }
    if ($logs.Count -eq 0) { Write-Log '    No dd_*.log written by this step (checked TEMP and C:\Windows\Temp).' -Level WARN; return }
    if (-not (Test-Path $DdLogDir)) { New-Item -ItemType Directory -Path $DdLogDir -Force | Out-Null }
    foreach ($l in @($logs | Sort-Object LastWriteTime)) {
        Copy-Item -LiteralPath $l.FullName -Destination $DdLogDir -Force -ErrorAction SilentlyContinue
        $hits = @(Select-String -LiteralPath $l.FullName -Pattern 'error|fail|denied|proxy|timeout|reboot|blocked|cannot|unable' -ErrorAction SilentlyContinue | Select-Object -Last 6)
        foreach ($h in $hits) { Write-Log ('    [' + $l.Name + '] ' + $h.Line.Trim()) -Level WARN }
    }
    Write-Log ('    Installer logs copied to ' + $DdLogDir)
}

$ChannelCache = @{}
function Get-VsChannelTop {
    # Version the channel serves today; $null when it cannot be read.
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
    $top = ConvertFrom-VsChannelManifest -Text $text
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

function Get-VsBootstrapper {
    # Downloaded bootstrapper, else a Microsoft-signed staged vs_*.exe.
    param([string]$Url)
    if (-not (Test-Path $WorkDir)) { New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null }
    if ($Url) {
        $dest = $WorkDir + '\' + ($Url -replace '^.*/', '')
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
    }
    foreach ($d in @(@($PSScriptRoot, 'C:\') | Where-Object { $_ } | Sort-Object -Unique)) {
        foreach ($f in @(Get-ChildItem -LiteralPath $d -Filter 'vs_*.exe' -File -ErrorAction SilentlyContinue)) {
            Write-Log ('  Staged: ' + $f.FullName)
            if (Test-MicrosoftSigned -Path $f.FullName) { return $f.FullName }
        }
    }
    return ''
}

function Write-VsInstance {
    param($Inst, [string]$Prefix)
    $fx = $(if ($Inst.Fixed) { '' + $Inst.Fixed.ToString(3) } else { 'n/a' })
    $state = Get-VsVerdict -Display $Inst.Display -Fixed $Inst.Fixed
    $label = $(if ($state -eq 'Below') { 'VULNERABLE' } elseif ($state -eq 'OK') { 'ok' } else { 'no plugin floor' })
    Write-Log ($Prefix + $Inst.Name + ' [' + $Inst.ProductId + ']') -Level $(if ($state -eq 'Below') { 'WARN' } else { 'INFO' })
    Write-Log ($Prefix + '  ' + $Inst.Path)
    Write-Log ($Prefix + '  version ' + $Inst.DisplayText + ' (build ' + $Inst.BuildText + '), required ' + $fx + ' -> ' + $label + '; channel ' + $Inst.ChannelId + ' ' + $Inst.ChannelUri)
    $dv = Get-FileVersionText -Path $Inst.ProductPath
    if ($dv) { Write-Log ($Prefix + '  devenv.exe file version ' + $dv) }
    if (-not $Inst.IsComplete) { Write-Log ($Prefix + '  instance is INCOMPLETE (a previous install/update did not finish)') -Level WARN }
    if ($Inst.IsRebootRequired) { Write-Log ($Prefix + '  instance reports a pending reboot from a previous operation') -Level WARN }
}

Write-Log '=============================================='
Write-Log ' Visual Studio update (v3) -- plugins 375491 / 344292 / 338059'
Write-Log (' Host                 : ' + $env:COMPUTERNAME)
Write-Log (' Required             : 15.9.84 / 16.11.61 / 17.14.43 / 18.11.2')
Write-Log (' ForceCloseVS         : ' + $ForceCloseVS)
Write-Log (' MoveToReleaseChannel : ' + $MoveToReleaseChannel)
Write-Log (' DryRun               : ' + $DryRun)
if ($MyInvocation.Line) { Write-Log (' Invoked as           : ' + $MyInvocation.Line.Trim()) }
Write-Log '=============================================='

# ==============================================================
# 1. Inventory
# ==============================================================
Write-Log ''
Write-Log '[1/4] Inventory'
if (-not (Test-Path -LiteralPath $VsWhere) -or -not (Test-Path -LiteralPath $SetupExe)) {
    $vsDirs = @(($env:ProgramW6432 + '\Microsoft Visual Studio'), (${env:ProgramFiles(x86)} + '\Microsoft Visual Studio')) | Where-Object { Test-Path -Path ($_ + '\*\*\Common7') }
    if (@($vsDirs).Count -gt 0) {
        Write-Log ('  VS folders exist (' + ($vsDirs -join ', ') + ') but the Visual Studio Installer is missing:') -Level ERROR
        Write-Log ('  ' + $VsWhere + ' / ' + $SetupExe + '. Reinstall the installer with a vs_<edition>.exe bootstrapper.') -Level ERROR
        exit 1
    }
    Write-Log '  No Visual Studio Installer and no VS 2017+ folders: Visual Studio 2017 or later is not installed.'
    exit 0
}
Write-Log ('  Installer: ' + $SetupExe + ' ' + (Get-FileVersionText -Path $SetupExe))

try { $found = @(Get-VsInstances) } catch {
    Write-Log ('  vswhere output could not be parsed: ' + $_.Exception.Message) -Level ERROR
    exit 1
}
$items = @()
foreach ($inst in $found) {
    $items += [pscustomobject]@{ Before = $inst; After = $inst; ChannelTop = $null; ReleaseTop = $null; Action = ''; ChannelArg = ''; Result = ''; Reason = ''; Output = @() }
}
$legacy = @(Select-VsLegacy -Text (Invoke-VsWhere -Arguments @('-legacy', '-format', 'json')))
foreach ($l in $legacy) {
    Write-Log ('  ' + $l.Name + ' at ' + $l.Path + ': OUT OF SUPPORT, no setup engine, not updatable here.') -Level WARN
    Write-Log '    Not part of plugins 375491/344292/338059; uninstall it or move the user to a supported VS.' -Level WARN
}
if ($items.Count -eq 0) {
    Write-Log '  vswhere reports no VS 2017+ instance.'
    Write-Log '=============================================='
    exit 0
}

$procs = @(Get-VsProcesses)
foreach ($it in $items) {
    $b = $it.Before
    Write-Log ''
    Write-VsInstance -Inst $b -Prefix '  '
    $top = Get-VsChannelTop -Uri $b.ChannelUri
    $it.ChannelTop = $(if ($top) { $top.Version } else { $null })
    if ($top) {
        Write-Log ('    Channel serves ' + $top.Version.ToString(3) + ' (build ' + $top.Build + ')' + $(if ($b.Fixed -and $top.Version -ge $b.Fixed) { ': reaches the required version.' } elseif ($b.Fixed) { ': BELOW the required version.' } else { '.' })) -Level $(if ($b.Fixed -and $top.Version -lt $b.Fixed) { 'WARN' } else { 'INFO' })
    } else {
        Write-Log '    Channel version unknown; the update will run and the result is checked afterwards.' -Level WARN
    }
    if ($top -and $b.Fixed -and $top.Version -lt $b.Fixed -and $ReleaseChannels.ContainsKey($b.Major)) {
        $rel = Get-VsChannelTop -Uri $ReleaseChannels[$b.Major]
        $it.ReleaseTop = $(if ($rel) { $rel.Version } else { $null })
        if ($rel) { Write-Log ('    Release channel ' + $ReleaseChannels[$b.Major] + ' serves ' + $rel.Version.ToString(3) + '.') }
    }
    $mine = Select-VsInstanceProcesses -InstallPath $b.Path -Procs $procs
    if ($mine.Devenv.Count -gt 0) { Write-Log ('    devenv.exe running: ' + (Format-Procs -Procs $mine.Devenv)) -Level WARN }
    if ($mine.Other.Count -gt 0) { Write-Log ('    Other processes from this instance: ' + (Format-Procs -Procs $mine.Other)) }
    $it.Action = Get-VsInstanceAction -Display $b.Display -Fixed $b.Fixed -ChannelTop $it.ChannelTop -ReleaseTop $it.ReleaseTop -DevenvRunning ($mine.Devenv.Count -gt 0) -ForceCloseVS ([bool]$ForceCloseVS) -MoveToReleaseChannel ([bool]$MoveToReleaseChannel)
    if ($it.Action -eq 'MoveChannel') { $it.ChannelArg = $ReleaseChannels[$b.Major] }
    if ($it.ChannelTop -and $b.Fixed -and $it.ChannelTop -lt $b.Fixed -and $it.Action -ne 'MoveChannel') {
        $it.Reason = 'its channel ' + $b.ChannelId + ' tops out at ' + $it.ChannelTop.ToString(3) + ' (below ' + $b.Fixed.ToString(3) + '); ' + $(if ($it.ReleaseTop -and $it.ReleaseTop -ge $b.Fixed) { 're-run with -MoveToReleaseChannel' } else { 'point it at a supported channel or a refreshed layout' })
    }
    Write-Log ('    Action: ' + $it.Action + $(if ($it.ChannelArg) { ' (to ' + $it.ChannelArg + ')' } else { '' }))
}

if ($DryRun) {
    Write-Log ''
    Write-Log '[DRYRUN] No changes made.'
    Write-Log '=============================================='
    exit 0
}

$todo = @($items | Where-Object { $_.Action -eq 'Update' -or $_.Action -eq 'MoveChannel' })

# ==============================================================
# 2. Update the Visual Studio Installer
# ==============================================================
Write-Log ''
Write-Log '[2/4] Visual Studio Installer'
if ($todo.Count -eq 0) {
    Write-Log '  No instance needs an update; installer left as is.'
} else {
    $lead = @($todo | Sort-Object -Property @{ Expression = { $_.Before.Major } } -Descending)[0].Before
    $boot = Get-VsBootstrapper -Url (Get-VsBootstrapperUrl -ChannelUri $lead.ChannelUri -Major $lead.Major -Edition $lead.Edition)
    if (-not $boot) {
        Write-Log '  No bootstrapper (download failed, nothing staged). Continuing with the installed installer;' -Level WARN
        Write-Log '  setup.exe update may fail if the installer is too old. Stage vs_<edition>.exe beside the script.' -Level WARN
    } elseif (Wait-VsInstallerIdle -Minutes $InstallerIdleWaitMinutes) {
        $was = Get-FileVersionText -Path $SetupExe
        $started = Get-Date
        $r = Invoke-Bounded -Path $boot -Arguments '--update --quiet --wait' -TimeoutMinutes $InstallerUpdateTimeoutMinutes -Label 'bootstrapper'
        if ($r.Error) {
            Write-Log '  Installer self-update did not start; continuing with the installed installer.' -Level WARN
        } elseif ($r.TimedOut) {
            Write-Log ('  Installer update still running after ' + $InstallerUpdateTimeoutMinutes + ' min (PID ' + $r.Pid + '); left running.') -Level WARN
        } else {
            $info = Get-VsExitInfo -Code $r.Code
            Write-Log ('  Installer update exit ' + $r.Code + ': ' + $info.Meaning) -Level $(if ($info.Class -eq 'Success' -or $info.Class -eq 'Reboot') { 'INFO' } else { 'WARN' })
            if ($info.Class -ne 'Success' -and $info.Class -ne 'Reboot') { Save-VsSetupLogs -Since $started }
        }
        $null = Wait-VsInstallerIdle -Minutes $InstallerIdleWaitMinutes
        Write-Log ('  Installer setup.exe: ' + $was + ' -> ' + (Get-FileVersionText -Path $SetupExe))
    } else {
        Write-Log '  Installer busy; skipping its self-update.' -Level WARN
    }
}

# ==============================================================
# 3. Update each instance
# ==============================================================
Write-Log ''
Write-Log '[3/4] Updating instances'
$giveUp = ''
foreach ($it in $items) {
    $b = $it.Before
    Write-Log ''
    Write-Log ('  ' + $b.Name + ' (' + $b.DisplayText + ') : ' + $it.Action)
    # Plain if, not switch: continue inside a switch does not reach the foreach.
    if ($it.Action -eq 'Current') { Write-Log '    Already at the version its channel serves.'; continue }
    if ($it.Action -eq 'DeferInUse') {
        Write-Log '    devenv.exe is running for this instance; deferred so nobody loses work.' -Level WARN
        Write-Log '    Re-run when VS is closed, or pass -ForceCloseVS.' -Level WARN
        $it.Result = 'InUse'; $it.Reason = 'Visual Studio was running (deferred; re-run or -ForceCloseVS)'
        continue
    }
    if ($it.Action -ne 'Update' -and $it.Action -ne 'MoveChannel') { throw ('Unhandled action ' + $it.Action) }
    if ($giveUp) { $it.Result = 'Busy'; $it.Reason = $giveUp; Write-Log ('    Not run: ' + $giveUp) -Level WARN; continue }
    if (((Get-Date) - $RunStart).TotalMinutes -ge $RunBudgetMinutes) {
        $it.Result = 'NotRun'; $it.Reason = 'run budget of ' + $RunBudgetMinutes + ' min used up; re-run'
        Write-Log ('    Not run: ' + $it.Reason) -Level WARN
        continue
    }
    if ($ForceCloseVS) {
        $mine = Select-VsInstanceProcesses -InstallPath $b.Path -Procs @(Get-VsProcesses)
        foreach ($p in $mine.Devenv) {
            Write-Log ('    -ForceCloseVS: closing devenv.exe PID ' + $p.Id + ' (' + (Get-ProcessOwner -Id $p.Id) + ')') -Level WARN
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        }
        if ($mine.Devenv.Count -gt 0) { Start-Sleep -Seconds 5 }
    }
    $updArgs = Get-VsUpdateArguments -InstallPath $b.Path -Force ([bool]$ForceCloseVS) -ChannelUri $it.ChannelArg
    foreach ($attempt in 1..$BusyAttempts) {
        if (-not (Wait-VsInstallerIdle -Minutes $InstallerIdleWaitMinutes)) {
            $it.Result = 'Busy'; $it.Reason = 'the VS Installer stayed busy for ' + $InstallerIdleWaitMinutes + ' min (open Installer window or another update)'
            $giveUp = $it.Reason
            break
        }
        $started = Get-Date
        $r = Invoke-Bounded -Path $SetupExe -Arguments $updArgs -TimeoutMinutes $InstanceTimeoutMinutes -Label 'setup'
        $it.Output = $r.Lines
        $mins = [math]::Round(((Get-Date) - $started).TotalMinutes, 1)
        if ($r.Error) {
            $it.Result = 'Failed'; $it.Reason = 'setup.exe could not start: ' + $r.Error
            break
        }
        if ($r.TimedOut) {
            $it.Result = 'Running'; $it.Reason = 'setup.exe was still running after ' + $InstanceTimeoutMinutes + ' min (PID ' + $r.Pid + ', left running); re-run later'
            $giveUp = 'an earlier update is still running'
            Write-Log ('    ' + $it.Reason) -Level WARN
            break
        }
        $info = Get-VsExitInfo -Code $r.Code
        $ok = ($info.Class -eq 'Success' -or $info.Class -eq 'Reboot')
        Write-Log ('    Attempt ' + $attempt + ': exit ' + $r.Code + ' = ' + $info.Meaning + ' (' + $mins + ' min)') -Level $(if ($ok) { 'INFO' } else { 'WARN' })
        if ($ok) { if ($info.Class -eq 'Reboot') { $it.Result = 'Reboot' }; break }
        if ($info.Class -eq 'Unknown') { $it.Result = 'Unknown'; break }
        if ($info.Class -eq 'InUse') {
            $it.Result = 'InUse'; $it.Reason = 'the installer reported VS processes in use (' + $r.Code + '); re-run when VS is closed or pass -ForceCloseVS'
            break
        }
        $delay = Get-VsRetryDelaySeconds -Class $info.Class -Attempt $attempt -MaxAttempts $BusyAttempts
        if ($delay -lt 0) {
            Save-VsSetupLogs -Since $started
            if ($info.Class -eq 'Busy') { $it.Result = 'Busy'; $it.Reason = 'the installer stayed busy (' + $r.Code + ') after ' + $attempt + ' attempts' }
            else { $it.Result = 'Failed'; $it.Reason = 'setup.exe exit ' + $r.Code + ': ' + $info.Meaning }
            if ($info.Class -eq 'Network' -or ($mins -lt 1 -and $info.Class -eq 'Failed')) {
                Write-Log '    Failed fast: check egress to download.visualstudio.microsoft.com and aka.ms (Zscaler).' -Level WARN
            }
            break
        }
        Write-Log ('    Retrying in ' + $delay + 's...') -Level WARN
        Start-Sleep -Seconds $delay
    }
    $null = Wait-VsInstallerIdle -Minutes $InstallerIdleWaitMinutes
}

# ==============================================================
# 4. Verify
# ==============================================================
Write-Log ''
Write-Log '[4/4] Verification (fresh vswhere)'
Start-Sleep -Seconds 3
try { $now = @(Get-VsInstances) } catch {
    Write-Log ('  vswhere output could not be parsed: ' + $_.Exception.Message + '; versions below are from before the update.') -Level ERROR
    $now = @()
}
foreach ($it in $items) {
    $a = @($now | Where-Object { $_.Id -eq $it.Before.Id })[0]
    if ($a) { $it.After = $a }
    $b = $it.Before; $af = $it.After
    $verdict = Get-VsVerdict -Display $af.Display -Fixed $af.Fixed
    $falseSuccess = (($it.Action -eq 'Update' -or $it.Action -eq 'MoveChannel') -and $it.Result -eq '' -and $verdict -eq 'Below')
    if (($it.Action -eq 'Update' -or $it.Action -eq 'MoveChannel') -and ($it.Result -eq '' -or $it.Result -eq 'Unknown' -or $it.Result -eq 'Reboot') -and $verdict -eq 'Below') {
        $it.Result = 'Failed'; $it.Reason = 'the installer reported success but the version is still ' + $af.DisplayText
    }
    if ($it.Result -eq 'Unknown') { $it.Result = '' }
    Write-Log ''
    Write-VsInstance -Inst $af -Prefix '  '
    Write-Log ('    Before ' + $b.DisplayText + ' (build ' + $b.BuildText + ') -> after ' + $af.DisplayText + ' (build ' + $af.BuildText + '): ' + $verdict) -Level $(if ($verdict -eq 'Below') { 'WARN' } else { 'INFO' })
    if ($verdict -eq 'Below' -and $it.Reason) { Write-Log ('    Still flagged because ' + $it.Reason) -Level WARN }
    if ($falseSuccess) { Write-VsChildDigest -Lines $it.Output -Why 'setup.exe exited 0 but the version did not move' }
}

$outcomeItems = @($items | ForEach-Object { [pscustomobject]@{ Display = $_.After.Display; Fixed = $_.After.Fixed; Result = $_.Result; RebootRequired = $_.After.IsRebootRequired } })
$o = Get-VsOutcome -Items $outcomeItems
Write-Log ''
Write-Log '=============================================='
foreach ($it in $items) {
    $af = $it.After
    Write-Log (' ' + $af.Name + ': ' + $it.Before.DisplayText + ' -> ' + $af.DisplayText + '  [' + (Get-VsVerdict -Display $af.Display -Fixed $af.Fixed) + $(if ($it.Result) { ', ' + $it.Result } else { '' }) + ']')
}
foreach ($l in $legacy) { Write-Log (' ' + $l.Name + ': out of support, not updated') }
Write-Log (' ' + $o.Summary) -Level $(if ($o.Exit -eq 0) { 'INFO' } elseif ($o.Exit -eq 1) { 'ERROR' } else { 'WARN' })
if ($o.Exit -eq 0 -or $o.Exit -eq 3010) { Write-Log ' Re-run a Nessus scan to confirm plugins 375491 / 344292 / 338059 clear.' }
if (Test-Path -LiteralPath $ChildLog) { Write-Log (' Installer output: ' + $ChildLog) }
Write-Log '=============================================='
exit $o.Exit
