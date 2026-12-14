<#
.SYNOPSIS
    Updates the Dell ControlVault3 / ControlVault3 Plus driver and firmware
    (cvusbdrv.sys) from a staged Dell Update Package. Nessus plugins 275888
    (DSA-2025-228) and 245964 (DSA-2025-053).

.DESCRIPTION
    Tenable reads the FileVersion of C:\Windows\System32\drivers\cvusbdrv.sys.
    Dell ships two product lines with separate packages, and a package for
    one line will not install on the other:
      * ControlVault3 Plus : driver 6.x. Fixed package 6.2.36.47 (Dell driver
        ID DHD31); Tenable's fixed file version is 6.2.35.32.
        CSLT-125 6.0.46.76, CSLT-211 / CSLT-215 / CSLT-233 6.2.25.24 (2026-12-14).
      * ControlVault3      : driver 5.x. Fixed package 5.15.14.19 (Dell driver
        ID RKJWJ). CSLT-135 5.14.14.6 (2026-12-14).
    The line is chosen from the installed driver's major version.

    Stage one DUP per line beside this script (EC Dependency Files) or in C:\.
    Any *ControlVault*.exe is found; the line and package version come from
    the Dell file name (..._6.2.36.47_A11.exe), with Plus in the name or the
    major version deciding the line. A package below the DSA-2025-228 version
    for its line is refused. The DUP is extracted (/s /e=) and the
    cvusbdrv.sys inside it is read, so a machine already at the package's
    driver is skipped. The DUP then runs silently (/s /l=), and the driver
    file on disk is re-read; the DUP exit code alone never decides the result.

    DUPs take /s and /l=, not /quiet or /norestart. Unknown switches make the
    DUP exit 10 (INVALID_CMDLINE_SPEC), which EC shows as Windows error 10:
    The environment is incorrect.

    The EC agent is 32-bit and System32\drivers is redirected to SysWOW64
    for 32-bit processes, so the script relaunches itself in 64-bit
    PowerShell.

.PARAMETER InstallerPath
    Full path to one ControlVault DUP .exe, for terminal use. Leave empty
    under EC; the staged files beside the script are found automatically.

.PARAMETER DryRun
    Inventory, pick and inspect the staged DUP, but do not install.

.NOTES
    Deploy via Endpoint Central (SYSTEM) as the package's Installation Command,
    no arguments. Dependency Files: the ControlVault3 Plus DUP and/or the
    ControlVault3 DUP. Logs: C:\Logs\CompoSecure. No reboot is issued.
    Exit: 0 = driver at or above the fixed version (or no ControlVault3)
          3010 = installed, reboot required to finish
          2 = a human must look (package not applicable to this model, or
              the DUP says done while the file is still old)
          1 = failure (no package staged for this line, package too old,
              DUP failed)
#>

[CmdletBinding()]
param(
    [string]$InstallerPath = '',
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$LogDir  = 'C:\Logs\CompoSecure'
$Stamp   = Get-Date -Format 'yyyyMMdd_HHmmss'
$LogFile = $LogDir + '\DellControlVault_' + $Stamp + '.log'
$DupLog  = $LogDir + '\DellControlVault_dup_' + $Stamp + '.log'

$DriverName = 'cvusbdrv.sys'
# DSA-2025-228 package versions. A newer package is accepted; an older one is refused.
$PackageMinimum = @{ Plus = [version]'6.2.36.47'; CV3 = [version]'5.15.14.19' }
# Fixed cvusbdrv.sys file versions Tenable reports. Plus: plugin 275888 output.
# CV3: plugin 245964 only; 275888's file version for this line has not been
# seen yet, so the staged package's own driver is the target on that line.
$DriverMinimum  = @{ Plus = [version]'6.2.35.32'; CV3 = [version]'5.15.9.9' }
$DriverMinimumIsFinal = @{ Plus = $true; CV3 = $false }
$DellDriverId   = @{ Plus = 'DHD31 (Dell ControlVault3 Plus Driver and Firmware)'; CV3 = 'RKJWJ (Dell ControlVault3 Driver and Firmware)' }
$InstallTimeoutMinutes = 20
$ExtractTimeoutMinutes = 5

function Write-Log {
    param([string]$Msg, [string]$Level = 'INFO')
    $line = '[' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '] [' + $Level + '] ' + $Msg
    Write-Host $line
    Add-Content -Path $LogFile -Value $line -ErrorAction SilentlyContinue
}

function ConvertTo-DriverVersion {
    # '6.2.25.24' or '6.2.25.24 (WinBuild.160101.0800)' -> [version]; $null if none.
    param([string]$Text)
    if ($Text -notmatch '(\d+(\.\d+){1,3})') { return $null }
    $v = $matches[1]
    try { return [version]$v } catch { return $null }
}

function Get-Cv3Line {
    # Driver or package version -> 'Plus' (6.x), 'CV3' (5.x), or '' for anything else.
    param($Version)
    if ($null -eq $Version) { return '' }
    switch ($Version.Major) {
        6 { return 'Plus' }
        5 { return 'CV3' }
        default { return '' }
    }
}

function Get-DupPackageInfo {
    # Dell DUP file name -> Version and Line, e.g.
    # Dell-ControlVault3-Driver-and-Firmware_M32RD_WIN64_5.15.19.20_A33_01.EXE -> 5.15.19.20, CV3.
    param([string]$Name)
    $ver = $null
    if ($Name -match '_(\d+\.\d+\.\d+\.\d+)_A\d+') {
        $v = $matches[1]
        $ver = [version]$v
    }
    $line = Get-Cv3Line $ver
    if ($Name -match '(?i)plus') { $line = 'Plus' }
    return [pscustomobject]@{ Version = $ver; Line = $line }
}

function Select-Cv3Package {
    # Newest staged package for the line; $null if none matches.
    param([object[]]$Files, [string]$Line)
    $best = $null
    foreach ($f in @($Files)) {
        if (-not $f) { continue }
        $info = Get-DupPackageInfo -Name $f.Name
        if ($info.Line -ne $Line) { continue }
        if ($null -eq $best -or ($null -ne $info.Version -and ($null -eq $best.Version -or $info.Version -gt $best.Version))) {
            $best = [pscustomobject]@{ FullName = $f.FullName; Name = $f.Name; Version = $info.Version; Line = $info.Line }
        }
    }
    return $best
}

function Get-DupExitMeaning {
    # Dell Update Package return codes (Dell DUP CLI reference).
    param($Code)
    if ($null -eq $Code) { return 'UNKNOWN (no exit code: timed out or killed)' }
    switch ([int]$Code) {
        0  { return 'SUCCESS' }
        1  { return 'UNSUCCESSFUL (see the DUP log)' }
        2  { return 'REBOOT_REQUIRED' }
        3  { return 'SOFT_DEPENDENCY_ERROR (same or newer version already installed, or a downgrade without /f)' }
        4  { return 'HARD_DEPENDENCY_ERROR (a prerequisite is missing, or no supported device was found)' }
        5  { return 'QUALIFICATION_ERROR (this package does not apply to this system)' }
        6  { return 'REBOOTING_SYSTEM' }
        7  { return 'PASSWORD_REQUIRED (BIOS password)' }
        8  { return 'NO_DOWNGRADE' }
        9  { return 'REBOOT_UPDATE_PENDING (an earlier update is waiting for a restart)' }
        10 { return 'INVALID_CMDLINE_SPEC (unknown DUP switch; EC shows this as The environment is incorrect)' }
        11 { return 'UNKNOWN_OPTION' }
        12 { return 'AUTHORIZATION_LEVEL (not running as administrator)' }
        default { return ('code ' + $Code + ' (not in the DUP table; see the DUP log)') }
    }
}

function Test-PendingDriverRename {
    # True when PendingFileRenameOperations replaces the driver at next boot.
    param([string[]]$Operations, [string]$Name)
    foreach ($op in @($Operations)) {
        if ($op -and $op.ToLowerInvariant().EndsWith('\' + $Name.ToLowerInvariant())) { return $true }
    }
    return $false
}

function Get-Cv3Result {
    # Decides the exit code from the re-read driver version, not the DUP code alone.
    param($After, [version]$Target, $DupCode, [bool]$PendingRename, [string]$DriverId)
    $meaning = Get-DupExitMeaning $DupCode
    $reboot = ($DupCode -eq 2 -or $DupCode -eq 6 -or $DupCode -eq 9 -or $PendingRename)
    if ($null -ne $After -and $After -ge $Target) {
        if ($reboot) {
            return [pscustomobject]@{ Exit = 3010; Message = ('Driver file is ' + $After + '. Reboot to finish the firmware update (DUP: ' + $meaning + ').') }
        }
        return [pscustomobject]@{ Exit = 0; Message = ('Driver file is ' + $After + ', at or above ' + $Target + '.') }
    }
    if ($reboot) {
        return [pscustomobject]@{ Exit = 3010; Message = ('DUP staged the update (' + $meaning + '); it finishes at the next restart. Rescan after rebooting.') }
    }
    if ($DupCode -eq 4 -or $DupCode -eq 5) {
        return [pscustomobject]@{ Exit = 2; Message = ('DUP: ' + $meaning + '. Check that driver ' + $DriverId + ' lists this model on dell.com/support.') }
    }
    if ($DupCode -eq 0 -or $DupCode -eq 3) {
        return [pscustomobject]@{ Exit = 2; Message = ('DUP: ' + $meaning + ', but the driver file is still ' + $After + '. Check the DUP log and Device Manager.') }
    }
    return [pscustomobject]@{ Exit = 1; Message = ('DUP: ' + $meaning + '. Driver file is still ' + $After + '.') }
}

function Find-PayloadDriver {
    param([string]$Dir, [string]$Name)
    return @(Get-ChildItem -LiteralPath $Dir -Recurse -File -Filter $Name -ErrorAction SilentlyContinue)
}

function Test-Needs64BitRelaunch {
    param([bool]$Is64BitOS, [bool]$Is64BitProcess)
    return ($Is64BitOS -and -not $Is64BitProcess)
}

function Get-RelaunchArguments {
    param([string]$ScriptPath, [hashtable]$Bound)
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ScriptPath)
    foreach ($k in ($Bound.Keys | Sort-Object)) {
        $v = $Bound[$k]
        if ($v -is [System.Management.Automation.SwitchParameter]) {
            if ($v.IsPresent) { $a += ('-' + $k) }
        } elseif ('' + $v) {
            $a += @(('-' + $k), ('' + $v))
        }
    }
    return $a
}

if ($env:DELLCV_DOTSOURCE -eq '1') { return }

# ==============================================================
# Live run (Windows / Endpoint Central)
# ==============================================================
if (Test-Needs64BitRelaunch -Is64BitOS ([Environment]::Is64BitOperatingSystem) -Is64BitProcess ([Environment]::Is64BitProcess)) {
    $ps64 = $env:WINDIR + '\Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path $ps64) {
        $relaunchArgs = Get-RelaunchArguments -ScriptPath $PSCommandPath -Bound $PSBoundParameters
        & $ps64 @relaunchArgs
        exit $LASTEXITCODE
    }
}

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
$DriverPath = $env:WINDIR + '\System32\drivers\' + $DriverName

function Get-DriverVersion {
    if (-not (Test-Path -LiteralPath $DriverPath)) { return $null }
    $vi = (Get-Item -LiteralPath $DriverPath).VersionInfo
    $v = ConvertTo-DriverVersion -Text ('' + $vi.FileVersion)
    if ($null -eq $v) {
        $v = ConvertTo-DriverVersion -Text ('' + $vi.FileMajorPart + '.' + $vi.FileMinorPart + '.' + $vi.FileBuildPart + '.' + $vi.FilePrivatePart)
    }
    return $v
}

function Invoke-Bounded {
    param([string]$Path, [string]$Arguments, [int]$TimeoutMinutes)
    Write-Log ('  Running: ' + $Path + ' ' + $Arguments)
    $p = Start-Process -FilePath $Path -ArgumentList $Arguments -NoNewWindow -PassThru
    # Without an open handle, ExitCode is empty after WaitForExit(timeout).
    $null = $p.Handle
    if (-not $p.WaitForExit($TimeoutMinutes * 60 * 1000)) {
        Write-Log ('  Still running after ' + $TimeoutMinutes + ' minutes; killing the process tree.') -Level ERROR
        & ($env:WINDIR + '\System32\taskkill.exe') '/PID' $p.Id '/T' '/F' 2>&1 | Out-Null
        return $null
    }
    $p.WaitForExit()
    if ($null -eq $p.ExitCode -or ('' + $p.ExitCode) -eq '') { return $null }
    return [int]$p.ExitCode
}

Write-Log '=============================================='
Write-Log ' Dell ControlVault3 driver/firmware -- Plugins 275888 (DSA-2025-228) / 245964'
Write-Log (' Host   : ' + $env:COMPUTERNAME)
Write-Log (' DryRun : ' + $DryRun)
Write-Log '=============================================='

# ==============================================================
# 1. Inventory
# ==============================================================
Write-Log ''
Write-Log '[1/4] Inventory...'
$cs = Get-CimInstance Win32_ComputerSystem
Write-Log ('  Model   : ' + $cs.Manufacturer + ' ' + $cs.Model)
if (-not (Test-Path -LiteralPath $DriverPath)) {
    Write-Log ('  ' + $DriverPath + ' not present. No ControlVault3 driver; nothing to do.')
    exit 0
}
$before = Get-DriverVersion
Write-Log ('  Driver  : ' + $DriverPath + '  ' + $before)
foreach ($d in @(Get-CimInstance Win32_PnPSignedDriver -Filter ('DeviceName LIKE ' + [char]39 + '%ControlVault%' + [char]39) -ErrorAction SilentlyContinue)) {
    if ($d) { Write-Log ('  Device  : ' + $d.DeviceName + '  driver ' + $d.DriverVersion) }
}
$line = Get-Cv3Line $before
if (-not $line) {
    Write-Log ('  Driver version ' + $before + ' is neither ControlVault3 (5.x) nor ControlVault3 Plus (6.x).') -Level ERROR
    Write-Log '  Check the model on dell.com/support and update it by hand.' -Level ERROR
    exit 2
}
$lineName = $(if ($line -eq 'Plus') { 'ControlVault3 Plus' } else { 'ControlVault3' })
Write-Log ('  Line    : ' + $lineName + '  (needs package ' + $PackageMinimum[$line] + ' or later, Dell driver ' + $DellDriverId[$line] + ')')
if ($DriverMinimumIsFinal[$line] -and $before -ge $DriverMinimum[$line]) {
    Write-Log ('  Already ' + $before + ', at or above ' + $DriverMinimum[$line] + '. Nothing to do.')
    exit 0
}

# ==============================================================
# 2. Find and inspect the staged DUP for this line
# ==============================================================
Write-Log ''
Write-Log '[2/4] Locating the staged Dell Update Package...'
$pkg = $null
if (-not [string]::IsNullOrWhiteSpace($InstallerPath)) {
    if (-not (Test-Path -LiteralPath $InstallerPath)) {
        Write-Log ('  -InstallerPath not found: ' + $InstallerPath) -Level ERROR
        exit 1
    }
    $item = Get-Item -LiteralPath $InstallerPath
    $info = Get-DupPackageInfo -Name $item.Name
    $pkg = [pscustomobject]@{ FullName = $item.FullName; Name = $item.Name; Version = $info.Version; Line = $info.Line }
    if ($info.Line -and $info.Line -ne $line) {
        Write-Log ('  ' + $item.Name + ' is a ' + $info.Line + ' package; this machine is ' + $lineName + '. Nothing was changed.') -Level ERROR
        exit 1
    }
} else {
    $dirs = @()
    if ($PSScriptRoot) { $dirs += $PSScriptRoot }
    $dirs += 'C:\'
    foreach ($d in $dirs) {
        $cands = @(Get-ChildItem -Path $d -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)controlvault.*\.exe$' })
        foreach ($c in $cands) {
            $ci = Get-DupPackageInfo -Name $c.Name
            Write-Log ('  Staged: ' + $c.FullName + '  version ' + $ci.Version + '  line ' + $(if ($ci.Line) { $ci.Line } else { 'unknown' }))
        }
        $pkg = Select-Cv3Package -Files $cands -Line $line
        if ($pkg) { break }
    }
}
if (-not $pkg) {
    Write-Log ('  No ' + $lineName + ' package staged (*ControlVault*.exe beside this script or in C:\).') -Level ERROR
    Write-Log ('  Download Dell driver ' + $DellDriverId[$line] + ', add it to the EC package as a Dependency File, and re-run.') -Level ERROR
    exit 1
}
Write-Log ('  Using: ' + $pkg.FullName + '  (package ' + $pkg.Version + ')')
if ($null -ne $pkg.Version -and $pkg.Version -lt $PackageMinimum[$line]) {
    Write-Log ('  Package ' + $pkg.Version + ' is below ' + $PackageMinimum[$line] + ' (DSA-2025-228). Stage a newer one. Nothing was changed.') -Level ERROR
    exit 1
}

$target = $DriverMinimum[$line]
$extractDir = $env:WINDIR + '\Temp\DellCV_' + $Stamp
$exCode = Invoke-Bounded -Path $pkg.FullName -Arguments ('/s /e=' + $extractDir) -TimeoutMinutes $ExtractTimeoutMinutes
$payload = @()
if (Test-Path -LiteralPath $extractDir) { $payload = Find-PayloadDriver -Dir $extractDir -Name $DriverName }
$best = $null
foreach ($f in $payload) {
    $pv = ConvertTo-DriverVersion -Text ('' + $f.VersionInfo.FileVersion)
    Write-Log ('  Package driver: ' + $f.FullName.Substring($extractDir.Length) + '  ' + $pv)
    if ($null -ne $pv -and ($null -eq $best -or $pv -gt $best)) { $best = $pv }
}
Remove-Item -LiteralPath $extractDir -Recurse -Force -ErrorAction SilentlyContinue
if ($null -ne $best) {
    if ($best -gt $target) { $target = $best }
    if ($null -ne $before -and $before -ge $best) {
        Write-Log ('  Installed driver ' + $before + ' is already at the package driver ' + $best + '. Nothing to do.')
        exit 0
    }
} else {
    Write-Log ('  Could not read ' + $DriverName + ' from the package (extract exit ' + $exCode + '). Target is ' + $target + '; the re-read after install decides.') -Level WARN
    if (-not $DriverMinimumIsFinal[$line]) {
        Write-Log '  That target only covers plugin 245964 on this line. Rescan to confirm 275888.' -Level WARN
    }
}
Write-Log ('  Target driver: ' + $target)

if ($DryRun) {
    Write-Log ''
    Write-Log ('  [DRYRUN] Would run ' + $pkg.FullName + ' /s /l=' + $DupLog)
    Write-Log '=============================================='
    exit 0
}

# ==============================================================
# 3. Install
# ==============================================================
Write-Log ''
Write-Log '[3/4] Installing...'
$code = Invoke-Bounded -Path $pkg.FullName -Arguments ('/s /l=' + $DupLog) -TimeoutMinutes $InstallTimeoutMinutes
Write-Log ('  DUP exit: ' + (Get-DupExitMeaning $code) + '  (log: ' + $DupLog + ')')
if (Test-Path -LiteralPath $DupLog) {
    Get-Content -LiteralPath $DupLog -Tail 15 -ErrorAction SilentlyContinue | ForEach-Object { Write-Log ('    | ' + $_) }
}

# ==============================================================
# 4. Verify
# ==============================================================
Write-Log ''
Write-Log '[4/4] Verifying the driver on disk...'
Start-Sleep -Seconds 3
$after = Get-DriverVersion
Write-Log ('  ' + $DriverPath + '  before ' + $before + '  after ' + $after)
$pfro = @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations)
$pending = Test-PendingDriverRename -Operations $pfro -Name $DriverName
if ($pending) { Write-Log ('  A pending file rename replaces ' + $DriverName + ' at the next restart.') }

$r = Get-Cv3Result -After $after -Target $target -DupCode $code -PendingRename $pending -DriverId $DellDriverId[$line]
$level = if ($r.Exit -eq 0 -or $r.Exit -eq 3010) { 'INFO' } elseif ($r.Exit -eq 2) { 'WARN' } else { 'ERROR' }
Write-Log ('  RESULT: ' + $r.Message) -Level $level
if ($r.Exit -eq 0 -or $r.Exit -eq 3010) { Write-Log '  Re-run a Nessus scan (after the restart, if one is required) to confirm plugins 275888 / 245964 clear.' }
Write-Log '=============================================='
exit $r.Exit
