<#
.SYNOPSIS
    Remediation: Cisco Webex App client-side RCE (Nessus plugin 234620,
    cisco-sa-webex-app-client-rce-ufyMMYLC, CVE-2025-20236). Fixed in 44.8
    (44.6.2.30589 on the 44.6 train); later Webex App advisories need the same fix.

.DESCRIPTION
    Webex App (MSI, product name Webex, folder Cisco Spark) installs either per
    machine (C:\Program Files\Cisco Spark) or per user
    (C:\Users\<user>\AppData\Local\Programs\Cisco Spark, the default). Nessus
    reports each folder with the version of the app in it:
      cslt-217  C:\Users\grobinson\AppData\Local\Programs\Cisco Spark\  44.7.0.30285
      Fixed version : 44.8

      1. Inventory Webex.exe (CiscoCollabHost.exe if missing) in both Program
         Files folders and every profile's AppData\Local\Programs\Cisco Spark,
         plus the AutoUpgradeEnabled setting.
      2. Get the newest MSI: Cisco's admin permalink for this architecture
         (binaries.webex.com/WebexOfclDesktop-Win-64-Gold/Webex_en.msi, or
         WebexOfclDesktop-Win-Arm-64-Gold), or a staged Webex*.msi beside this
         script (EC Dependency File) or in C:\. It must be signed by Cisco, be
         the Webex product for this architecture and be at least the fixed
         version; the version is read from the MSI. Do not stage the old
         WebexTeamsDesktop-Windows-Gold/Webex.msi: it is frozen at
         44.7.0.30285, the vulnerable build. There is no 32-bit fixed build.
         The MSI is kept in C:\ProgramData\CompoSecure\Webex so users can read it.
      3. Update each old copy, per-machine copies first:
           per machine : msiexec /i ALLUSERS=1 as SYSTEM.
           per user    : SYSTEM cannot upgrade another user's per-user MSI. If
                         the user is signed in, a one-time scheduled task runs
                         as them; Active Setup is registered as well, so a user
                         who is signed out, or whose task failed, is handled at
                         their next sign-in, before Webex autostarts. The user
                         step upgrades the per-user copy (ALLUSERS=2
                         MSIINSTALLPERUSER=1), or, when a per-machine copy
                         exists, uninstalls it: Cisco's MSI refuses a per-user
                         install once HKLM\Software\Cisco Spark Native
                         OriginalInstallPath is set.
         Cisco's MSI always runs taskkill /F /IM CiscoCollabHost.exe /IM
         Webex.exe /T, which ends a meeting in progress. A per-machine install
         as SYSTEM kills every user's Webex, so it is deferred while any Webex
         runs; a per-user step is deferred while that user's Webex runs.
         -ForceClose overrides both.
      4. Verify by the Webex.exe file version of every copy.

.PARAMETER ForceClose
    Close a running Webex App (Webex.exe / CiscoCollabHost.exe) before
    updating. This ends any meeting or call in progress.

.PARAMETER DryRun
    Report the inventory and what would be done; change nothing.

.NOTES
    Deploy via Endpoint Central (SYSTEM), bare switches only. The 32-bit EC
    agent is relaunched into 64-bit PowerShell so Program Files is the 64-bit
    folder. Log: C:\Logs\CompoSecure\WebexApp_<timestamp>.log
    Exit: 0 = no copy below the fixed version is left (or none installed);
          3010 = updated, a reboot finishes it;
          2 = a copy is still old because Webex was running or its user must
              sign in (Active Setup is registered), or this is 32-bit Windows
              (no fixed build); re-run to confirm;
          1 = no usable installer, or an install failed.
    EC success codes 0,3010.
#>

[CmdletBinding()]
param(
    [switch]$ForceClose,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$FixedVersion = [version]'44.8.0.0'
$UpgradeCode = '{B9DCA8E9-B3A9-419A-9D6F-9BC3557EE72C}'
$UserTaskWaitSeconds = 900
$ActiveSetupKey = 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\CompoSecure-WebexApp'
$ProcessNames = @('Webex', 'CiscoCollabHost')

function Test-Needs64BitRelaunch {
    param([bool]$Is64BitOS, [bool]$Is64BitProcess)
    return ($Is64BitOS -and -not $Is64BitProcess)
}

function Get-RelaunchArguments {
    param([string]$ScriptPath, [bool]$ForceClose, [bool]$DryRun)
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ScriptPath)
    if ($ForceClose) { $a += '-ForceClose' }
    if ($DryRun) { $a += '-DryRun' }
    return $a
}

function Get-WbArch {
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

function Get-WbDownloadUrl {
    # $null: Cisco ships no fixed 32-bit build.
    param([string]$Arch)
    switch ($Arch) {
        'x64'   { return 'https://binaries.webex.com/WebexOfclDesktop-Win-64-Gold/Webex_en.msi' }
        'arm64' { return 'https://binaries.webex.com/WebexOfclDesktop-Win-Arm-64-Gold/Webex_en.msi' }
        'x86'   { return $null }
        default { throw ('Unknown architecture ' + $Arch) }
    }
}

function ConvertTo-WbVersion {
    # File or ProductVersion text -> [version]; $null when unreadable.
    param([string]$Text)
    if ($Text -match '^\s*(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?') {
        $b = $(if ($matches[3]) { $matches[3] } else { '0' })
        $r = $(if ($matches[4]) { $matches[4] } else { '0' })
        return [version]($matches[1] + '.' + $matches[2] + '.' + $b + '.' + $r)
    }
    return $null
}

function Get-WbProfileUser {
    # 'C:\Users\grobinson\AppData\Local\Programs\Cisco Spark' -> the
    # ProfileList entry whose ProfileImagePath is C:\Users\grobinson.
    param([string]$Dir, $Profiles)
    foreach ($p in @($Profiles)) {
        if (-not $p -or -not $p.ProfilePath) { continue }
        $prefix = $p.ProfilePath.TrimEnd('\') + '\'
        if ($Dir.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { return $p }
    }
    return $null
}

function Select-WbInstaller {
    # Newest candidate that is a Cisco-signed Webex MSI for this architecture
    # at or above the fixed version. Candidates: Path, ProductName, Arch,
    # Version, Signed.
    param($Candidates, [version]$Fixed, [string]$Arch)
    $ok = @($Candidates | Where-Object { $_ -and $_.Signed -and $_.ProductName -eq 'Webex' -and $_.Arch -eq $Arch -and $_.Version -and $_.Version -ge $Fixed })
    if ($ok.Count -eq 0) { return $null }
    return @($ok | Sort-Object -Property Version -Descending)[0]
}

function Get-WbItemAction {
    # What to do with one installed copy.
    param([string]$Scope, [version]$Version, [version]$Target, [bool]$Busy, [bool]$ForceClose, [bool]$SignedIn)
    if ($Version -ge $Target) { return 'Current' }
    if ($Busy -and -not $ForceClose) { return 'DeferInUse' }
    switch ($Scope) {
        'Machine' { return 'InstallMachine' }
        'User'    { if ($SignedIn) { return 'UserTask' } else { return 'AtSignIn' } }
        default   { throw ('Unknown scope ' + $Scope) }
    }
}

function Select-WbBusy {
    # Processes that the installer's taskkill would end for this copy: every
    # Webex on the machine for a per-machine install as SYSTEM, only the
    # user's own for a per-user step. Procs: Name, Id, Sid.
    param([string]$Scope, [string]$Sid, $Procs)
    if ($Scope -eq 'Machine') { return @($Procs | Where-Object { $_ }) }
    return @($Procs | Where-Object { $_ -and $_.Sid -eq $Sid })
}

function Get-WbMachineArguments {
    param([string]$Msi, [string]$Log)
    $q = [char]34
    return ('/i ' + $q + $Msi + $q + ' /qn /norestart ALLUSERS=1 ACCEPT_EULA=TRUE /l*v ' + $q + $Log + $q)
}

function Get-WbMsiExitMeaning {
    param([int]$Code)
    switch ($Code) {
        0     { return 'success' }
        3010  { return 'success, reboot required' }
        1602  { return 'cancelled' }
        1603  { return 'fatal error during installation (see the msiexec log)' }
        1605  { return 'product is not installed for this user' }
        1618  { return 'another installation is in progress' }
        1625  { return 'blocked by system policy' }
        1638  { return 'another version of this product is already installed' }
        1925  { return 'insufficient privileges' }
        75    { return 'Webex was running in the user session, so the update was not started' }
        76    { return 'a per-machine copy exists, but the per-user Webex registration to remove was not found' }
        default { return 'unknown (look it up; do not assume)' }
    }
}

function Get-WbUserFixScript {
    # Runs as the user (scheduled task or Active Setup). Touches only that
    # user's own per-user copy, and only when it is older than $Target.
    # Upgrades it, or removes it when a per-machine copy exists (Cisco's MSI
    # blocks the per-user install then).
    param([string]$Msi, [version]$Target)
    $sq = [char]39
    $s = @(
        '$msi = ' + $sq + $Msi + $sq
        '$target = [version]' + $sq + $Target + $sq
        '$dir = $env:LOCALAPPDATA + ' + $sq + '\Programs\Cisco Spark' + $sq
        '$exe = $dir + ' + $sq + '\Webex.exe' + $sq
        'if (-not (Test-Path -LiteralPath $exe)) { $exe = $dir + ' + $sq + '\CiscoCollabHost.exe' + $sq + ' }'
        'if (-not (Test-Path -LiteralPath $exe)) { exit 0 }'
        '$vi = (Get-Item -LiteralPath $exe).VersionInfo'
        '$v = [version](' + $sq + $sq + ' + $vi.FileMajorPart + ' + $sq + '.' + $sq + ' + $vi.FileMinorPart + ' + $sq + '.' + $sq + ' + $vi.FileBuildPart + ' + $sq + '.' + $sq + ' + $vi.FilePrivatePart)'
        'if ($v -ge $target) { exit 0 }'
        '$session = (Get-Process -Id $PID).SessionId'
        '$running = @(Get-Process -Name Webex, CiscoCollabHost -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $session })'
        'if ($running.Count -gt 0) { exit 75 }'
        '$q = [char]34'
        '$log = $env:TEMP + ' + $sq + '\Webex_PerUserUpdate.log' + $sq
        '$machine = (Get-ItemProperty -Path ' + $sq + 'HKLM:\SOFTWARE\Cisco Spark Native' + $sq + ' -Name OriginalInstallPath -ErrorAction SilentlyContinue).OriginalInstallPath'
        'if ($machine) {'
        '    $pc = @(Get-ChildItem -Path ' + $sq + 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall' + $sq + ' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match ' + $sq + '^\{[0-9A-Fa-f-]{36}\}$' + $sq + ' -and (Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue).DisplayName -eq ' + $sq + 'Webex' + $sq + ' } | ForEach-Object { $_.PSChildName })'
        '    if ($pc.Count -eq 0) { exit 76 }'
        '    $arguments = ' + $sq + '/x ' + $sq + ' + $pc[0] + ' + $sq + ' /qn /norestart /l*v ' + $sq + ' + $q + $log + $q'
        '} else {'
        '    if (-not (Test-Path -LiteralPath $msi)) { exit 0 }'
        '    $arguments = ' + $sq + '/i ' + $sq + ' + $q + $msi + $q + ' + $sq + ' /qn /norestart ALLUSERS=2 MSIINSTALLPERUSER=1 ACCEPT_EULA=TRUE /l*v ' + $sq + ' + $q + $log + $q'
        '}'
        '$p = Start-Process -FilePath ($env:SystemRoot + ' + $sq + '\System32\msiexec.exe' + $sq + ') -ArgumentList $arguments -PassThru'
        '$null = $p.Handle'
        '$p.WaitForExit()'
        'exit $p.ExitCode'
    )
    return ($s -join [Environment]::NewLine)
}

function Get-EncodedCommandLine {
    param([string]$Script)
    $b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Script))
    return ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand ' + $b64)
}

function Get-ActiveSetupVersion {
    # Active Setup re-runs a component for a user when HKLM's Version is higher
    # than the one recorded in their HKCU, so each staging gets a newer one.
    param([datetime]$Now)
    return ('' + $Now.Year + ',' + ($Now.Month * 100 + $Now.Day) + ',' + ($Now.Hour * 100 + $Now.Minute) + ',0')
}

function Get-WbOutcome {
    # Items: Version (after), Action, Result ('' | 'Failed' | 'Reboot').
    param($Items, [version]$Fixed, [bool]$InstallerMissing, [bool]$NoFixedBuild)
    $old = @($Items | Where-Object { $_.Version -lt $Fixed })
    $failed = @($Items | Where-Object { $_.Result -eq 'Failed' })
    $reboot = @($Items | Where-Object { $_.Result -eq 'Reboot' })
    if (@($Items).Count -eq 0) { return [pscustomobject]@{ Exit = 0; Summary = 'Webex App is not installed.' } }
    if ($NoFixedBuild -and $old.Count -gt 0) { return [pscustomobject]@{ Exit = 2; Summary = '32-bit Windows: Cisco ships no fixed Webex App build. Uninstall Webex or move the user to a 64-bit machine.' } }
    if ($InstallerMissing -and $old.Count -gt 0) { return [pscustomobject]@{ Exit = 1; Summary = 'No usable installer: stage Webex_en.msi from WebexOfclDesktop-Win-64-Gold or allow binaries.webex.com.' } }
    if ($failed.Count -gt 0) { return [pscustomobject]@{ Exit = 1; Summary = ('' + $failed.Count + ' install(s) failed. See the msiexec lines above.') } }
    if ($old.Count -gt 0) { return [pscustomobject]@{ Exit = 2; Summary = ('' + $old.Count + ' copy/copies still below ' + $Fixed + ': Webex in use or user must sign in. Re-run to confirm.') } }
    if ($reboot.Count -gt 0) { return [pscustomobject]@{ Exit = 3010; Summary = ('Every copy is at ' + $Fixed + ' or later; a reboot finishes the install.') } }
    return [pscustomobject]@{ Exit = 0; Summary = ('Every copy is at ' + $Fixed + ' or later.') }
}

if ($env:WEBEX_UPDATE_DOTSOURCE -eq '1') { return }

if (Test-Needs64BitRelaunch -Is64BitOS ([Environment]::Is64BitOperatingSystem) -Is64BitProcess ([Environment]::Is64BitProcess)) {
    $ps64 = $env:WINDIR + '\Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path $ps64) {
        $relaunchArgs = Get-RelaunchArguments -ScriptPath $PSCommandPath -ForceClose $ForceClose -DryRun $DryRun
        & $ps64 @relaunchArgs
        exit $LASTEXITCODE
    }
}

$LogDir   = 'C:\Logs\CompoSecure'
$LogFile  = $LogDir + '\WebexApp_' + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.log'
$StageDir = $env:ProgramData + '\CompoSecure\Webex'
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }

function Write-Log {
    param([string]$Msg, [string]$Level = 'INFO')
    $line = '[' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '] [' + $Level + '] ' + $Msg
    Write-Host $line
    Add-Content -Path $LogFile -Value $line -ErrorAction SilentlyContinue
}

function Get-FileVersion {
    param([string]$Path)
    $vi = (Get-Item -LiteralPath $Path).VersionInfo
    return (ConvertTo-WbVersion -Text ('' + $vi.FileMajorPart + '.' + $vi.FileMinorPart + '.' + $vi.FileBuildPart + '.' + $vi.FilePrivatePart))
}

function Get-WbExe {
    param([string]$Dir)
    foreach ($n in @('Webex.exe', 'CiscoCollabHost.exe')) {
        $p = $Dir + '\' + $n
        if (Test-Path -LiteralPath $p) { return $p }
    }
    return $null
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

function Get-WbInstalls {
    param($Profiles)
    $items = @()
    $machineDirs = @($env:ProgramFiles + '\Cisco Spark')
    if (${env:ProgramFiles(x86)}) { $machineDirs += (${env:ProgramFiles(x86)} + '\Cisco Spark') }
    $orig = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Cisco Spark Native' -Name OriginalInstallPath -ErrorAction SilentlyContinue).OriginalInstallPath
    if ($orig) { $machineDirs += ('' + $orig).TrimEnd('\') }
    $seen = @{}
    foreach ($d in $machineDirs) {
        if ($seen.ContainsKey($d.ToLowerInvariant())) { continue }
        $seen[$d.ToLowerInvariant()] = $true
        $exe = Get-WbExe -Dir $d
        if ($exe) {
            $items += [pscustomobject]@{ Scope = 'Machine'; Dir = $d; Version = (Get-FileVersion -Path $exe); User = $null; Action = ''; Result = '' }
        }
    }
    foreach ($p in @($Profiles)) {
        $d = $p.ProfilePath + '\AppData\Local\Programs\Cisco Spark'
        $exe = Get-WbExe -Dir $d
        if ($exe) {
            $items += [pscustomobject]@{ Scope = 'User'; Dir = $d; Version = (Get-FileVersion -Path $exe); User = $p; Action = ''; Result = '' }
        }
    }
    return $items
}

function Write-WbInstalls {
    param($Items)
    if (@($Items).Count -eq 0) { Write-Log '  No Webex App (Webex.exe / CiscoCollabHost.exe) found.'; return }
    foreach ($i in $Items) {
        $who = $(if ($i.User) { '  [' + $i.User.Name + ']' } else { '' })
        $state = $(if ($i.Version -lt $FixedVersion) { 'VULNERABLE' } else { 'ok' })
        Write-Log ('  ' + $i.Scope.PadRight(7) + ' ' + $i.Dir + '  ' + $i.Version + '  ' + $state + $who) -Level $(if ($state -eq 'ok') { 'INFO' } else { 'WARN' })
    }
}

function Get-WbProcesses {
    # Every running Webex.exe / CiscoCollabHost.exe with its owner's SID.
    $out = @()
    $filter = 'Name = ' + [char]39 + 'Webex.exe' + [char]39 + ' OR Name = ' + [char]39 + 'CiscoCollabHost.exe' + [char]39
    foreach ($p in @(Get-CimInstance -ClassName Win32_Process -Filter $filter -ErrorAction SilentlyContinue)) {
        $sid = $null
        try { $sid = (Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid -ErrorAction Stop).Sid } catch { }
        $out += [pscustomobject]@{ Name = $p.Name; Id = [int]$p.ProcessId; Sid = $sid; Path = $p.ExecutablePath }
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

function Get-InstallerCandidate {
    param([string]$Path)
    $sig = Get-AuthenticodeSignature -FilePath $Path
    $subject = $(if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' })
    $signed = (('' + $sig.Status) -eq 'Valid' -and $subject -match 'O=.?Cisco Systems, Inc\.')
    $c = [pscustomobject]@{
        Path        = $Path
        ProductName = (Get-MsiProperty -Path $Path -Name 'ProductName')
        Arch        = ('' + (Get-MsiProperty -Path $Path -Name 'MSI_ARCHTYPE')).ToLowerInvariant()
        Version     = (ConvertTo-WbVersion -Text (Get-MsiProperty -Path $Path -Name 'ProductVersion'))
        Signed      = $signed
    }
    Write-Log ('    ' + $Path + ' : ' + $c.ProductName + ' ' + $c.Version + ' ' + $c.Arch + ', signature ' + $sig.Status + $(if ($signed) { '' } else { ' ' + $subject }))
    return $c
}

function Get-WbInstaller {
    param([string]$Arch)
    if (-not (Test-Path $StageDir)) { New-Item -ItemType Directory -Path $StageDir -Force | Out-Null }
    $candidates = @()
    $url = Get-WbDownloadUrl -Arch $Arch
    $dl = $StageDir + '\Webex_download_' + $Arch + '.msi'
    Write-Log ('  Download: ' + $url)
    foreach ($attempt in 1..2) {
        try {
            Invoke-WebRequest -Uri $url -OutFile $dl -UseBasicParsing -TimeoutSec 600
            $candidates += (Get-InstallerCandidate -Path $dl)
            break
        } catch {
            $ex = $_.Exception; $msgs = @()
            while ($ex) { $msgs += $ex.Message; $ex = $ex.InnerException }
            Write-Log ('    Download attempt ' + $attempt + ' of 2 failed: ' + ($msgs -join ' | ')) -Level WARN
            Remove-Item -LiteralPath $dl -Force -ErrorAction SilentlyContinue
        }
    }
    $stagedDirs = @($PSScriptRoot, 'C:\') | Where-Object { $_ } | Sort-Object -Unique
    foreach ($d in $stagedDirs) {
        foreach ($f in @(Get-ChildItem -LiteralPath $d -Filter 'Webex*.msi' -File -ErrorAction SilentlyContinue)) {
            Write-Log ('  Staged: ' + $f.FullName)
            $candidates += (Get-InstallerCandidate -Path $f.FullName)
        }
    }
    $pick = Select-WbInstaller -Candidates $candidates -Fixed $FixedVersion -Arch $Arch
    if (-not $pick) { return $null }
    $final = $StageDir + '\Webex_' + $pick.Version + '_' + $Arch + '.msi'
    if ($pick.Path -ne $final) { Copy-Item -LiteralPath $pick.Path -Destination $final -Force }
    Get-ChildItem -LiteralPath $StageDir -Filter 'Webex_*.msi' -File -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -ne $final } | Remove-Item -Force -ErrorAction SilentlyContinue
    return [pscustomobject]@{ Path = $final; Version = $pick.Version }
}

function Invoke-Msi {
    # Full path + -NoNewWindow: a bare msiexec.exe goes through ShellExecute
    # under EC SYSTEM and fails. 1618 = installer busy, retry.
    param([string]$Arguments)
    $msiexec = $env:SystemRoot + '\System32\msiexec.exe'
    foreach ($attempt in 1..4) {
        $p = Start-Process -FilePath $msiexec -ArgumentList $Arguments -PassThru -NoNewWindow
        $null = $p.Handle
        $p.WaitForExit()
        $code = $p.ExitCode
        if ($code -ne 1618) { return $code }
        Write-Log ('    1618 = installer busy. Waiting ' + (30 * $attempt) + 's, retry ' + $attempt + '/4...') -Level WARN
        Start-Sleep -Seconds (30 * $attempt)
    }
    return $code
}

function Stop-WbProcesses {
    param($Procs)
    foreach ($p in @($Procs)) {
        Write-Log ('    Closing ' + $p.Name + ' (PID ' + $p.Id + ') -- -ForceClose.') -Level WARN
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Seconds 3
}

function Invoke-WbUserTask {
    # Returns the task's exit code (the per-user msiexec's), or -1.
    param([string]$Account, [string]$Script)
    $name = 'CompoSecure-WebexUpdate-' + ([guid]::NewGuid().ToString('N').Substring(0, 8))
    try {
        $ps = $env:SystemRoot + '\System32\WindowsPowerShell\v1.0\powershell.exe'
        $action = New-ScheduledTaskAction -Execute $ps -Argument (Get-EncodedCommandLine -Script $Script)
        $principal = New-ScheduledTaskPrincipal -UserId $Account -LogonType Interactive -RunLevel Limited
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds $UserTaskWaitSeconds)
        Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings -Force | Out-Null
        Start-ScheduledTask -TaskName $name
        $sw = [Diagnostics.Stopwatch]::StartNew()
        Start-Sleep -Seconds 5
        while ($sw.Elapsed.TotalSeconds -lt $UserTaskWaitSeconds) {
            if (('' + (Get-ScheduledTask -TaskName $name).State) -ne 'Running') { break }
            Start-Sleep -Seconds 10
        }
        $info = Get-ScheduledTaskInfo -TaskName $name
        if (('' + (Get-ScheduledTask -TaskName $name).State) -eq 'Running') {
            Write-Log ('    Task still running after ' + $UserTaskWaitSeconds + 's; stopping it.') -Level ERROR
            Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
            return -1
        }
        return [int]$info.LastTaskResult
    } catch {
        Write-Log ('    Scheduled task failed: ' + $_.Exception.Message) -Level ERROR
        return -1
    } finally {
        Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
    }
}

function Register-WbActiveSetup {
    param([string]$Script)
    $ver = Get-ActiveSetupVersion -Now (Get-Date)
    if (-not (Test-Path $ActiveSetupKey)) { New-Item -Path $ActiveSetupKey -Force | Out-Null }
    Set-ItemProperty -Path $ActiveSetupKey -Name '(default)' -Value 'CompoSecure Webex App update' -ErrorAction Stop
    Set-ItemProperty -Path $ActiveSetupKey -Name StubPath -Value ('powershell.exe ' + (Get-EncodedCommandLine -Script $Script)) -ErrorAction Stop
    Set-ItemProperty -Path $ActiveSetupKey -Name Version -Value $ver -ErrorAction Stop
    Set-ItemProperty -Path $ActiveSetupKey -Name IsInstalled -Value 1 -Type DWord -ErrorAction Stop
    Write-Log ('  Registered Active Setup ' + $ActiveSetupKey + ' (Version ' + $ver + '): each user')
    Write-Log '  with an older per-user copy is handled once at their next sign-in.'
}

$arch = Get-WbArch -ProcArch $env:PROCESSOR_ARCHITECTURE -ProcArchW6432 $env:PROCESSOR_ARCHITEW6432

Write-Log '=============================================='
Write-Log ' Cisco Webex App -- plugin 234620 (CVE-2025-20236)'
Write-Log (' Host       : ' + $env:COMPUTERNAME + ' (' + $arch + ')')
Write-Log (' Fixed      : ' + $FixedVersion)
Write-Log (' ForceClose : ' + $ForceClose)
Write-Log (' DryRun     : ' + $DryRun)
if ($MyInvocation.Line) { Write-Log (' Invoked as : ' + $MyInvocation.Line.Trim()) }
Write-Log '=============================================='

Write-Log ''
Write-Log '[1/4] Inventory'
$profiles = @(Get-UserProfiles)
$items = @(Get-WbInstalls -Profiles $profiles | Sort-Object -Property @{ Expression = { $_.Scope -ne 'Machine' } })
Write-WbInstalls -Items $items
$au = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Cisco Spark Native' -Name AutoUpgradeEnabled -ErrorAction SilentlyContinue).AutoUpgradeEnabled
Write-Log ('  Webex AutoUpgradeEnabled (HKLM): ' + $(if ($null -eq $au) { 'not set (per-user installs upgrade themselves while running)' } elseif (('' + $au) -eq '0') { '0 (Webex self-update turned off)' } else { '' + $au }))
$old = @($items | Where-Object { $_.Version -lt $FixedVersion })
if ($old.Count -eq 0) {
    $o = Get-WbOutcome -Items $items -Fixed $FixedVersion -InstallerMissing $false -NoFixedBuild $false
    Write-Log ''
    Write-Log $o.Summary
    Write-Log '=============================================='
    exit $o.Exit
}
if (-not (Get-WbDownloadUrl -Arch $arch)) {
    $o = Get-WbOutcome -Items $items -Fixed $FixedVersion -InstallerMissing $true -NoFixedBuild $true
    Write-Log ''
    Write-Log $o.Summary -Level WARN
    Write-Log '=============================================='
    exit $o.Exit
}

Write-Log ''
Write-Log '[2/4] Getting the newest MSI'
$msi = Get-WbInstaller -Arch $arch
if (-not $msi) {
    Write-Log ('  No Cisco-signed Webex ' + $arch + ' MSI at ' + $FixedVersion + ' or later was found.') -Level ERROR
    $o = Get-WbOutcome -Items $items -Fixed $FixedVersion -InstallerMissing $true -NoFixedBuild $false
    Write-Log ''
    Write-Log $o.Summary -Level ERROR
    Write-Log '=============================================='
    exit $o.Exit
}
Write-Log ('  Using ' + $msi.Path + ' (' + $msi.Version + ')')

Write-Log ''
Write-Log '[3/4] Updating'
$signedIn = Get-SignedInUsers
$userScript = Get-WbUserFixScript -Msi $msi.Path -Target $FixedVersion
$needActiveSetup = $false
foreach ($i in $items) {
    $sid = $(if ($i.User) { $i.User.Sid } else { $null })
    $busy = @(Select-WbBusy -Scope $i.Scope -Sid $sid -Procs @(Get-WbProcesses))
    $sidSignedIn = ($i.User -and $signedIn.ContainsKey($i.User.Sid))
    $i.Action = Get-WbItemAction -Scope $i.Scope -Version $i.Version -Target $FixedVersion -Busy ($busy.Count -gt 0) -ForceClose ([bool]$ForceClose) -SignedIn $sidSignedIn
    $label = $i.Dir + $(if ($i.User) { ' [' + $i.User.Name + ']' } else { '' })
    if ($i.Action -ne 'Current') { Write-Log ('  ' + $label + ' : ' + $i.Version + ' -> ' + $msi.Version + ' (' + $i.Action + ')') }
    if ($DryRun -and $i.Action -ne 'Current') { Write-Log '    [DRYRUN] no change.'; continue }
    if ($busy.Count -gt 0 -and $ForceClose -and $i.Action -ne 'Current') { Stop-WbProcesses -Procs $busy }
    switch ($i.Action) {
        'Current'        { }
        'DeferInUse'     {
            Write-Log ('    In use: ' + (($busy | ForEach-Object { $_.Name + ' PID ' + $_.Id }) -join ', ') + '. The installer would kill it (ending any meeting);') -Level WARN
            Write-Log '    re-run when Webex is closed, or pass -ForceClose.' -Level WARN
            if ($i.Scope -eq 'User') { $needActiveSetup = $true }
        }
        'InstallMachine' {
            $log = $LogDir + '\Webex_msiexec_machine.log'
            $rc = Invoke-Msi -Arguments (Get-WbMachineArguments -Msi $msi.Path -Log $log)
            Write-Log ('    msiexec exit ' + $rc + ': ' + (Get-WbMsiExitMeaning -Code $rc) + ' (log: ' + $log + ')') -Level $(if ($rc -eq 0 -or $rc -eq 3010) { 'INFO' } else { 'ERROR' })
            if ($rc -eq 3010) { $i.Result = 'Reboot' } elseif ($rc -ne 0) { $i.Result = 'Failed' }
        }
        'UserTask'       {
            $acct = $signedIn[$i.User.Sid]
            Write-Log ('    ' + $acct + ' is signed in: running the per-user step as them.')
            $rc = Invoke-WbUserTask -Account $acct -Script $userScript
            Write-Log ('    Per-user msiexec exit ' + $rc + ': ' + (Get-WbMsiExitMeaning -Code $rc) + ' (log: ' + $i.User.ProfilePath + '\AppData\Local\Temp\Webex_PerUserUpdate.log)') -Level $(if ($rc -eq 0 -or $rc -eq 3010) { 'INFO' } else { 'WARN' })
            if ($rc -eq 3010) { $i.Result = 'Reboot' }
            elseif ($rc -eq 75) { $needActiveSetup = $true }
            elseif ($rc -ne 0) { $i.Result = 'Failed'; $needActiveSetup = $true }
        }
        'AtSignIn'       {
            Write-Log ('    ' + $i.User.Name + ' is not signed in: handled at their next sign-in.')
            $needActiveSetup = $true
        }
        default          { throw ('Unhandled action ' + $i.Action) }
    }
}
if ($needActiveSetup -and -not $DryRun) {
    try { Register-WbActiveSetup -Script $userScript } catch { Write-Log ('  FAILED to register Active Setup: ' + $_.Exception.Message) -Level ERROR }
}
if ($DryRun) {
    Write-Log '=============================================='
    exit 0
}

Write-Log ''
Write-Log '[4/4] Verification'
Start-Sleep -Seconds 3
$after = @(Get-WbInstalls -Profiles $profiles)
foreach ($a in $after) {
    $before = @($items | Where-Object { $_.Dir -eq $a.Dir })[0]
    if ($before) { $a.Action = $before.Action; $a.Result = $before.Result }
    if ($a.Result -eq 'Failed' -and $a.Version -ge $FixedVersion) { $a.Result = '' }
}
Write-WbInstalls -Items $after
$o = Get-WbOutcome -Items $after -Fixed $FixedVersion -InstallerMissing $false -NoFixedBuild $false
Write-Log ''
Write-Log $o.Summary -Level $(if ($o.Exit -eq 0) { 'INFO' } elseif ($o.Exit -eq 1) { 'ERROR' } else { 'WARN' })
if ($o.Exit -eq 0 -or $o.Exit -eq 3010) { Write-Log 'Re-run a Nessus scan to confirm plugin 234620 clears.' }
Write-Log '=============================================='
exit $o.Exit
