<#
.SYNOPSIS
    Remediation: Remote Desktop client for Windows (MSRDC) security updates
    (Nessus plugin 350096, September 2026: CVE-2026-78463, CVE-2026-80074,
    CVE-2026-80077, CVE-2026-57098; later MSRDC advisories need the same fix).

.DESCRIPTION
    The Remote Desktop client (MSI, product name Remote Desktop) installs either
    per machine (C:\Program Files\Remote Desktop) or per user
    (C:\Users\<user>\AppData\Local\Apps\Remote Desktop). Nessus reports each
    folder with the version of the client in it, so every copy below the
    fixed build must move forward:
      cslt-013    C:\Program Files\Remote Desktop                         1.2.6424.0
      csprxps-03  C:\Users\dmoloney\AppData\Local\Apps\Remote Desktop     1.2.7214.0
      Fixed version : 1.2.7279

      1. Inventory msrdcw.exe in both Program Files folders and in every
         profile's AppData\Local\Apps\Remote Desktop, plus the MSRDC
         AutomaticUpdates policy (0 explains a per-user copy that never
         updated itself).
      2. Get the newest MSI: Microsoft's permalink for this architecture
         (go.microsoft.com/fwlink/?linkid=2139369 x64, 2139456 x86, 2139370
         ARM64), or a staged RemoteDesktop_*.msi beside this script (EC
         Dependency File) or in C:\. It must be signed by Microsoft, be the
         Remote Desktop product and be at least the fixed version. The
         version is read from the MSI, not the file name. It is kept in
         C:\ProgramData\CompoSecure\RemoteDesktop so users can read it.
      3. Update each old copy:
           per machine : msiexec /i ALLUSERS=1 as SYSTEM.
           per user    : SYSTEM cannot upgrade another user's per-user MSI. If
                         the user is signed in, a one-time scheduled task runs
                         msiexec /i ALLUSERS=2 MSIINSTALLPERUSER=1 as them.
                         Active Setup is registered as well, so a user who is
                         signed out, or whose task failed, is updated at their
                         next sign-in, before the desktop (and the client)
                         starts.
         A copy whose msrdc.exe / msrdcw.exe is running is left alone unless
         -ForceClose: closing it drops that user's remote sessions.
      4. Verify by the msrdcw.exe file version of every copy.

    MSRDC is superseded by Windows App, but Microsoft still ships its security
    updates through the same permalinks.

.PARAMETER ForceClose
    Close a running Remote Desktop client (msrdc.exe / msrdcw.exe) before
    updating its copy. This disconnects the user's remote sessions.

.PARAMETER DryRun
    Report the inventory and what would be done; change nothing.

.NOTES
    Deploy via Endpoint Central (SYSTEM), bare switches only. The 32-bit EC
    agent is relaunched into 64-bit PowerShell so Program Files is the 64-bit
    folder. Log: C:\Logs\CompoSecure\RemoteDesktopClient_<timestamp>.log
    Exit: 0 = no copy below the fixed version is left (or none installed);
          3010 = updated, a reboot finishes it;
          2 = a copy is still old because the client was in use or its user
              must sign in (Active Setup is registered); re-run to confirm;
          1 = no usable installer, or an install failed.
    EC success codes 0,3010.
#>

[CmdletBinding()]
param(
    [switch]$ForceClose,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$FixedVersion = [version]'1.2.7279.0'
$UserTaskWaitSeconds = 600
$ActiveSetupKey = 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\CompoSecure-RemoteDesktopClient'
$ExeName = 'msrdcw.exe'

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

function Get-RdArch {
    # PROCESSOR_ARCHITEW6432 is set only inside a 32-bit process on 64-bit
    # Windows and holds the real architecture.
    param([string]$ProcArch, [string]$ProcArchW6432)
    $a = $(if ($ProcArchW6432) { $ProcArchW6432 } else { $ProcArch })
    switch -Regex ($a) {
        '^(?i)AMD64$' { return 'x64' }
        '^(?i)ARM64$' { return 'ARM64' }
        '^(?i)x86$'   { return 'x86' }
    }
    return 'x64'
}

function Get-RdDownloadUrl {
    param([string]$Arch)
    switch ($Arch) {
        'x64'   { return 'https://go.microsoft.com/fwlink/?linkid=2139369' }
        'x86'   { return 'https://go.microsoft.com/fwlink/?linkid=2139456' }
        'ARM64' { return 'https://go.microsoft.com/fwlink/?linkid=2139370' }
        default { throw ('Unknown architecture ' + $Arch) }
    }
}

function ConvertTo-RdVersion {
    # File or ProductVersion text -> [version]; $null when unreadable.
    param([string]$Text)
    if ($Text -match '^\s*(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?') {
        $rev = $(if ($matches[4]) { $matches[4] } else { '0' })
        return [version]($matches[1] + '.' + $matches[2] + '.' + $matches[3] + '.' + $rev)
    }
    return $null
}

function Get-RdProfileUser {
    # 'C:\Users\dmoloney\AppData\Local\Apps\Remote Desktop' -> the ProfileList
    # entry whose ProfileImagePath is C:\Users\dmoloney.
    param([string]$Dir, $Profiles)
    foreach ($p in @($Profiles)) {
        if (-not $p -or -not $p.ProfilePath) { continue }
        $prefix = $p.ProfilePath.TrimEnd('\') + '\'
        if ($Dir.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { return $p }
    }
    return $null
}

function Select-RdInstaller {
    # Newest candidate that is a signed Remote Desktop MSI at or above the
    # fixed version. Candidates: Path, ProductName, Version, Signed.
    param($Candidates, [version]$Fixed)
    $ok = @($Candidates | Where-Object { $_ -and $_.Signed -and $_.ProductName -eq 'Remote Desktop' -and $_.Version -and $_.Version -ge $Fixed })
    if ($ok.Count -eq 0) { return $null }
    return @($ok | Sort-Object -Property Version -Descending)[0]
}

function Get-RdItemAction {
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

function Get-RdMsiArguments {
    param([string]$Msi, [string]$Log, [string]$Scope)
    $q = [char]34
    $a = '/i ' + $q + $Msi + $q + ' /qn /norestart '
    switch ($Scope) {
        'Machine' { $a += 'ALLUSERS=1' }
        'User'    { $a += 'ALLUSERS=2 MSIINSTALLPERUSER=1' }
        default   { throw ('Unknown scope ' + $Scope) }
    }
    return ($a + ' /l*v ' + $q + $Log + $q)
}

function Get-RdMsiExitMeaning {
    param([int]$Code)
    switch ($Code) {
        0     { return 'success' }
        3010  { return 'success, reboot required' }
        1602  { return 'cancelled' }
        1603  { return 'fatal error during installation (see the msiexec log)' }
        1618  { return 'another installation is in progress' }
        1625  { return 'blocked by system policy' }
        1638  { return 'another version of this product is already installed' }
        1925  { return 'insufficient privileges' }
        75    { return 'the client was running in the user session, so the update was not started' }
        default { return 'unknown (look it up; do not assume)' }
    }
}

function Get-RdUserFixScript {
    # Runs as the user (scheduled task or Active Setup). Touches only that
    # user's own per-user copy, and only when it is older than the MSI.
    param([string]$Msi, [version]$Target)
    $s = @(
        '$msi = ' + [char]39 + $Msi + [char]39
        '$target = [version]' + [char]39 + $Target + [char]39
        '$dir = $env:LOCALAPPDATA + ' + [char]39 + '\Apps\Remote Desktop' + [char]39
        '$exe = $dir + ' + [char]39 + '\msrdcw.exe' + [char]39
        'if (-not (Test-Path -LiteralPath $exe) -or -not (Test-Path -LiteralPath $msi)) { exit 0 }'
        '$vi = (Get-Item -LiteralPath $exe).VersionInfo'
        '$v = [version](' + [char]39 + [char]39 + ' + $vi.FileMajorPart + ' + [char]39 + '.' + [char]39 + ' + $vi.FileMinorPart + ' + [char]39 + '.' + [char]39 + ' + $vi.FileBuildPart + ' + [char]39 + '.' + [char]39 + ' + $vi.FilePrivatePart)'
        'if ($v -ge $target) { exit 0 }'
        '$running = @(Get-Process -Name msrdc, msrdcw -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($dir + ' + [char]39 + '\' + [char]39 + ', [StringComparison]::OrdinalIgnoreCase) })'
        'if ($running.Count -gt 0) { exit 75 }'
        '$q = [char]34'
        '$log = $env:TEMP + ' + [char]39 + '\RemoteDesktop_PerUserUpdate.log' + [char]39
        '$p = Start-Process -FilePath ($env:SystemRoot + ' + [char]39 + '\System32\msiexec.exe' + [char]39 + ') -ArgumentList (' + [char]39 + '/i ' + [char]39 + ' + $q + $msi + $q + ' + [char]39 + ' /qn /norestart ALLUSERS=2 MSIINSTALLPERUSER=1 /l*v ' + [char]39 + ' + $q + $log + $q) -PassThru'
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

function Get-RdOutcome {
    # Items: Version (after), Action, Result ('' | 'Failed' | 'Reboot').
    param($Items, [version]$Fixed, [bool]$InstallerMissing)
    $old = @($Items | Where-Object { $_.Version -lt $Fixed })
    $failed = @($Items | Where-Object { $_.Result -eq 'Failed' })
    $reboot = @($Items | Where-Object { $_.Result -eq 'Reboot' })
    if (@($Items).Count -eq 0) { return [pscustomobject]@{ Exit = 0; Summary = 'Remote Desktop client is not installed.' } }
    if ($InstallerMissing -and $old.Count -gt 0) { return [pscustomobject]@{ Exit = 1; Summary = 'No usable installer: stage RemoteDesktop_<version>_<arch>.msi or allow go.microsoft.com and res.cdn.office.net.' } }
    if ($failed.Count -gt 0) { return [pscustomobject]@{ Exit = 1; Summary = ('' + $failed.Count + ' install(s) failed. See the msiexec lines above.') } }
    if ($old.Count -gt 0) { return [pscustomobject]@{ Exit = 2; Summary = ('' + $old.Count + ' copy/copies still below ' + $Fixed + ': client in use or user must sign in. Re-run to confirm.') } }
    if ($reboot.Count -gt 0) { return [pscustomobject]@{ Exit = 3010; Summary = ('Every copy is at ' + $Fixed + ' or later; a reboot finishes the install.') } }
    return [pscustomobject]@{ Exit = 0; Summary = ('Every copy is at ' + $Fixed + ' or later.') }
}

if ($env:RDCLIENT_UPDATE_DOTSOURCE -eq '1') { return }

if (Test-Needs64BitRelaunch -Is64BitOS ([Environment]::Is64BitOperatingSystem) -Is64BitProcess ([Environment]::Is64BitProcess)) {
    $ps64 = $env:WINDIR + '\Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path $ps64) {
        $relaunchArgs = Get-RelaunchArguments -ScriptPath $PSCommandPath -ForceClose $ForceClose -DryRun $DryRun
        & $ps64 @relaunchArgs
        exit $LASTEXITCODE
    }
}

$LogDir   = 'C:\Logs\CompoSecure'
$LogFile  = $LogDir + '\RemoteDesktopClient_' + (Get-Date -Format 'yyyyMMdd_HHmmss') + '.log'
$StageDir = $env:ProgramData + '\CompoSecure\RemoteDesktop'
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
    return (ConvertTo-RdVersion -Text ('' + $vi.FileMajorPart + '.' + $vi.FileMinorPart + '.' + $vi.FileBuildPart + '.' + $vi.FilePrivatePart))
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

function Get-RdInstalls {
    param($Profiles)
    $items = @()
    $machineDirs = @($env:ProgramFiles + '\Remote Desktop')
    if (${env:ProgramFiles(x86)}) { $machineDirs += (${env:ProgramFiles(x86)} + '\Remote Desktop') }
    foreach ($d in ($machineDirs | Sort-Object -Unique)) {
        $exe = $d + '\' + $ExeName
        if (Test-Path -LiteralPath $exe) {
            $items += [pscustomobject]@{ Scope = 'Machine'; Dir = $d; Version = (Get-FileVersion -Path $exe); User = $null; Action = ''; Result = '' }
        }
    }
    foreach ($p in @($Profiles)) {
        $d = $p.ProfilePath + '\AppData\Local\Apps\Remote Desktop'
        $exe = $d + '\' + $ExeName
        if (Test-Path -LiteralPath $exe) {
            $items += [pscustomobject]@{ Scope = 'User'; Dir = $d; Version = (Get-FileVersion -Path $exe); User = $p; Action = ''; Result = '' }
        }
    }
    return $items
}

function Write-RdInstalls {
    param($Items)
    if (@($Items).Count -eq 0) { Write-Log '  No Remote Desktop client (msrdcw.exe) found.'; return }
    foreach ($i in $Items) {
        $who = $(if ($i.User) { '  [' + $i.User.Name + ']' } else { '' })
        $state = $(if ($i.Version -lt $FixedVersion) { 'VULNERABLE' } else { 'ok' })
        Write-Log ('  ' + $i.Scope.PadRight(7) + ' ' + $i.Dir + '  ' + $i.Version + '  ' + $state + $who) -Level $(if ($state -eq 'ok') { 'INFO' } else { 'WARN' })
    }
}

function Get-RdBusy {
    # Running msrdc.exe / msrdcw.exe whose image is inside $Dir.
    param([string]$Dir)
    $prefix = $Dir.TrimEnd('\') + '\'
    return @(Get-Process -Name msrdc, msrdcw -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) })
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
    $signed = (('' + $sig.Status) -eq 'Valid' -and $subject -match 'O=Microsoft Corporation')
    $c = [pscustomobject]@{
        Path        = $Path
        ProductName = (Get-MsiProperty -Path $Path -Name 'ProductName')
        Version     = (ConvertTo-RdVersion -Text (Get-MsiProperty -Path $Path -Name 'ProductVersion'))
        Signed      = $signed
    }
    Write-Log ('    ' + $Path + ' : ' + $c.ProductName + ' ' + $c.Version + ', signature ' + $sig.Status + $(if ($signed) { '' } else { ' ' + $subject }))
    return $c
}

function Get-RdInstaller {
    param([string]$Arch)
    if (-not (Test-Path $StageDir)) { New-Item -ItemType Directory -Path $StageDir -Force | Out-Null }
    $candidates = @()
    $url = Get-RdDownloadUrl -Arch $Arch
    $dl = $StageDir + '\RemoteDesktop_download_' + $Arch + '.msi'
    Write-Log ('  Download: ' + $url)
    foreach ($attempt in 1..2) {
        try {
            Invoke-WebRequest -Uri $url -OutFile $dl -UseBasicParsing -TimeoutSec 300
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
        foreach ($f in @(Get-ChildItem -LiteralPath $d -Filter 'RemoteDesktop*.msi' -File -ErrorAction SilentlyContinue)) {
            if ($f.Name -notmatch ('(?i)_' + $Arch + '(?:\s*\(\d+\))?\.msi$')) { continue }
            Write-Log ('  Staged: ' + $f.FullName)
            $candidates += (Get-InstallerCandidate -Path $f.FullName)
        }
    }
    $pick = Select-RdInstaller -Candidates $candidates -Fixed $FixedVersion
    if (-not $pick) { return $null }
    $final = $StageDir + '\RemoteDesktop_' + $pick.Version + '_' + $Arch + '.msi'
    if ($pick.Path -ne $final) { Copy-Item -LiteralPath $pick.Path -Destination $final -Force }
    Get-ChildItem -LiteralPath $StageDir -Filter 'RemoteDesktop_*.msi' -File -ErrorAction SilentlyContinue |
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

function Stop-RdClient {
    param($Procs)
    foreach ($p in @($Procs)) {
        Write-Log ('    Closing ' + $p.Name + ' (PID ' + $p.Id + ') -- -ForceClose.') -Level WARN
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Seconds 3
}

function Invoke-RdUserTask {
    # Returns the task's exit code (the per-user msiexec's), or -1.
    param([string]$Account, [string]$Script)
    $name = 'CompoSecure-RemoteDesktopUpdate-' + ([guid]::NewGuid().ToString('N').Substring(0, 8))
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

function Register-RdActiveSetup {
    param([string]$Script)
    $ver = Get-ActiveSetupVersion -Now (Get-Date)
    if (-not (Test-Path $ActiveSetupKey)) { New-Item -Path $ActiveSetupKey -Force | Out-Null }
    Set-ItemProperty -Path $ActiveSetupKey -Name '(default)' -Value 'CompoSecure Remote Desktop client update' -ErrorAction Stop
    Set-ItemProperty -Path $ActiveSetupKey -Name StubPath -Value ('powershell.exe ' + (Get-EncodedCommandLine -Script $Script)) -ErrorAction Stop
    Set-ItemProperty -Path $ActiveSetupKey -Name Version -Value $ver -ErrorAction Stop
    Set-ItemProperty -Path $ActiveSetupKey -Name IsInstalled -Value 1 -Type DWord -ErrorAction Stop
    Write-Log ('  Registered Active Setup ' + $ActiveSetupKey + ' (Version ' + $ver + '): each user')
    Write-Log '  with an older per-user copy is updated once at their next sign-in.'
}

$arch = Get-RdArch -ProcArch $env:PROCESSOR_ARCHITECTURE -ProcArchW6432 $env:PROCESSOR_ARCHITEW6432

Write-Log '=============================================='
Write-Log ' Remote Desktop client (MSRDC) -- plugin 350096'
Write-Log (' Host       : ' + $env:COMPUTERNAME + ' (' + $arch + ')')
Write-Log (' Fixed      : ' + $FixedVersion)
Write-Log (' ForceClose : ' + $ForceClose)
Write-Log (' DryRun     : ' + $DryRun)
if ($MyInvocation.Line) { Write-Log (' Invoked as : ' + $MyInvocation.Line.Trim()) }
Write-Log '=============================================='

Write-Log ''
Write-Log '[1/4] Inventory'
$profiles = @(Get-UserProfiles)
$items = @(Get-RdInstalls -Profiles $profiles)
Write-RdInstalls -Items $items
$au = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\MSRDC\Policies' -Name AutomaticUpdates -ErrorAction SilentlyContinue).AutomaticUpdates
Write-Log ('  MSRDC AutomaticUpdates policy: ' + $(if ($null -eq $au) { 'not set (default 2: per-user copies update silently when closed)' } elseif (('' + $au) -eq '0') { '0 (updates turned off)' } else { '' + $au }))
$old = @($items | Where-Object { $_.Version -lt $FixedVersion })
if ($old.Count -eq 0) {
    $o = Get-RdOutcome -Items $items -Fixed $FixedVersion -InstallerMissing $false
    Write-Log ''
    Write-Log $o.Summary
    Write-Log '=============================================='
    exit $o.Exit
}

Write-Log ''
Write-Log '[2/4] Getting the newest MSI'
$msi = Get-RdInstaller -Arch $arch
if (-not $msi) {
    Write-Log ('  No signed Remote Desktop MSI at ' + $FixedVersion + ' or later was found.') -Level ERROR
    $o = Get-RdOutcome -Items $items -Fixed $FixedVersion -InstallerMissing $true
    Write-Log ''
    Write-Log $o.Summary -Level ERROR
    Write-Log '=============================================='
    exit $o.Exit
}
Write-Log ('  Using ' + $msi.Path + ' (' + $msi.Version + ')')

Write-Log ''
Write-Log '[3/4] Updating'
$signedIn = Get-SignedInUsers
$userScript = Get-RdUserFixScript -Msi $msi.Path -Target $msi.Version
$needActiveSetup = $false
foreach ($i in $items) {
    $busy = @(Get-RdBusy -Dir $i.Dir)
    $sidSignedIn = ($i.User -and $signedIn.ContainsKey($i.User.Sid))
    $i.Action = Get-RdItemAction -Scope $i.Scope -Version $i.Version -Target $FixedVersion -Busy ($busy.Count -gt 0) -ForceClose ([bool]$ForceClose) -SignedIn $sidSignedIn
    $label = $i.Dir + $(if ($i.User) { ' [' + $i.User.Name + ']' } else { '' })
    if ($i.Action -ne 'Current') { Write-Log ('  ' + $label + ' : ' + $i.Version + ' -> ' + $msi.Version + ' (' + $i.Action + ')') }
    if ($DryRun -and $i.Action -ne 'Current') { Write-Log '    [DRYRUN] no change.'; continue }
    if ($busy.Count -gt 0 -and $ForceClose -and $i.Action -ne 'Current') { Stop-RdClient -Procs $busy }
    switch ($i.Action) {
        'Current'        { }
        'DeferInUse'     {
            Write-Log ('    In use: ' + (($busy | ForEach-Object { $_.Name + ' PID ' + $_.Id }) -join ', ') + '. Not closing it (that drops remote sessions);') -Level WARN
            Write-Log '    re-run when the client is closed, or pass -ForceClose.' -Level WARN
            if ($i.Scope -eq 'User') { $needActiveSetup = $true }
        }
        'InstallMachine' {
            $log = $LogDir + '\RemoteDesktop_msiexec_machine.log'
            $rc = Invoke-Msi -Arguments (Get-RdMsiArguments -Msi $msi.Path -Log $log -Scope 'Machine')
            Write-Log ('    msiexec exit ' + $rc + ': ' + (Get-RdMsiExitMeaning -Code $rc) + ' (log: ' + $log + ')') -Level $(if ($rc -eq 0 -or $rc -eq 3010) { 'INFO' } else { 'ERROR' })
            if ($rc -eq 3010) { $i.Result = 'Reboot' } elseif ($rc -ne 0) { $i.Result = 'Failed' }
        }
        'UserTask'       {
            $acct = $signedIn[$i.User.Sid]
            Write-Log ('    ' + $acct + ' is signed in: running the per-user install as them.')
            $rc = Invoke-RdUserTask -Account $acct -Script $userScript
            Write-Log ('    Per-user msiexec exit ' + $rc + ': ' + (Get-RdMsiExitMeaning -Code $rc) + ' (log: ' + $i.User.ProfilePath + '\AppData\Local\Temp\RemoteDesktop_PerUserUpdate.log)') -Level $(if ($rc -eq 0 -or $rc -eq 3010) { 'INFO' } else { 'WARN' })
            if ($rc -eq 3010) { $i.Result = 'Reboot' }
            elseif ($rc -eq 75) { $needActiveSetup = $true }
            elseif ($rc -ne 0) { $i.Result = 'Failed'; $needActiveSetup = $true }
        }
        'AtSignIn'       {
            Write-Log ('    ' + $i.User.Name + ' is not signed in: updated at their next sign-in.')
            $needActiveSetup = $true
        }
        default          { throw ('Unhandled action ' + $i.Action) }
    }
}
if ($needActiveSetup -and -not $DryRun) {
    try { Register-RdActiveSetup -Script $userScript } catch { Write-Log ('  FAILED to register Active Setup: ' + $_.Exception.Message) -Level ERROR }
}
if ($DryRun) {
    Write-Log '=============================================='
    exit 0
}

Write-Log ''
Write-Log '[4/4] Verification'
Start-Sleep -Seconds 3
$after = @(Get-RdInstalls -Profiles $profiles)
foreach ($a in $after) {
    $before = @($items | Where-Object { $_.Dir -eq $a.Dir })[0]
    if ($before) { $a.Action = $before.Action; $a.Result = $before.Result }
    if ($a.Result -eq 'Failed' -and $a.Version -ge $FixedVersion) { $a.Result = '' }
}
Write-RdInstalls -Items $after
$o = Get-RdOutcome -Items $after -Fixed $FixedVersion -InstallerMissing $false
Write-Log ''
Write-Log $o.Summary -Level $(if ($o.Exit -eq 0) { 'INFO' } elseif ($o.Exit -eq 1) { 'ERROR' } else { 'WARN' })
if ($o.Exit -eq 0 -or $o.Exit -eq 3010) { Write-Log 'Re-run a Nessus scan to confirm plugin 350096 clears.' }
Write-Log '=============================================='
exit $o.Exit
