<#
.SYNOPSIS
    Removes Dell SupportAssist (and the product that owns its DTP
    diagnostics folder) so its .NET 8 app files stop blocking .NET 8
    removal. Keeps Dell SupportAssist OS Recovery Plugin for Dell Update. (v4)

.DESCRIPTION
    CSPC-041 / CSPC-042 (Citrix Workspace already 2610): the .NET 8
    readiness scan in Update-CitrixWorkspace.ps1 blocked only on Dell files
    whose *.runtimeconfig.json targets .NET 8:
      C:\Program Files\Dell\DTP\DiagnosticsSubAgent\*DiagnosticWrapper.runtimeconfig.json
        (Accelerometer, AFXLED, ALS, Audio, Battery, Gps, Gyrometer,
         KeyboardBacklight, OpticalDrive, ProximitySensor, TobiiEyeTracker)
      C:\Program Files\Dell\SupportAssistAgent\bin\Dell.SupportAssist.Client.UIHelper.runtimeconfig.json

    Steps:
      1. Inventory: Dell Add/Remove Programs entries in both registry views
         (hidden SystemComponent entries too, so Burn bundle children are
         seen), and the owner of each target folder
         (<Program Files>\Dell\SupportAssistAgent and \Dell\DTP\
         DiagnosticsSubAgent). The owner is read from Windows Installer
         component registrations (UserData\*\Components) and from ARP
         InstallLocation, because Dell ships DiagnosticsSubAgent with
         different products (SupportAssist 4.x, Dell Core Services,
         SupportAssist PC Analytics).
         Each Dell entry gets an action:
           Remove    : DisplayName starts with 'Dell SupportAssist' (home,
                       business, Remediation, PC Analytics...), or it owns
                       a target folder;
           Keep      : Dell SupportAssist OS Recovery Plugin for Dell Update
                       (unless -IncludeOSRecoveryPlugin);
           Protected : Dell Command | *, Dell Update (and its plugins),
                       Dell Optimizer, Dell Power Manager, drivers
                       (ControlVault, firmware, BIOS too). Never
                       touched, even when they own a target folder;
           Hold      : a shared Dell platform (Core Services, TechHub) that
                       owns a target folder while Dell Optimizer, Pair,
                       Peripheral Manager or Power Manager is installed.
         The .NET 8 runtimeconfig files under Program Files\Dell and
         Program Files (x86)\Dell are listed with what will happen to them.
      2. Stop SupportAssist services and every process running from the
         folders being removed.
      3. Silent uninstall, Burn bundles first (their child MSI goes with
         them), then MSIs; ARP is re-read before and after each one:
           Burn bundle : QuietUninstallString, e.g. ...\Package Cache\{id}\
                         DellSupportAssistRemediationServiceInstaller.exe
                         /uninstall /quiet (adds /norestart)
           MSI         : msiexec /x {code} /qn /norestart REBOOT=ReallySuppress /l*v <log>
           NSIS        : SupportAssistUninstaller.exe / uninstaller.exe /S
      4. Leftover target folders are deleted only when no product that owns
         them is still installed (processes in them are closed first, and
         services whose binary was in them are deleted).
      4b. Leftover Dell .NET 8 folders: for each folder under Program Files\Dell
         or Program Files (x86)\Dell that still holds a .NET 8 runtimeconfig,
         owners are re-read (Windows Installer components, InstallLocation)
         after the uninstalls. The folder is deleted when no installed
         product owns it: either the uninstalled product left it behind
         (CSLT-139: DTP\AnalyticsSubAgent, DataManagerSubAgent,
         InstrumentationSubAgent, TechHub) or nothing owned it before the
         run (Dell Connected Service Delivery\SubAgent, MyDell\Manager).
         A folder owned by Dell Command | Update, a kept OS Recovery Plugin,
         a held Core Services / TechHub or any other installed product is
         kept. Never Program Files\Dell itself or Dell\DTP; a folder inside
         another one being deleted goes with it. Services and processes
         running from them are stopped first.
      5. Re-scan for .NET 8 runtimeconfig files under both Dell folders and
         log what remains and who owns it, so the log says whether .NET 8
         removal is unblocked. Then re-run Update-CitrixWorkspace.ps1
         -RemoveDotNet8 to remove .NET 8.

.PARAMETER IncludeOSRecoveryPlugin
    Also uninstall Dell SupportAssist OS Recovery Plugin for Dell Update
    (kept by default; Dell Update uses it).

.PARAMETER DryRun
    List what would be removed, deleted and kept; change nothing.

.NOTES
    Deploy via Endpoint Central (SYSTEM), -File invocation. The 32-bit
    agent relaunches the script in 64-bit PowerShell through Sysnative.
    Script Arguments: none, or bare switches, e.g. -IncludeOSRecoveryPlugin
    Specify exit code(s): 0,3010
    Log: C:\Logs\CompoSecure\DellSupportAssist_<timestamp>.log (+ msiexec logs beside it)
    Exit: 0 = nothing of SupportAssist left and no Dell .NET 8 file remains
          3010 = as 0, reboot needed to finish
          2 = something remains that needs a human: a .NET 8 file owned by a
              kept / protected / held product, an entry with no silent
              uninstall command, or the run budget ran out
          1 = an uninstall or delete failed, or the script could not run
    Versions:
      v4 = CSMEPC-03 audit: every path built from data is read with -LiteralPath (checked by windows/tests/LiteralPathAudit.ps1); uninstall entries were already read with the .NET registry API, which takes key names literally (Update-CitrixWorkspace died on a key named BeyondTrust Remote Support Jump Client [composecure.beyondtrustcloud.com-62729770]).
      v3 = CSLT-139: the PC Analytics MSI exited 0 but left DTP\AnalyticsSubAgent, DataManagerSubAgent, InstrumentationSubAgent and TechHub, and two folders were already unowned (Dell Connected Service Delivery\SubAgent, MyDell\Manager), so step 5 found 8 .NET 8 runtimeconfigs and exited 2. Step 4b now deletes Dell folders holding a .NET 8 runtimeconfig that no installed product owns, re-read after the uninstalls.
      v2 = CSPC-043: Windows Installer component read uses a plain array (a generic List died with Argument types do not match in PowerShell 5.1) and falls back to InstallLocation on any read error.
      v1 = first release (CSPC-041, CSPC-042).
#>
[CmdletBinding()]
param(
    [switch]$IncludeOSRecoveryPlugin,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'

$UninstallTimeoutMinutes = 20
$RunBudgetMinutes = 50
$ServiceNames = @('SupportAssistAgent', 'DellSupportAssistRemediation', 'Dell SupportAssist Remediation')
$TargetSubfolders = @('Dell\SupportAssistAgent', 'Dell\DTP\DiagnosticsSubAgent')

# ---- Pure helpers (unit-tested) ---------------------------------------------

function ConvertTo-WinPath {
    param([string]$Path)
    return ('' + $Path).Trim().Replace('/', '\').TrimEnd('\')
}

function Test-PathUnder {
    # True when $Path is $Folder or inside it (case-insensitive, either separator).
    param([string]$Path, [string]$Folder)
    $p = ConvertTo-WinPath $Path
    $f = ConvertTo-WinPath $Folder
    if (-not $p -or -not $f) { return $false }
    if ($p.Equals($f, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    return $p.StartsWith($f + '\', [StringComparison]::OrdinalIgnoreCase)
}

function ConvertFrom-PackedGuid {
    # Windows Installer packed GUID (UserData\...\Components value names) -> {GUID}.
    param([string]$Packed)
    if ($Packed -notmatch '^[0-9A-Fa-f]{32}$') { return '' }
    $p = $Packed.ToUpperInvariant()
    $rev = { param($s) -join ($s.ToCharArray()[($s.Length - 1)..0]) }
    $g = (& $rev $p.Substring(0, 8)) + '-' + (& $rev $p.Substring(8, 4)) + '-' + (& $rev $p.Substring(12, 4)) + '-'
    $tail = ''
    for ($i = 16; $i -lt 32; $i += 2) { $tail += $p.Substring($i + 1, 1) + $p.Substring($i, 1) }
    return '{' + $g + $tail.Substring(0, 4) + '-' + $tail.Substring(4) + '}'
}

function Get-MsiProductCode {
    # {GUID} from the subkey name, or from an msiexec UninstallString.
    param([string]$KeyName, [string]$UninstallString)
    $re = '\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}'
    $m = [regex]::Match(('' + $KeyName), ('^' + $re + '$'))
    if ($m.Success) { return $m.Value.ToUpperInvariant() }
    if (('' + $UninstallString) -match '(?i)msiexec') {
        $m = [regex]::Match(('' + $UninstallString), $re)
        if ($m.Success) { return $m.Value.ToUpperInvariant() }
    }
    return ''
}

function Split-CommandLine {
    # Quoted or bare C:\...\x.exe followed by arguments -> Path, Arguments.
    param([string]$Command)
    $q = [string][char]34
    $c = ('' + $Command).Trim()
    if (-not $c) { return $null }
    if ($c.StartsWith($q)) {
        $end = $c.IndexOf($q, 1)
        if ($end -lt 1) { return $null }
        return [pscustomobject]@{ Path = $c.Substring(1, $end - 1); Arguments = $c.Substring($end + 1).Trim() }
    }
    $m = [regex]::Match($c, '(?i)^(.+?\.exe)(\s+(.*))?$')
    if (-not $m.Success) { return $null }
    return [pscustomobject]@{ Path = $m.Groups[1].Value; Arguments = $m.Groups[3].Value.Trim() }
}

function Add-MissingSwitch {
    param([string]$Arguments, [string[]]$Switches)
    $a = ('' + $Arguments).Trim()
    foreach ($s in $Switches) {
        if ($a -notmatch ('(?i)(^|\s)' + [regex]::Escape($s) + '(\s|$)')) { $a = ($a + ' ' + $s).Trim() }
    }
    return $a
}

function Get-UninstallCommand {
    # Kind: EXE (Burn bundle or NSIS uninstaller), MSI, or NONE (no known
    # silent command). MSI Path is $MsiExe.
    param($Entry, [string]$MsiExe, [string]$MsiLog)
    $quiet = '' + $Entry.QuietUninstallString
    $un = '' + $Entry.UninstallString
    $none = [pscustomobject]@{ Kind = 'NONE'; Path = ''; Arguments = '' }
    if ($quiet -and $quiet -notmatch '(?i)msiexec') {
        $s = Split-CommandLine $quiet
        if ($s) {
            $a = $s.Arguments
            if ($a -match '(?i)(^|\s)/uninstall(\s|$)') { $a = Add-MissingSwitch $a @('/quiet', '/norestart') }
            return [pscustomobject]@{ Kind = 'EXE'; Path = $s.Path; Arguments = $a }
        }
    }
    $code = Get-MsiProductCode -KeyName $Entry.KeyName -UninstallString $un
    $msi = $null
    if ($code) {
        $a = '/x ' + $code + ' /qn /norestart REBOOT=ReallySuppress'
        if ($MsiLog) { $a += ' /l*v ' + $MsiLog }
        $msi = [pscustomobject]@{ Kind = 'MSI'; Path = $MsiExe; Arguments = $a }
    }
    if ($un -match '(?i)msiexec') { if ($msi) { return $msi } else { return $none } }
    if ($un) {
        $s = Split-CommandLine $un
        if (-not $s) { return $none }
        $leaf = @(('' + $s.Path) -split '[\\/]')[-1]
        if ($s.Arguments -match '(?i)(^|\s)/uninstall(\s|$)') {
            return [pscustomobject]@{ Kind = 'EXE'; Path = $s.Path; Arguments = (Add-MissingSwitch $s.Arguments @('/quiet', '/norestart')) }
        }
        if ($leaf -match '(?i)^(SupportAssistUninstaller|uninstaller|uninst|unins\d*)\.exe$') {
            return [pscustomobject]@{ Kind = 'EXE'; Path = $s.Path; Arguments = (Add-MissingSwitch $s.Arguments @('/S')) }
        }
        return $none
    }
    if ($msi) { return $msi }
    return $none
}

function Test-DellPublisher {
    param([string]$Publisher)
    return (('' + $Publisher).Trim() -match '(?i)^Dell(\s|,|\.|$)')
}

function Test-OSRecoveryPluginName {
    param([string]$Name)
    return (('' + $Name) -match '(?i)SupportAssist OS Recovery')
}

function Test-SupportAssistName {
    param([string]$Name)
    return (('' + $Name).Trim() -match '(?i)^Dell SupportAssist\b')
}

function Test-ProtectedDellName {
    # Never touched: Dell Command | *, Dell Update (incl. its SupportAssist
    # Update Plugin), Dell Optimizer, Dell Power Manager, drivers (incl.
    # ControlVault, firmware, BIOS).
    param([string]$Name)
    $n = ('' + $Name).Trim()
    return ($n -match '(?i)^Dell (Command \||Update\b|Optimizer|Power Manager)' -or $n -match '(?i)\b(drivers?|ControlVault|firmware|BIOS)\b')
}

function Test-SharedPlatformName {
    param([string]$Name)
    return (('' + $Name) -match '(?i)Core Services|TechHub|Technologies Platform')
}

function Test-SharedPlatformUserName {
    param([string]$Name)
    return (('' + $Name).Trim() -match '(?i)^Dell (Optimizer|Pair|Peripheral Manager|Display and Peripheral Manager|Power Manager)')
}

function Get-DellEntryAction {
    # Remove / Keep / Protected / Hold / Ignore (see the header).
    param([string]$Name, [string]$Publisher, [bool]$IsOwner, [bool]$IncludeOSRecovery, [bool]$SharedUsersInstalled)
    if (-not (Test-DellPublisher $Publisher)) { return 'Ignore' }
    if (Test-ProtectedDellName $Name) { return 'Protected' }
    if (Test-OSRecoveryPluginName $Name) { if ($IncludeOSRecovery) { return 'Remove' } else { return 'Keep' } }
    if (Test-SupportAssistName $Name) { return 'Remove' }
    if ($IsOwner) {
        if ((Test-SharedPlatformName $Name) -and $SharedUsersInstalled) { return 'Hold' }
        return 'Remove'
    }
    return 'Ignore'
}

function Get-TargetFolders {
    param([string[]]$Roots)
    $out = @()
    foreach ($r in $Roots) {
        if (-not $r) { continue }
        foreach ($s in $TargetSubfolders) { $out += ((ConvertTo-WinPath $r) + '\' + $s) }
    }
    return @($out | Select-Object -Unique)
}

function Test-SafeRemovalPath {
    # Only the target folders themselves may be deleted.
    param([string]$Path, [string[]]$Roots)
    $p = ConvertTo-WinPath $Path
    if (-not $p -or $p -match '(^|\\)\.\.?(\\|$)') { return $false }
    foreach ($t in (Get-TargetFolders -Roots $Roots)) {
        if ($p.Equals($t, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Test-BroadInstallLocation {
    # InstallLocation that names a Program Files or Program Files\Dell root
    # (or DTP itself) claims too much to prove ownership.
    param([string]$Location, [string[]]$Roots)
    $l = ConvertTo-WinPath $Location
    foreach ($r in $Roots) {
        $rr = ConvertTo-WinPath $r
        if (-not $rr) { continue }
        foreach ($b in @($rr, ($rr + '\Dell'), ($rr + '\Dell\DTP'))) {
            if ($l.Equals($b, [StringComparison]::OrdinalIgnoreCase)) { return $true }
        }
    }
    return ($l.Length -le 3)
}

function Get-OwnerCodes {
    # Product codes with a registered component at or below $Folder.
    param([string]$Folder, $Components)
    return @($Components | Where-Object { $_ -and (Test-PathUnder -Path $_.Path -Folder $Folder) } | ForEach-Object { ('' + $_.Product).ToUpperInvariant() } | Select-Object -Unique)
}

function Get-ParentFolder {
    param([string]$Path)
    $p = ConvertTo-WinPath $Path
    $i = $p.LastIndexOf('\')
    if ($i -lt 1) { return '' }
    return $p.Substring(0, $i)
}

function Get-OwnerCodesUp {
    # MSI registers only each component's key file, so walk up from
    # $Folder (stopping before $Root) until some product has a component
    # at or below that level.
    param([string]$Folder, [string]$Root, $Components)
    $dir = ConvertTo-WinPath $Folder
    $root = ConvertTo-WinPath $Root
    while ($dir -and (Test-PathUnder -Path $dir -Folder $root) -and -not $dir.Equals($root, [StringComparison]::OrdinalIgnoreCase)) {
        $codes = @(Get-OwnerCodes -Folder $dir -Components $Components)
        if ($codes.Count -gt 0) { return $codes }
        $dir = Get-ParentFolder $dir
    }
    return @()
}

function Test-EntryOwnsPath {
    param($Entry, [string]$Path, [string[]]$Codes, [string[]]$Roots)
    $code = Get-MsiProductCode -KeyName $Entry.KeyName -UninstallString $Entry.UninstallString
    if ($code -and ($Codes -contains $code)) { return $true }
    $loc = ConvertTo-WinPath $Entry.InstallLocation
    if (-not $loc -or (Test-BroadInstallLocation -Location $loc -Roots $Roots)) { return $false }
    return ((Test-PathUnder -Path $Path -Folder $loc) -or (Test-PathUnder -Path $loc -Folder $Path))
}

function Get-DellPlan {
    # Entries (Dell publisher) with Action and Owns (target folders owned).
    # Ownership is shared by entries of the same DisplayName, so a Burn
    # bundle is an owner when its hidden child MSI is.
    param($Entries, [string[]]$Folders, $Components, [string[]]$Roots, [bool]$IncludeOSRecovery)
    $shared = @($Entries | Where-Object { (Test-DellPublisher $_.Publisher) -and (Test-SharedPlatformUserName $_.DisplayName) }).Count -gt 0
    $owns = @{}
    foreach ($f in $Folders) {
        $codes = @(Get-OwnerCodes -Folder $f -Components $Components)
        foreach ($e in $Entries) {
            if (Test-EntryOwnsPath -Entry $e -Path $f -Codes $codes -Roots $Roots) {
                $n = ('' + $e.DisplayName).ToLowerInvariant()
                if (-not $owns.ContainsKey($n)) { $owns[$n] = @() }
                if ($owns[$n] -notcontains $f) { $owns[$n] += $f }
            }
        }
    }
    $out = @()
    foreach ($e in $Entries) {
        $n = ('' + $e.DisplayName).ToLowerInvariant()
        $o = @(); if ($owns.ContainsKey($n)) { $o = $owns[$n] }
        $a = Get-DellEntryAction -Name $e.DisplayName -Publisher $e.Publisher -IsOwner ($o.Count -gt 0) -IncludeOSRecovery $IncludeOSRecovery -SharedUsersInstalled $shared
        if ($a -eq 'Ignore' -and $o.Count -eq 0) { continue }
        $out += [pscustomobject]@{ Entry = $e; Action = $a; Owns = $o }
    }
    return $out
}

function Get-FolderFate {
    # Delete = every installed owner is being removed (or none is left).
    param($Plan, [string]$Folder)
    $owners = @($Plan | Where-Object { $_.Owns -contains $Folder })
    $staying = @($owners | Where-Object { $_.Action -ne 'Remove' })
    return [pscustomobject]@{
        Delete  = ($staying.Count -eq 0)
        Owners  = @($owners | ForEach-Object { $_.Entry.DisplayName } | Select-Object -Unique)
        Staying = @($staying | ForEach-Object { $_.Entry.DisplayName + ' (' + $_.Action + ')' } | Select-Object -Unique)
    }
}

function Get-FolderOwners {
    # Rows {Entry, Action} for every installed product that owns $Folder:
    # plan rows keep their action, other Dell entries are 'Installed', and
    # a Windows Installer product with no Dell ARP entry still counts.
    param([string]$Folder, [string]$Root, $Plan, $Arp, $Components, [string[]]$Roots)
    $codes = @(Get-OwnerCodesUp -Folder $Folder -Root $Root -Components $Components)
    $out = @()
    $named = @()
    foreach ($e in @($Arp | Where-Object { $_ })) {
        if (-not (Test-EntryOwnsPath -Entry $e -Path $Folder -Codes $codes -Roots $Roots)) { continue }
        $row = @($Plan | Where-Object { $_ -and $_.Entry.KeyName -eq $e.KeyName -and $_.Entry.View -eq $e.View })
        if ($row.Count -gt 0) { $out += $row[0] } else { $out += [pscustomobject]@{ Entry = $e; Action = 'Installed'; Owns = @() } }
        $c = Get-MsiProductCode -KeyName $e.KeyName -UninstallString $e.UninstallString
        if ($c) { $named += $c }
    }
    foreach ($c in $codes) {
        if ($named -notcontains $c) { $out += [pscustomobject]@{ Entry = [pscustomobject]@{ DisplayName = 'Windows Installer product ' + $c; KeyName = $c }; Action = 'Installed'; Owns = @() } }
    }
    return $out
}

function Test-SafeLeftoverPath {
    # A leftover folder must be strictly below <Program Files>\Dell and be
    # neither that folder nor Dell\DTP (other products keep files there).
    param([string]$Path, [string[]]$Roots)
    $p = ConvertTo-WinPath $Path
    if (-not $p -or $p -match '(^|\\)\.\.?(\\|$)' -or $p -match '[*?]') { return $false }
    foreach ($r in $Roots) {
        $rr = ConvertTo-WinPath $r
        if (-not $rr) { continue }
        $dell = $rr + '\Dell'
        if (-not (Test-PathUnder -Path $p -Folder $dell)) { continue }
        if ($p.Equals($dell, [StringComparison]::OrdinalIgnoreCase) -or $p.Equals($dell + '\DTP', [StringComparison]::OrdinalIgnoreCase)) { return $false }
        return $true
    }
    return $false
}

function Format-OwnerList {
    param($Owners)
    return ((@($Owners) | ForEach-Object {
                $a = $(if ($_.Action -eq 'Remove') { 'still installed' } else { $_.Action })
                $_.Entry.DisplayName + ' (' + $a + ')'
            } | Select-Object -Unique) -join ', ')
}

function Get-LeftoverDecision {
    # Folder holding a Dell .NET 8 runtimeconfig after the uninstalls.
    # OwnersNow: installed owners read after the uninstalls. OwnersBefore:
    # owners in the step-1 inventory. Kind: Predicted (its owner was
    # uninstalled but left it), Unowned (no product owned it before the
    # run either), Kept, Refused, TargetFolder (left to step 4).
    param([string]$Folder, [string[]]$Roots, [string[]]$TargetFolders, $OwnersNow, $OwnersBefore)
    $now = @($OwnersNow | Where-Object { $_ })
    $before = @($OwnersBefore | Where-Object { $_ })
    if (-not (Test-SafeLeftoverPath -Path $Folder -Roots $Roots)) {
        return [pscustomobject]@{ Folder = $Folder; Delete = $false; Kind = 'Refused'; Reason = 'not a folder below Program Files\Dell that may be deleted' }
    }
    if (@($TargetFolders | Where-Object { Test-PathUnder -Path $Folder -Folder $_ }).Count -gt 0) {
        return [pscustomobject]@{ Folder = $Folder; Delete = $false; Kind = 'TargetFolder'; Reason = 'inside a target folder (step 4)' }
    }
    if ($now.Count -gt 0) {
        return [pscustomobject]@{ Folder = $Folder; Delete = $false; Kind = 'Kept'; Reason = 'owned by ' + (Format-OwnerList $now) }
    }
    $removed = @($before | Where-Object { $_.Action -eq 'Remove' })
    if ($before.Count -gt 0 -and $removed.Count -eq $before.Count) {
        $names = (@($removed | ForEach-Object { $_.Entry.DisplayName } | Select-Object -Unique) -join ', ')
        return [pscustomobject]@{ Folder = $Folder; Delete = $true; Kind = 'Predicted'; Reason = 'left behind by ' + $names }
    }
    return [pscustomobject]@{ Folder = $Folder; Delete = $true; Kind = 'Unowned'; Reason = 'no installed product owns it' }
}

function Select-LeftoverDeletions {
    # Deletable decisions, dropping any folder inside another one being deleted.
    param($Decisions)
    $del = @($Decisions | Where-Object { $_ -and $_.Delete })
    return @($del | Where-Object {
            $f = $_.Folder
            @($del | Where-Object { -not $_.Folder.Equals($f, [StringComparison]::OrdinalIgnoreCase) -and (Test-PathUnder -Path $f -Folder $_.Folder) }).Count -eq 0
        })
}

function Get-RuntimeConfigNet8Need {
    # Same rule as Update-CitrixWorkspace.ps1: the 8.x shared framework a
    # runtimeconfig binds to, or $null (self-contained, other major, or
    # rollForward LatestMajor).
    param([string]$Json)
    try { $cfg = $Json | ConvertFrom-Json } catch { return $null }
    $ro = $cfg.runtimeOptions
    if (-not $ro) { return $null }
    if ($ro.includedFrameworks) { return $null }
    if (('' + $ro.rollForward) -eq 'LatestMajor') { return $null }
    $fws = @()
    if ($ro.framework) { $fws += $ro.framework }
    if ($ro.frameworks) { $fws += @($ro.frameworks) }
    foreach ($fw in $fws) {
        if (('' + $fw.version) -match '^8\.') { return ('' + $fw.name + ' ' + $fw.version) }
    }
    return $null
}

function Get-Net8ConfigFate {
    # Owners: rows owning the file. InDeletedFolder: inside a target
    # folder that will be deleted. LeftoverDeletable: its folder passes
    # Test-SafeLeftoverPath, so step 4b deletes it when nothing owns it.
    # AfterRun: the file still exists after the removal steps, so it
    # remains whatever the plan said.
    param($Owners, [bool]$InDeletedFolder, [bool]$AfterRun, [bool]$LeftoverDeletable = $false)
    $o = @($Owners | Where-Object { $_ })
    $names = (@($o | ForEach-Object { $_.Entry.DisplayName } | Select-Object -Unique) -join ', ')
    $kept = @($o | Where-Object { $_.Action -eq 'Keep' })
    $stay = @($o | Where-Object { $_.Action -ne 'Remove' -and $_.Action -ne 'Keep' })
    if ($kept.Count -gt 0) { return [pscustomobject]@{ Remains = $true; Reason = 'owned by ' + $names + ' (kept)' } }
    if ($stay.Count -gt 0) { return [pscustomobject]@{ Remains = $true; Reason = 'owned by ' + (($stay | ForEach-Object { $_.Entry.DisplayName + ' (' + $_.Action + ')' } | Select-Object -Unique) -join ', ') + ', not removed' } }
    if ($AfterRun) {
        if ($o.Count -gt 0) { return [pscustomobject]@{ Remains = $true; Reason = 'still present; ' + $names + ' did not remove it' } }
        return [pscustomobject]@{ Remains = $true; Reason = 'no installed product owns it; delete it by hand' }
    }
    if ($o.Count -gt 0) { return [pscustomobject]@{ Remains = $false; Reason = 'removed with ' + $names } }
    if ($InDeletedFolder) { return [pscustomobject]@{ Remains = $false; Reason = 'removed with the leftover folder' } }
    if ($LeftoverDeletable) { return [pscustomobject]@{ Remains = $false; Reason = 'no installed product owns it; its folder is deleted in step 4b' } }
    return [pscustomobject]@{ Remains = $true; Reason = 'no installed product owns it; delete it by hand' }
}

function Select-ProcessesInFolder {
    param($Processes, [string]$Folder)
    if (-not $Folder) { return @() }
    return @($Processes | Where-Object { $_ -and $_.Path -and (Test-PathUnder -Path $_.Path -Folder $Folder) })
}

function Select-ServicesToStop {
    # By name, or by a binary inside one of $Folders.
    param($Services, [string[]]$Folders, [string[]]$Names)
    $out = @()
    foreach ($s in $Services) {
        if (-not $s) { continue }
        $hit = ($Names -contains ('' + $s.Name))
        $exe = Split-CommandLine ('' + $s.Path)
        if (-not $hit -and $exe) { foreach ($f in $Folders) { if (Test-PathUnder -Path $exe.Path -Folder $f) { $hit = $true; break } } }
        if ($hit) { $out += $s }
    }
    return $out
}

function Get-UninstallExitMeaning {
    param($Code)
    if ($null -eq $Code -or ('' + $Code) -eq '') { return 'UNKNOWN (no exit code)' }
    switch ([int]$Code) {
        0       { return 'success' }
        1605    { return 'product not installed (already gone)' }
        1612    { return 'installation source unavailable (cached MSI missing)' }
        1618    { return 'another installation is in progress' }
        1641    { return 'success, reboot started' }
        3010    { return 'success, reboot required' }
        -1      { return 'timed out' }
        default { return 'failed (code ' + $Code + ')' }
    }
}

function Get-FinalExitCode {
    param([bool]$Failed, [bool]$NeedsHuman, [bool]$Reboot)
    if ($Failed) { return 1 }
    if ($NeedsHuman) { return 2 }
    if ($Reboot) { return 3010 }
    return 0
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
        } elseif ($null -ne $v -and ('' + $v) -ne '') {
            $a += @(('-' + $k), ('' + $v))
        }
    }
    return $a
}

if ($env:DELL_SA_DOTSOURCE -eq '1') { return }

# ---- Runtime ---------------------------------------------------------------

if (Test-Needs64BitRelaunch -Is64BitOS ([Environment]::Is64BitOperatingSystem) -Is64BitProcess ([Environment]::Is64BitProcess)) {
    $ps64 = $env:WINDIR + '\Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath $ps64) {
        $relaunchArgs = Get-RelaunchArguments -ScriptPath $PSCommandPath -Bound $PSBoundParameters
        & $ps64 @relaunchArgs
        exit $LASTEXITCODE
    }
}

# DELL_SA_FIXTURE (JSON: ProgramFiles, ProgramFilesX86, LogDir, Arp,
# Components, Services, Processes) replaces the registry, service and
# process reads for an offline -DryRun; it is refused without -DryRun.
$Fixture = $null
if ($env:DELL_SA_FIXTURE) {
    if (-not $DryRun) { Write-Host 'DELL_SA_FIXTURE is set but -DryRun is not; refusing to run.'; exit 1 }
    $Fixture = Get-Content -LiteralPath $env:DELL_SA_FIXTURE -Raw | ConvertFrom-Json
}

$LogDir = 'C:\Logs\CompoSecure'
if ($Fixture -and $Fixture.LogDir) { $LogDir = '' + $Fixture.LogDir }
$Stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$LogFile = Join-Path $LogDir ('DellSupportAssist_' + $Stamp + '.log')
if (-not (Test-Path -LiteralPath $LogDir)) { $null = [IO.Directory]::CreateDirectory($LogDir) }
$WinDir = $env:WINDIR
if (-not $WinDir) { $WinDir = 'C:\Windows' }
$MsiExe = $WinDir + '\System32\msiexec.exe'
$ScExe = $WinDir + '\System32\sc.exe'
if ($Fixture) {
    $ProgramFilesRoots = @($Fixture.ProgramFiles, $Fixture.ProgramFilesX86)
} else {
    $pf64 = $env:ProgramW6432
    if (-not $pf64) { $pf64 = $env:ProgramFiles }
    $ProgramFilesRoots = @($pf64, ${env:ProgramFiles(x86)})
}
$ProgramFilesRoots = @($ProgramFilesRoots | Where-Object { $_ } | ForEach-Object { ConvertTo-WinPath $_ } | Select-Object -Unique)
$TargetFolders = @(Get-TargetFolders -Roots $ProgramFilesRoots)
$RunStart = Get-Date

function Write-Log {
    param([string]$Msg, [string]$Level = 'INFO')
    $line = '[' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '] [' + $Level + '] ' + $Msg
    Write-Host $line
    Add-Content -LiteralPath $LogFile -Value $line -ErrorAction SilentlyContinue
}

function Read-ArpEntries {
    $out = @()
    if ($Fixture) {
        foreach ($a in @($Fixture.Arp)) {
            $out += [pscustomobject]@{
                DisplayName = '' + $a.DisplayName; Publisher = '' + $a.Publisher; DisplayVersion = '' + $a.DisplayVersion
                KeyName = '' + $a.KeyName; View = $(if ($a.View) { '' + $a.View } else { 'Registry64' })
                UninstallString = '' + $a.UninstallString; QuietUninstallString = '' + $a.QuietUninstallString
                InstallLocation = '' + $a.InstallLocation; SystemComponent = [bool]$a.SystemComponent
            }
        }
        return $out
    }
    foreach ($view in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
        try {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
            $un = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
            if (-not $un) { continue }
            foreach ($n in $un.GetSubKeyNames()) {
                $k = $un.OpenSubKey($n)
                if (-not $k) { continue }
                $name = '' + $k.GetValue('DisplayName')
                $pub = '' + $k.GetValue('Publisher')
                if (-not $name -or ($name -notmatch '(?i)^Dell' -and -not (Test-DellPublisher $pub))) { $k.Close(); continue }
                $out += [pscustomobject]@{
                    DisplayName = $name; Publisher = $pub; DisplayVersion = '' + $k.GetValue('DisplayVersion')
                    KeyName = $n; View = '' + $view
                    UninstallString = '' + $k.GetValue('UninstallString'); QuietUninstallString = '' + $k.GetValue('QuietUninstallString')
                    InstallLocation = '' + $k.GetValue('InstallLocation'); SystemComponent = (('' + $k.GetValue('SystemComponent')) -eq '1')
                }
                $k.Close()
            }
        } catch { Write-Log ('  Could not read the ' + $view + ' uninstall key: ' + $_.Exception.Message) -Level WARN }
    }
    return $out
}

function Read-DellComponents {
    # Product, Path for Windows Installer components whose key path is under \Dell\.
    if ($Fixture) {
        return @($Fixture.Components | ForEach-Object { [pscustomobject]@{ Product = ('' + $_.Product).ToUpperInvariant(); Path = ConvertTo-WinPath $_.Path } })
    }
    # Plain array, not a generic List: @($list) throws 'Argument types do not match' in Windows PowerShell 5.1.
    $out = @()
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
        $ud = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData')
        if (-not $ud) { return $out }
        foreach ($sid in $ud.GetSubKeyNames()) {
            $comps = $ud.OpenSubKey($sid + '\Components')
            if (-not $comps) { continue }
            foreach ($c in $comps.GetSubKeyNames()) {
                $k = $comps.OpenSubKey($c)
                if (-not $k) { continue }
                foreach ($v in $k.GetValueNames()) {
                    $data = '' + $k.GetValue($v)
                    if ($data.IndexOf('\Dell\', [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
                    $prod = ConvertFrom-PackedGuid $v
                    if (-not $prod -or $v -eq '00000000000000000000000000000000') { continue }
                    $out += [pscustomobject]@{ Product = $prod; Path = ConvertTo-WinPath ($data.Replace('?', '')) }
                }
                $k.Close()
            }
            $comps.Close()
        }
        return $out
    } catch {
        Write-Log ('  Could not read Windows Installer components (owners fall back to InstallLocation): ' + $_.Exception.Message) -Level WARN
        return @()
    }
}

function Read-Services {
    if ($Fixture) { return @($Fixture.Services | ForEach-Object { [pscustomobject]@{ Name = '' + $_.Name; State = '' + $_.State; Path = '' + $_.Path } }) }
    return @(Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue |
        ForEach-Object { [pscustomobject]@{ Name = '' + $_.Name; State = '' + $_.State; Path = '' + $_.PathName } })
}

function Read-Processes {
    if ($Fixture) { return @($Fixture.Processes | ForEach-Object { [pscustomobject]@{ Id = [int]$_.Id; Name = '' + $_.Name; Path = '' + $_.Path } }) }
    return @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue |
        ForEach-Object { [pscustomobject]@{ Id = [int]$_.ProcessId; Name = ('' + $_.Name); Path = ('' + $_.ExecutablePath) } })
}

function Invoke-Native {
    # Exit code and output as data; native stderr must not throw under Stop.
    param([string]$Exe, [string[]]$Arguments)
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $o = & $Exe @Arguments 2>&1
        $text = @($o | ForEach-Object { '' + $_ }) -join ' '
        return [pscustomobject]@{ Code = $LASTEXITCODE; Output = $text.Trim() }
    } finally { $ErrorActionPreference = $old }
}

function Stop-ProcessesInFolder {
    param([string]$Folder)
    $hit = @(Select-ProcessesInFolder -Processes (Read-Processes) -Folder $Folder)
    foreach ($p in $hit) {
        if ($DryRun) { Write-Log ('  [DRYRUN] Would close ' + $p.Name + ' (PID ' + $p.Id + '), running from ' + $Folder); continue }
        Write-Log ('  Closing ' + $p.Name + ' (PID ' + $p.Id + '), running from ' + $Folder)
        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
    }
    if ($hit.Count -gt 0 -and -not $DryRun) { Start-Sleep -Seconds 2 }
}

function Stop-DellServices {
    param([string[]]$Folders)
    $svc = @(Select-ServicesToStop -Services (Read-Services) -Folders $Folders -Names $ServiceNames)
    if ($svc.Count -eq 0) { Write-Log '  No SupportAssist services.'; return }
    foreach ($s in $svc) {
        if ($DryRun) { Write-Log ('  [DRYRUN] Would stop service ' + $s.Name + ' (' + $s.State + ')  ' + $s.Path); continue }
        if ($s.State -ne 'Running') { Write-Log ('  Service ' + $s.Name + ' is ' + $s.State + '.'); continue }
        Write-Log ('  Stopping service ' + $s.Name)
        $null = Invoke-Native -Exe $ScExe -Arguments @('stop', $s.Name)
        $deadline = (Get-Date).AddSeconds(30)
        while ((Get-Date) -lt $deadline) {
            $now = @(Read-Services | Where-Object { $_.Name -eq $s.Name })
            if ($now.Count -eq 0 -or $now[0].State -eq 'Stopped') { break }
            Start-Sleep -Seconds 2
        }
    }
}

function Remove-OrphanServices {
    # Services whose binary was inside a deleted folder.
    param([string]$Folder)
    foreach ($s in @(Select-ServicesToStop -Services (Read-Services) -Folders @($Folder) -Names @())) {
        $r = Invoke-Native -Exe $ScExe -Arguments @('delete', $s.Name)
        Write-Log ('  Deleted service ' + $s.Name + ' (sc.exe exit ' + $r.Code + ')')
    }
}

function Remove-PathVerified {
    param([string]$Path)
    $err = ''
    for ($i = 1; $i -le 2; $i++) {
        try { Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop } catch { $err = '' + $_.Exception.Message }
        if (-not (Test-Path -LiteralPath $Path)) { return '' }
        if ($i -eq 1) { Start-Sleep -Seconds 3 }
    }
    if (-not $err) { $err = 'still present after delete' }
    return $err
}

function Invoke-Uninstaller {
    # Full path + -NoNewWindow (ShellExecute fails under SYSTEM). Returns
    # the exit code, -1 on timeout, $null when none was reported.
    param([string]$Path, [string]$Arguments)
    Write-Log ('    Running: ' + $Path + ' ' + $Arguments)
    $p = Start-Process -FilePath $Path -ArgumentList $Arguments -NoNewWindow -PassThru
    $null = $p.Handle
    if (-not $p.WaitForExit($UninstallTimeoutMinutes * 60 * 1000)) {
        Write-Log ('    Still running after ' + $UninstallTimeoutMinutes + ' minutes; leaving it.') -Level ERROR
        return -1
    }
    $p.WaitForExit()
    return $p.ExitCode
}

function Test-EntryPresent {
    param($Entry)
    return (@(Read-ArpEntries | Where-Object { $_.KeyName -eq $Entry.KeyName -and $_.View -eq $Entry.View }).Count -gt 0)
}

function Get-Net8Configs {
    # Path, Need, Root for .NET 8 runtimeconfig files under each Program Files\Dell.
    $out = @()
    foreach ($r in $ProgramFilesRoots) {
        $root = $r + '\Dell'
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.runtimeconfig.json' -ErrorAction SilentlyContinue)) {
            $need = Get-RuntimeConfigNet8Need -Json (Get-Content -LiteralPath $f.FullName -Raw -ErrorAction SilentlyContinue)
            if ($need) { $out += [pscustomobject]@{ Path = ConvertTo-WinPath $f.FullName; Need = $need; Root = ConvertTo-WinPath $root } }
        }
    }
    return $out
}

function Write-Net8Report {
    # Returns the files that remain (or would remain).
    param($Plan, $Arp, $Components, [string[]]$DeleteFolders, [bool]$AfterRun)
    $remain = @()
    $cfgs = @(Get-Net8Configs)
    if ($cfgs.Count -eq 0) { Write-Log '  No .NET 8 runtimeconfig.json under Program Files\Dell or Program Files (x86)\Dell.'; return @() }
    foreach ($c in $cfgs) {
        $dir = Get-ParentFolder $c.Path
        $owners = @(Get-FolderOwners -Folder $dir -Root $c.Root -Plan $Plan -Arp $Arp -Components $Components -Roots $ProgramFilesRoots)
        $inDel = @($DeleteFolders | Where-Object { Test-PathUnder -Path $c.Path -Folder $_ }).Count -gt 0
        $fate = Get-Net8ConfigFate -Owners $owners -InDeletedFolder $inDel -AfterRun $AfterRun -LeftoverDeletable (Test-SafeLeftoverPath -Path $dir -Roots $ProgramFilesRoots)
        if ($fate.Remains) {
            $remain += $c
            Write-Log ('  REMAINS ' + $c.Path + '  [' + $c.Need + ']  ' + $fate.Reason) -Level WARN
        } else {
            Write-Log ('  will go ' + $c.Path + '  [' + $c.Need + ']  ' + $fate.Reason)
        }
    }
    return $remain
}

function Format-Entry {
    param($E)
    return ($E.DisplayName + ' ' + $E.DisplayVersion + '  [' + $E.View + ' ' + $E.KeyName + $(if ($E.SystemComponent) { ', hidden' } else { '' }) + ']')
}

$Failed = $false
$NeedsHuman = $false
$Reboot = $false
$results = @()

try {
    Write-Log '=============================================='
    Write-Log ' Remove Dell SupportAssist (v4)'
    Write-Log (' Host    : ' + $env:COMPUTERNAME)
    Write-Log (' Options : IncludeOSRecoveryPlugin=' + $IncludeOSRecoveryPlugin + ' DryRun=' + $DryRun + $(if ($Fixture) { '  (fixture ' + $env:DELL_SA_FIXTURE + ')' } else { '' }))
    Write-Log '=============================================='

    # ---- 1. Inventory -------------------------------------------------------
    Write-Log '[1] Inventory'
    $arp = @(Read-ArpEntries)
    $comps = @(Read-DellComponents)
    Write-Log ('  ' + $arp.Count + ' Dell uninstall entries; ' + $comps.Count + ' Windows Installer components under \Dell\.')
    $plan = @(Get-DellPlan -Entries $arp -Folders $TargetFolders -Components $comps -Roots $ProgramFilesRoots -IncludeOSRecovery ([bool]$IncludeOSRecoveryPlugin))
    foreach ($row in ($plan | Sort-Object Action, @{ Expression = { $_.Entry.DisplayName } })) {
        $why = ''
        if ($row.Owns.Count -gt 0) { $why = '  owns ' + ($row.Owns -join ', ') }
        $label = $row.Action.ToUpperInvariant().PadRight(9)
        $lvl = $(if ($row.Action -eq 'Hold') { 'WARN' } else { 'INFO' })
        Write-Log ('  ' + $label + ' ' + (Format-Entry $row.Entry) + $why) -Level $lvl
    }
    if ($plan.Count -eq 0) { Write-Log '  No Dell SupportAssist product installed.' }

    $deleteFolders = @()
    Write-Log '  Target folders:'
    foreach ($f in $TargetFolders) {
        if (-not (Test-Path -LiteralPath $f)) { continue }
        $fate = Get-FolderFate -Plan $plan -Folder $f
        if ($fate.Delete) {
            $deleteFolders += $f
            Write-Log ('    ' + $f + '  -> removed' + $(if ($fate.Owners.Count) { ' with ' + ($fate.Owners -join ', ') } else { ' (no installed product owns it)' }))
        } else {
            Write-Log ('    ' + $f + '  -> KEPT, owned by ' + ($fate.Staying -join ', ')) -Level WARN
        }
    }
    if (@($TargetFolders | Where-Object { Test-Path -LiteralPath $_ }).Count -eq 0) { Write-Log '    none present' }

    Write-Log '  .NET 8 app files under Dell (what the .NET 8 readiness scan blocks on):'
    $remainPlanned = @(Write-Net8Report -Plan $plan -Arp $arp -Components $comps -DeleteFolders $deleteFolders -AfterRun $false)

    $toRemove = @($plan | Where-Object { $_.Action -eq 'Remove' })
    foreach ($row in ($plan | Where-Object { $_.Action -eq 'Keep' })) { $results += 'KEPT     ' + $row.Entry.DisplayName + ' ' + $row.Entry.DisplayVersion + ' (pass -IncludeOSRecoveryPlugin to remove it)' }
    foreach ($row in ($plan | Where-Object { $_.Action -eq 'Protected' })) { $results += 'KEPT     ' + $row.Entry.DisplayName + ' ' + $row.Entry.DisplayVersion + ' (never touched' + $(if ($row.Owns.Count) { '; owns ' + ($row.Owns -join ', ') } else { '' }) + ')' }
    foreach ($row in ($plan | Where-Object { $_.Action -eq 'Hold' })) { $results += 'HELD     ' + $row.Entry.DisplayName + ' ' + $row.Entry.DisplayVersion + ' (shared Dell platform, other Dell apps use it)' }

    # ---- 2. Stop services and processes -------------------------------------
    $stopFolders = @($deleteFolders)
    foreach ($row in $toRemove) {
        $stopFolders += $row.Owns
        $loc = ConvertTo-WinPath $row.Entry.InstallLocation
        if ($loc -and -not (Test-BroadInstallLocation -Location $loc -Roots $ProgramFilesRoots)) { $stopFolders += $loc }
    }
    $stopFolders = @($stopFolders | Where-Object { $_ } | Select-Object -Unique)
    if ($toRemove.Count -gt 0 -or $deleteFolders.Count -gt 0) {
        Write-Log '[2] Stop SupportAssist services and processes'
        Stop-DellServices -Folders $stopFolders
        foreach ($f in $stopFolders) { Stop-ProcessesInFolder -Folder $f }
    }

    # ---- 3. Uninstall -------------------------------------------------------
    if ($toRemove.Count -gt 0) {
        Write-Log '[3] Uninstall'
        $n = 0
        $ordered = @($toRemove | Sort-Object @{ Expression = { (Get-UninstallCommand -Entry $_.Entry -MsiExe $MsiExe -MsiLog '').Kind -ne 'EXE' } }, @{ Expression = { $_.Entry.SystemComponent } })
        foreach ($row in $ordered) {
            $e = $row.Entry
            $n++
            $msiLog = Join-Path $LogDir ('DellSupportAssist_msi_' + $Stamp + '_' + $n + '.log')
            $cmd = Get-UninstallCommand -Entry $e -MsiExe $MsiExe -MsiLog $msiLog
            Write-Log ('  ' + (Format-Entry $e))
            if ($cmd.Kind -eq 'NONE') {
                Write-Log ('    No silent uninstall command (UninstallString: ' + $e.UninstallString + ').') -Level WARN
                $results += 'HELD     ' + $e.DisplayName + ' ' + $e.DisplayVersion + ' -- no silent uninstall command; uninstall it by hand'
                $NeedsHuman = $true
                continue
            }
            if ($DryRun) {
                Write-Log ('    [DRYRUN] Would run: ' + $cmd.Path + ' ' + $cmd.Arguments)
                $results += 'DRYRUN   would uninstall ' + $e.DisplayName + ' ' + $e.DisplayVersion + ' (' + $cmd.Kind + ')'
                continue
            }
            if (-not (Test-EntryPresent $e)) {
                Write-Log '    Already gone (removed with an earlier product).'
                $results += 'REMOVED  ' + $e.DisplayName + ' ' + $e.DisplayVersion + ' (with its bundle)'
                continue
            }
            if (((Get-Date) - $RunStart).TotalMinutes -gt $RunBudgetMinutes) {
                Write-Log ('    Run budget of ' + $RunBudgetMinutes + ' minutes used up; not starting another uninstall.') -Level WARN
                $results += 'HELD     ' + $e.DisplayName + ' -- run budget used up; run the script again'
                $NeedsHuman = $true
                continue
            }
            if ($cmd.Kind -eq 'EXE' -and -not (Test-Path -LiteralPath $cmd.Path)) {
                Write-Log ('    Uninstaller missing: ' + $cmd.Path) -Level ERROR
                $results += 'FAILED   ' + $e.DisplayName + ' ' + $e.DisplayVersion + ' -- uninstaller missing: ' + $cmd.Path
                $Failed = $true
                continue
            }
            $code = Invoke-Uninstaller -Path $cmd.Path -Arguments $cmd.Arguments
            if ($code -eq 1618) {
                Write-Log '    Another installation is in progress; retrying in 60s.' -Level WARN
                Start-Sleep -Seconds 60
                $code = Invoke-Uninstaller -Path $cmd.Path -Arguments $cmd.Arguments
            }
            $meaning = Get-UninstallExitMeaning $code
            Write-Log ('    Exit: ' + $(if ($null -eq $code) { '(not reported)' } else { $code }) + ' -- ' + $meaning + $(if ($cmd.Kind -eq 'MSI') { '  (log ' + $msiLog + ')' } else { '' }))
            if (Test-EntryPresent $e) {
                $results += 'FAILED   ' + $e.DisplayName + ' ' + $e.DisplayVersion + ' -- still registered after uninstall (' + $meaning + ')'
                $Failed = $true
            } else {
                $results += 'REMOVED  ' + $e.DisplayName + ' ' + $e.DisplayVersion
                if ($code -eq 3010 -or $code -eq 1641) { $Reboot = $true }
            }
        }
    }

    # ---- 4. Leftover folders (owners re-read after the uninstalls) ----------
    $afterArp = $arp
    $afterComps = $comps
    $afterPlan = $plan
    if (-not $DryRun -and $toRemove.Count -gt 0) {
        $afterArp = @(Read-ArpEntries)
        $afterComps = @(Read-DellComponents)
        $afterPlan = @(Get-DellPlan -Entries $afterArp -Folders $TargetFolders -Components $afterComps -Roots $ProgramFilesRoots -IncludeOSRecovery ([bool]$IncludeOSRecoveryPlugin))
    }
    $present = @($TargetFolders | Where-Object { Test-Path -LiteralPath $_ })
    if ($present.Count -gt 0) {
        Write-Log '[4] Leftover folders'
        foreach ($f in $present) {
            $fate = Get-FolderFate -Plan $afterPlan -Folder $f
            if (-not $fate.Delete) {
                Write-Log ('  Keeping ' + $f + ': owned by ' + ($fate.Staying -join ', ')) -Level WARN
                continue
            }
            $live = @($afterPlan | Where-Object { $_.Owns -contains $f -and $_.Action -eq 'Remove' })
            if ($live.Count -gt 0 -and -not $DryRun) {
                Write-Log ('  Keeping ' + $f + ': ' + (($live | ForEach-Object { $_.Entry.DisplayName }) -join ', ') + ' is still installed.') -Level WARN
                continue
            }
            if (-not (Test-SafeRemovalPath -Path $f -Roots $ProgramFilesRoots)) {
                Write-Log ('  Refusing to delete ' + $f + ' (not a target folder).') -Level ERROR
                $Failed = $true
                continue
            }
            if ($DryRun) {
                Write-Log ('  [DRYRUN] Would delete ' + $f + ' if it is still there after the uninstall.')
                continue
            }
            Stop-DellServices -Folders @($f)
            Stop-ProcessesInFolder -Folder $f
            $err = Remove-PathVerified -Path $f
            if ($err) {
                if ($Reboot) {
                    Write-Log ('  Could not delete ' + $f + ' yet (' + $err + '); expected until the reboot.') -Level WARN
                    $results += 'PENDING  ' + $f + ' -- delete after the reboot if still there'
                } else {
                    Write-Log ('  Could not delete ' + $f + ': ' + $err) -Level ERROR
                    $results += 'FAILED   ' + $f + ' -- ' + $err
                    $Failed = $true
                }
            } else {
                Write-Log ('  Deleted ' + $f)
                $results += 'REMOVED  ' + $f
                Remove-OrphanServices -Folder $f
            }
        }
    }

    # ---- 4b. Leftover Dell .NET 8 folders (owners re-read after the uninstalls)
    # The folder holding each remaining runtimeconfig is deleted when no
    # installed product owns it: the uninstalled owner left it (CSLT-139:
    # DTP\AnalyticsSubAgent, TechHub...) or nothing owned it to begin with.
    $leftCfgs = @(Get-Net8Configs)
    $leftDecisions = @()
    foreach ($dir in @($leftCfgs | ForEach-Object { Get-ParentFolder $_.Path } | Select-Object -Unique)) {
        $root = @($leftCfgs | Where-Object { (Get-ParentFolder $_.Path) -eq $dir })[0].Root
        $before = @(Get-FolderOwners -Folder $dir -Root $root -Plan $plan -Arp $arp -Components $comps -Roots $ProgramFilesRoots)
        if ($DryRun) {
            $now = @($before | Where-Object { $_.Action -ne 'Remove' })
        } else {
            $now = @(Get-FolderOwners -Folder $dir -Root $root -Plan $afterPlan -Arp $afterArp -Components $afterComps -Roots $ProgramFilesRoots)
        }
        $leftDecisions += Get-LeftoverDecision -Folder $dir -Roots $ProgramFilesRoots -TargetFolders $TargetFolders -OwnersNow $now -OwnersBefore $before
    }
    $leftDelete = @(Select-LeftoverDeletions -Decisions $leftDecisions)
    if (@($leftDecisions | Where-Object { $_.Kind -ne 'TargetFolder' }).Count -gt 0) {
        Write-Log '[4b] Leftover Dell .NET 8 folders'
        foreach ($dec in ($leftDecisions | Where-Object { -not $_.Delete -and $_.Kind -ne 'TargetFolder' })) {
            Write-Log ('  Keeping ' + $dec.Folder + ': ' + $dec.Reason) -Level WARN
        }
        if ($leftDelete.Count -gt 0) {
            $leftFolders = @($leftDelete | ForEach-Object { $_.Folder })
            Stop-DellServices -Folders $leftFolders
            foreach ($f in $leftFolders) { Stop-ProcessesInFolder -Folder $f }
        }
        foreach ($dec in $leftDelete) {
            $f = $dec.Folder
            if ($DryRun) {
                $when = $(if ($dec.Kind -eq 'Predicted') { ' if it is still there after the uninstall' } else { '' })
                Write-Log ('  [DRYRUN] Would delete ' + $f + $when + ' (' + $dec.Reason + ')')
                $results += 'DRYRUN   would delete ' + $f + $when + ' (' + $dec.Reason + ')'
                continue
            }
            $item = Get-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue
            if (-not $item) { continue }
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                Write-Log ('  Refusing to delete ' + $f + ': it is a link (reparse point).') -Level WARN
                continue
            }
            $err = Remove-PathVerified -Path $f
            if ($err) {
                if ($Reboot) {
                    Write-Log ('  Could not delete ' + $f + ' yet (' + $err + '); expected until the reboot.') -Level WARN
                    $results += 'PENDING  ' + $f + ' -- delete after the reboot if still there'
                } else {
                    Write-Log ('  Could not delete ' + $f + ': ' + $err) -Level ERROR
                    $results += 'FAILED   ' + $f + ' -- ' + $err
                    $Failed = $true
                }
            } else {
                Write-Log ('  Deleted ' + $f + ' (' + $dec.Reason + ')')
                $results += 'REMOVED  ' + $f + ' (' + $dec.Reason + ')'
                Remove-OrphanServices -Folder $f
            }
        }
    }

    # ---- 5. Re-scan .NET 8 app files ----------------------------------------
    Write-Log $(if ($DryRun) { '[5] .NET 8 app files that would remain' } else { '[5] Re-scan .NET 8 app files under Dell' })
    if ($DryRun) {
        $remain = $remainPlanned
        foreach ($c in $remain) { Write-Log ('  would REMAIN ' + $c.Path) -Level WARN }
    } else {
        $remain = @(Write-Net8Report -Plan $afterPlan -Arp $afterArp -Components $afterComps -DeleteFolders @() -AfterRun $true)
    }
    if ($remain.Count -eq 0) {
        Write-Log ('  ' + $(if ($DryRun) { 'After a real run, no' } else { 'No' }) + ' Dell file needs .NET 8: Dell no longer blocks .NET 8 removal. Re-run Update-CitrixWorkspace.ps1 -RemoveDotNet8.')
    } else {
        Write-Log ('  ' + $remain.Count + ' Dell .NET 8 file(s) ' + $(if ($DryRun) { 'would remain' } else { 'remain' }) + '; .NET 8 removal stays blocked until they are handled (see REMAINS above).') -Level WARN
        $results += 'REMAINS  ' + $remain.Count + ' Dell .NET 8 runtimeconfig file(s), listed in step 5'
        if (-not $DryRun -and -not $Reboot) { $NeedsHuman = $true }
        if (-not $DryRun -and $Reboot) { Write-Log '  A reboot is pending; re-run after it to re-check.' -Level WARN }
    }
} catch {
    Write-Log ('Unhandled: ' + $_.Exception.Message + ' (line ' + $_.InvocationInfo.ScriptLineNumber + ')') -Level ERROR
    $Failed = $true
}

Write-Log ''
Write-Log '================ SUMMARY ================'
if ($results.Count -eq 0) { Write-Log '  Nothing to remove.' }
foreach ($r in $results) { Write-Log ('  ' + $r) }
if ($DryRun -and -not $Failed) {
    Write-Log 'RESULT: DRYRUN -- nothing was changed.'
    Write-Log ('Log: ' + $LogFile)
    exit 0
}
$final = Get-FinalExitCode -Failed $Failed -NeedsHuman $NeedsHuman -Reboot $Reboot
switch ($final) {
    0       { Write-Log 'RESULT: Dell SupportAssist is gone and no Dell file needs .NET 8 (verified).' }
    3010    { Write-Log 'RESULT: Dell SupportAssist removed; reboot required to finish.' }
    2       { Write-Log 'RESULT: something remains that needs a human (see HELD / REMAINS).' }
    default { Write-Log 'RESULT: something could not be removed or the script failed (see FAILED).' }
}
Write-Log ('Log: ' + $LogFile)
exit $final
