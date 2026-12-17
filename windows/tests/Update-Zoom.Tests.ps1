# Unit tests for Update-Zoom.ps1 helpers.
# Run: pwsh -NoProfile -File windows/tests/Update-Zoom.Tests.ps1
#
# Plugins 365307 (ZSB-26020) / 365308 (ZSB-26022), 2026-12-16 export, verbatim:
#   Path              : C:\Program Files\Zoom\bin
#   Installed version : 7.0.38856
#   Fixed version     : 7.2.0
# Zoom's links and MSIs read on 2026-12-16:
#   ?archType=x64   -> https://cdn.zoom.us/prod/7.2.5.51704/x64/ZoomInstallerFull.msi
#   ?archType=arm64 -> https://cdn.zoom.us/prod/7.2.5.90525/arm64/ZoomInstallerFull.msi
#   (no archType)   -> https://cdn.zoom.us/prod/6.6.11.23272/ZoomInstallerFull.msi (32-bit line ended at 6.6)
#   x64 MSI: ProductName Zoom Workplace (64-bit), ProductVersion 7.2.51704, Template x64,
#     UpgradeCode {C819B794-A45C-4F27-9860-0C86492A52CC} (same as the 32-bit MSI),
#     Zoom.exe / CptHost.exe file version 7.2.5.51704,
#     signer O=Zoom Communications, Inc.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$scriptPath = Join-Path (Split-Path -Parent $here) 'Update-Zoom.ps1'
$env:ZOOM_UPDATE_DOTSOURCE = '1'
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
function V { param([string]$T) ConvertTo-ZmVersion -Text $T }
function Fields { param($X) ('' + $X.Major + '/' + $X.Minor + '/' + $X.Patch + '/' + $X.Build) }

# --- Version forms -------------------------------------------------------------
Assert-Eq (Fields (V '7.0.38856')) '7/0//38856' 'Tenable / Add-Remove 7.0.38856: third field is a build'
Assert-Eq (Fields (V '7.2.51704')) '7/2//51704' 'MSI ProductVersion 7.2.51704'
Assert-Eq (Fields (V '7.2.5.51704')) '7/2/5/51704' 'Zoom.exe / link version 7.2.5.51704'
Assert-Eq (Fields (V '7,2,5,51704')) '7/2/5/51704' 'comma form'
Assert-Eq (Fields (V '7.2.5 (51704)')) '7/2/5/51704' 'display form 7.2.5 (51704)'
Assert-Eq (Fields (V '7.2.0')) '7/2/0/' 'Tenable fixed version 7.2.0'
Assert-Eq (Fields (V '6.6')) '6/6//' 'two fields'
Assert-True ($null -eq (V 'Zoom')) 'unreadable -> null'
Assert-True ($null -eq (V '')) 'empty -> null'

# --- Comparisons ---------------------------------------------------------------
Assert-Eq (Compare-ZmVersion (V '7.0.38856') (V '7.2.0')) -1 'cslt-217 7.0.38856 is below the fix 7.2.0'
Assert-Eq (Compare-ZmVersion (V '7.0.38856') (V '7.2.5.51704')) -1 'cslt-217 is below the latest'
Assert-Eq (Compare-ZmVersion (V '7.2.51704') (V '7.2.5.51704')) 0 'MSI form equals link form of the same build'
Assert-Eq (Compare-ZmVersion (V '7.2.5.51704') (V '7.2.51704')) 0 'and the other way round'
Assert-Eq (Compare-ZmVersion (V '7.2.51704') (V '7.2.0')) 0 'latest is not below the fixed 7.2.0'
Assert-Eq (Compare-ZmVersion (V '7.2.40000') (V '7.2.5.51704')) -1 'older 7.2 build is below the latest'
Assert-Eq (Compare-ZmVersion (V '7.2.4.48000') (V '7.2.5.51704')) -1 'older 7.2 patch is below the latest'
Assert-Eq (Compare-ZmVersion (V '7.3.1000') (V '7.2.5.51704')) 1 'newer minor wins over a bigger build'
Assert-Eq (Compare-ZmVersion (V '6.6.23272') (V '7.2.0')) -1 '32-bit 6.6 line is below every 7.x fix'
Assert-Eq (Get-ZmLowerVersion (V '7.2.5.51704') (V '7.0.38856')).Text '7.0.38856' 'lower of file and Add-Remove'
Assert-Eq (Get-ZmLowerVersion $null (V '7.0.38856')).Text '7.0.38856' 'lower with a missing file reading'
Assert-Eq (Get-ZmReadVersion -FileVersion '7.2.5.51704' -RegVersion '7.0.38856').Text '7.0.38856' 'stale Add-Remove entry keeps the copy old'
Assert-Eq (Get-ZmReadVersion -FileVersion '' -RegVersion '').Text 'unreadable' 'nothing readable -> unreadable'
Assert-Eq (Compare-ZmVersion (Get-ZmReadVersion -FileVersion '' -RegVersion '') (V '7.2.0')) -1 'unreadable counts as old'

# --- Latest link ---------------------------------------------------------------
Assert-Eq (Get-ZmVersionFromUrl -Url 'https://cdn.zoom.us/prod/7.2.5.51704/x64/ZoomInstallerFull.msi') '7.2.5.51704' 'x64 redirect'
Assert-Eq (Get-ZmVersionFromUrl -Url 'https://cdn.zoom.us/prod/7.2.5.90525/arm64/ZoomInstallerFull.msi') '7.2.5.90525' 'arm64 redirect'
Assert-Eq (Get-ZmVersionFromUrl -Url 'https://zoom.us/client/latest/ZoomInstallerFull.msi?archType=x64') '' 'latest link itself has no version'
Assert-Eq (Get-ZmLatestUrl -Arch 'x64') 'https://zoom.us/client/latest/ZoomInstallerFull.msi?archType=x64' 'x64 link'
Assert-Eq (Get-ZmLatestUrl -Arch 'arm64') 'https://zoom.us/client/latest/ZoomInstallerFull.msi?archType=arm64' 'arm64 link'
Assert-True ($null -eq (Get-ZmLatestUrl -Arch 'x86')) 'no fixed 32-bit build'
Assert-Eq (Get-ZmArch -ProcArch 'x86' -ProcArchW6432 'AMD64') 'x64' '32-bit EC agent on 64-bit Windows'
Assert-Eq (Get-ZmArch -ProcArch 'ARM64' -ProcArchW6432 '') 'arm64' 'ARM64'
Assert-Eq (Get-ZmArch -ProcArch 'x86' -ProcArchW6432 '') 'x86' '32-bit Windows'

# --- Installer checks ----------------------------------------------------------
$ole = [byte[]](0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1)
Assert-True (Test-ZmMsiHeader -Bytes $ole) 'OLE header is an MSI'
Assert-True (-not (Test-ZmMsiHeader -Bytes ([Text.Encoding]::ASCII.GetBytes('forbidden')))) 'CDN forbidden page is not an MSI'
Assert-True (-not (Test-ZmMsiHeader -Bytes ([byte[]](0x4D, 0x5A)))) 'short / MZ file is not an MSI'
$q = [char]34
$subjNew = 'CN=' + $q + 'Zoom Communications, Inc.' + $q + ', O=' + $q + 'Zoom Communications, Inc.' + $q + ', L=San Jose, S=California, C=US'
$subjOld = 'CN=' + $q + 'Zoom Video Communications, Inc.' + $q + ', O=' + $q + 'Zoom Video Communications, Inc.' + $q + ', L=San Jose, S=California, C=US'
Assert-True (Test-ZmSigner -Status 'Valid' -Subject $subjNew) 'current signer Zoom Communications, Inc.'
Assert-True (Test-ZmSigner -Status 'Valid' -Subject $subjOld) 'former signer Zoom Video Communications, Inc.'
Assert-True (-not (Test-ZmSigner -Status 'HashMismatch' -Subject $subjNew)) 'tampered file rejected'
Assert-True (-not (Test-ZmSigner -Status 'Valid' -Subject 'CN=Evil, O=Zoomy Ltd')) 'other signer rejected'
Assert-True (Test-ZmProductArch -ProductName 'Zoom Workplace (64-bit)' -Arch 'x64') 'x64 product'
Assert-True (-not (Test-ZmProductArch -ProductName 'Zoom Workplace (32-bit)' -Arch 'x64')) '32-bit MSI never used on x64'
Assert-True (Test-ZmProductArch -ProductName 'Zoom Workplace (ARM64)' -Arch 'arm64') 'arm64 product'
Assert-True (-not (Test-ZmProductArch -ProductName 'Zoom Workplace (64-bit)' -Arch 'arm64')) 'x64 MSI not used on arm64'

$cand = @(
    [pscustomobject]@{ Path = 'a'; IsMsi = $true; Signed = $true; ProductName = 'Zoom Workplace (64-bit)'; Version = (V '7.2.51704'); Source = 'download' },
    [pscustomobject]@{ Path = 'b'; IsMsi = $true; Signed = $false; ProductName = 'Zoom Workplace (64-bit)'; Version = (V '7.3.1000'); Source = 'staged' },
    [pscustomobject]@{ Path = 'c'; IsMsi = $true; Signed = $true; ProductName = 'Zoom Workplace (32-bit)'; Version = (V '7.3.1000'); Source = 'staged' },
    [pscustomobject]@{ Path = 'd'; IsMsi = $true; Signed = $true; ProductName = 'Zoom Workplace (64-bit)'; Version = (V '7.0.38856'); Source = 'staged' },
    [pscustomobject]@{ Path = 'e'; IsMsi = $false; Signed = $false; ProductName = ''; Version = $null; Source = 'download' }
)
Assert-Eq (Select-ZmInstaller -Candidates $cand -Minimum (V '7.2.5.51704') -Arch 'x64').Path 'a' 'signed x64 MSI at the latest is chosen'
Assert-True ($null -eq (Select-ZmInstaller -Candidates @($cand[1], $cand[2], $cand[3], $cand[4]) -Minimum (V '7.2.5.51704') -Arch 'x64')) 'unsigned, 32-bit, old and non-MSI files are all refused'
Assert-Eq (Select-ZmInstaller -Candidates @($cand[0], $cand[3]) -Minimum $null -Arch 'x64').Path 'a' 'offline: newest signed staged MSI'

# --- Plans ---------------------------------------------------------------------
$t = V '7.2.5.51704'
$m = [pscustomobject]@{ Version = (V '7.0.38856') }
Assert-Eq (Get-ZmMachinePlan -Machine $m -Target $t -UserOld 0 -InMeeting $false -ForceClose $false -InstallMachineWide $false) 'Install' 'cslt-217 machine copy: install'
Assert-Eq (Get-ZmMachinePlan -Machine $m -Target $t -UserOld 0 -InMeeting $true -ForceClose $false -InstallMachineWide $false) 'DeferMeeting' 'meeting in progress: defer'
Assert-Eq (Get-ZmMachinePlan -Machine $m -Target $t -UserOld 0 -InMeeting $true -ForceClose $true -InstallMachineWide $false) 'Install' '-ForceClose installs during a meeting'
Assert-Eq (Get-ZmMachinePlan -Machine ([pscustomobject]@{ Version = (V '7.2.51704') }) -Target $t -UserOld 1 -InMeeting $false -ForceClose $false -InstallMachineWide $false) 'None' 'current machine copy: nothing'
Assert-Eq (Get-ZmMachinePlan -Machine $null -Target $t -UserOld 1 -InMeeting $false -ForceClose $false -InstallMachineWide $false) 'None' 'per-user only: no machine install by default'
Assert-Eq (Get-ZmMachinePlan -Machine $null -Target $t -UserOld 1 -InMeeting $false -ForceClose $false -InstallMachineWide $true) 'Install' '-InstallMachineWide installs one'
Assert-Eq (Get-ZmMachinePlan -Machine $null -Target $t -UserOld 0 -InMeeting $false -ForceClose $false -InstallMachineWide $true) 'None' '-InstallMachineWide with nothing old: nothing'

Assert-Eq (Get-ZmUserCopyAction -Version (V '7.2.5.51704') -Target $t -MachineCurrent $false -Running $false -KeepUserCopies $false) 'Current' 'current per-user copy'
Assert-Eq (Get-ZmUserCopyAction -Version (V '7.0.0.38856') -Target $t -MachineCurrent $true -Running $false -KeepUserCopies $false) 'Remove' 'old per-user copy next to a current machine copy: remove'
Assert-Eq (Get-ZmUserCopyAction -Version (V '7.0.0.38856') -Target $t -MachineCurrent $true -Running $true -KeepUserCopies $false) 'DeferInUse' 'running per-user copy: defer'
Assert-Eq (Get-ZmUserCopyAction -Version (V '7.0.0.38856') -Target $t -MachineCurrent $true -Running $false -KeepUserCopies $true) 'Report' '-KeepUserCopies: report'
Assert-Eq (Get-ZmUserCopyAction -Version (V '7.0.0.38856') -Target $t -MachineCurrent $false -Running $false -KeepUserCopies $false) 'ReportNoMachine' 'no current machine copy: never remove'

# --- Registrations ---------------------------------------------------------------
$regs = @(
    [pscustomobject]@{ DisplayName = 'Zoom Workplace (64-bit)'; DisplayVersion = '7.0.38856'; Publisher = 'Zoom'; InstallLocation = '' },
    [pscustomobject]@{ DisplayName = 'Zoom Workplace (32-bit)'; DisplayVersion = '6.5.12345'; Publisher = 'Zoom'; InstallLocation = '' },
    [pscustomobject]@{ DisplayName = 'Zoom Outlook Plugin'; DisplayVersion = '5.0.1'; Publisher = 'Someone Else'; InstallLocation = '' }
)
Assert-Eq (Select-ZmRegistrationVersion -Entries $regs -Dir 'C:\Program Files\Zoom\bin' -IsX86Dir $false) '7.0.38856' 'Program Files copy -> (64-bit) entry'
Assert-Eq (Select-ZmRegistrationVersion -Entries $regs -Dir 'C:\Program Files (x86)\Zoom\bin' -IsX86Dir $true) '6.5.12345' 'Program Files (x86) copy -> (32-bit) entry'
$regLoc = @([pscustomobject]@{ DisplayName = 'Zoom Workplace'; DisplayVersion = '7.1.40000'; Publisher = 'Zoom Communications, Inc.'; InstallLocation = 'C:\Program Files\Zoom\' })
Assert-Eq (Select-ZmRegistrationVersion -Entries $regLoc -Dir 'C:\Program Files\Zoom\bin' -IsX86Dir $false) '7.1.40000' 'InstallLocation match (folder or its bin)'
Assert-Eq (Select-ZmRegistrationVersion -Entries @() -Dir 'C:\Program Files\Zoom\bin' -IsX86Dir $false) '' 'no entry'

# --- msiexec ---------------------------------------------------------------------
Assert-Eq (Get-ZmMachineArguments -Msi 'C:\ProgramData\CompoSecure\Zoom\Z.msi' -Log 'C:\Logs\CompoSecure\Zoom_msiexec.log') ('/i ' + $q + 'C:\ProgramData\CompoSecure\Zoom\Z.msi' + $q + ' /qn /norestart /l*v ' + $q + 'C:\Logs\CompoSecure\Zoom_msiexec.log' + $q) 'msiexec arguments quote both paths'
Assert-True ((Get-ZmMsiExitMeaning -Code '') -match '^UNKNOWN') 'blank exit code is UNKNOWN, not success'
Assert-Eq (Get-ZmMsiExitMeaning -Code '1603') 'fatal error during installation (see the msiexec log)' '1603'
Assert-True ((Get-ZmMsiExitMeaning -Code '-1') -match 'timed out') 'timeout'

# --- Outcome ---------------------------------------------------------------------
function It { param($Scope, $Ver, $Result = '') [pscustomobject]@{ Scope = $Scope; Version = (V $Ver); Result = $Result } }
Assert-Eq (Get-ZmOutcome -Items @() -Target $t -InstallerMissing $false -NoFixedBuild $false -TargetConfirmed $true).Exit 0 'not installed -> 0'
Assert-Eq (Get-ZmOutcome -Items @((It 'Machine' '7.2.51704')) -Target $t -InstallerMissing $false -NoFixedBuild $false -TargetConfirmed $true).Exit 0 'updated -> 0'
Assert-Eq (Get-ZmOutcome -Items @((It 'Machine' '7.2.51704' 'Reboot')) -Target $t -InstallerMissing $false -NoFixedBuild $false -TargetConfirmed $true).Exit 3010 'reboot -> 3010'
Assert-Eq (Get-ZmOutcome -Items @((It 'Machine' '7.0.38856')) -Target $t -InstallerMissing $false -NoFixedBuild $false -TargetConfirmed $true).Exit 2 'deferred -> 2'
Assert-Eq (Get-ZmOutcome -Items @((It 'Machine' '7.0.38856' 'Failed')) -Target $t -InstallerMissing $false -NoFixedBuild $false -TargetConfirmed $true).Exit 1 'msiexec failed and still old -> 1'
Assert-Eq (Get-ZmOutcome -Items @((It 'Machine' '7.0.38856')) -Target $t -InstallerMissing $true -NoFixedBuild $false -TargetConfirmed $true).Exit 1 'no installer -> 1'
Assert-Eq (Get-ZmOutcome -Items @((It 'Machine' '6.6.23272')) -Target (V '7.0') -InstallerMissing $false -NoFixedBuild $true -TargetConfirmed $false).Exit 2 '32-bit Windows -> 2'
Assert-Eq (Get-ZmOutcome -Items @((It 'Machine' '7.2.51704'), (It 'User' '7.0.0.38856')) -Target $t -InstallerMissing $false -NoFixedBuild $false -TargetConfirmed $true).Exit 2 'per-user copy left -> 2'
Assert-Eq (Get-ZmOutcome -Items @((It 'Machine' '7.2.51704')) -Target (V '7.2.51704') -InstallerMissing $false -NoFixedBuild $false -TargetConfirmed $false).Exit 2 'staged install, latest not confirmed -> 2'

# --- Broken registration repair (CSLT-217, 2026-12-17) ------------------------------
# Zoom.exe gone, Add/Remove still {3DC6B3F0-0AD7-4B51-AFA2-59605590EAC5} 7.0.38856,
# upgrade failed: Error 1714 ... System Error 1612. Repair log:
#   Note: 1: 1316 2: C:\Windows\Temp\359321-ZoomInstallerFull_7.0.5.38856_x64.msi
# Registry PackageCode B43A0262A348F334DBCEF9B5CC01B23C matched the CDN 7.0.5.38856 MSI
# (revision {2620A34B-843A-433F-BDEC-9F5BCC102BC3}); /fvomus from that name, then the
# upgrade, both exit 0 -> Zoom.exe 7.2.5.51704.
Assert-Eq (ConvertTo-ZmPackedGuid -Guid '{3DC6B3F0-0AD7-4B51-AFA2-59605590EAC5}') '0F3B6CD37DA015B4FA2A95065509AE5C' 'product code packs to the Installer\Products key'
Assert-Eq (ConvertTo-ZmPackedGuid -Guid '{2620A34B-843A-433F-BDEC-9F5BCC102BC3}') 'B43A0262A348F334DBCEF9B5CC01B23C' 'MSI revision packs to the registered PackageCode'
Assert-Eq (ConvertTo-ZmPackedGuid -Guid '{C819B794-A45C-4F27-9860-0C86492A52CC}') '497B918CC54A72F48906C06894A225CC' 'UpgradeCode packs'
Assert-Eq (ConvertFrom-ZmPackedGuid -Packed '0F3B6CD37DA015B4FA2A95065509AE5C') '{3DC6B3F0-0AD7-4B51-AFA2-59605590EAC5}' 'packed key back to the product code'
Assert-Eq (ConvertTo-ZmPackedGuid -Guid 'ZoomUMX') '' 'not a GUID'
Assert-Eq (Get-ZmProductArch -Name 'Zoom Workplace (64-bit)') 'x64' 'x64 product'
Assert-Eq (Get-ZmProductArch -Name 'Zoom Workplace (32-bit)') 'x86' 'x86 product'
Assert-Eq (Get-ZmProductArch -Name 'Zoom Workplace (ARM64)') 'arm64' 'arm64 product'
Assert-Eq (Test-ZmNeedsRepair -ExeExists $true -CacheExists $true) '' 'healthy install: no repair'
Assert-Eq (Test-ZmNeedsRepair -ExeExists $false -CacheExists $false) 'Zoom.exe is missing, its cached installer is missing' 'CSLT-217: both missing'
Assert-Eq (Test-ZmNeedsRepair -ExeExists $true -CacheExists $false) 'its cached installer is missing' 'cache gone alone still blocks the upgrade'
$urls = @(Get-ZmSourceUrls -RegVersion '7.0.38856' -PackageName '359321-ZoomInstallerFull_7.0.5.38856_x64.msi' -Arch 'x64' -MaxPatch 15)
Assert-Eq $urls[0] 'https://cdn.zoom.us/prod/7.0.5.38856/x64/ZoomInstallerFull.msi' 'patch from the registered package name goes first'
Assert-Eq $urls.Count 16 'then every other patch 0-15, once'
Assert-Eq (@($urls | Where-Object { $_ -match '/7\.0\.5\.' }).Count) 1 'patch 5 not repeated'
$urls = @(Get-ZmSourceUrls -RegVersion '7.0.38856' -PackageName 'ZoomInstallerFull.msi' -Arch 'x64' -MaxPatch 15)
Assert-Eq $urls[0] 'https://cdn.zoom.us/prod/7.0.0.38856/x64/ZoomInstallerFull.msi' 'no version in the name: from patch 0'
$urls = @(Get-ZmSourceUrls -RegVersion '7.0.38856' -PackageName 'ZoomInstallerFull_7.1.2.40000.msi' -Arch 'x64' -MaxPatch 15)
Assert-Eq $urls[0] 'https://cdn.zoom.us/prod/7.0.0.38856/x64/ZoomInstallerFull.msi' 'a different build in the name is ignored'
Assert-Eq (@(Get-ZmSourceUrls -RegVersion '6.6.23272' -PackageName '' -Arch 'x86' -MaxPatch 15))[11] 'https://cdn.zoom.us/prod/6.6.11.23272/ZoomInstallerFull.msi' '32-bit builds have no arch folder'
Assert-Eq (@(Get-ZmSourceUrls -RegVersion '7.2.5.90525' -PackageName '' -Arch 'arm64' -MaxPatch 15)) 'https://cdn.zoom.us/prod/7.2.5.90525/arm64/ZoomInstallerFull.msi' 'a known patch is the only URL'
Assert-Eq (@(Get-ZmSourceUrls -RegVersion '7.2' -PackageName '' -Arch 'x64' -MaxPatch 15)).Count 0 'no build number: nothing to try'
Assert-Eq (Get-ZmRepairArguments -Msi 'C:\ProgramData\CompoSecure\Zoom\repair\359321-ZoomInstallerFull_7.0.5.38856_x64.msi' -Log 'C:\Logs\CompoSecure\Zoom_repair.log') ('/fvomus ' + $q + 'C:\ProgramData\CompoSecure\Zoom\repair\359321-ZoomInstallerFull_7.0.5.38856_x64.msi' + $q + ' /qn /norestart /l*v ' + $q + 'C:\Logs\CompoSecure\Zoom_repair.log' + $q) 'repair arguments'

# --- Relaunch ----------------------------------------------------------------------
Assert-True (Test-Needs64BitRelaunch -Is64BitOS $true -Is64BitProcess $false) '32-bit agent on 64-bit Windows relaunches'
Assert-True (-not (Test-Needs64BitRelaunch -Is64BitOS $true -Is64BitProcess $true)) '64-bit process does not relaunch'
Assert-Eq ((Get-RelaunchArguments -ScriptPath 'C:\x\s.ps1' -ForceClose $true -KeepUserCopies $true -InstallMachineWide $true -DryRun $true) -join ' ') '-NoProfile -ExecutionPolicy Bypass -File C:\x\s.ps1 -ForceClose -KeepUserCopies -InstallMachineWide -DryRun' 'relaunch keeps every switch'

# --- Every Verb-Noun the script calls exists (or is Windows-only) ------------------
$tokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
Assert-Eq $parseErrors.Count 0 'script parses'
$defined = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name })
$called = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) |
    ForEach-Object { $_.GetCommandName() } | Where-Object { $_ -match '^[A-Za-z]+-[A-Za-z]+$' } | Sort-Object -Unique)
$windowsOnly = @('Get-CimInstance', 'Invoke-CimMethod', 'Get-AuthenticodeSignature', 'New-ScheduledTaskAction', 'New-ScheduledTaskPrincipal',
    'Register-ScheduledTask', 'Start-ScheduledTask', 'Unregister-ScheduledTask')
$unknown = @($called | Where-Object { $defined -notcontains $_ -and $windowsOnly -notcontains $_ -and -not (Get-Command $_ -ErrorAction SilentlyContinue) })
Assert-Eq ($unknown -join ',') '' 'every Verb-Noun command the script calls exists'
$unused = @($defined | Where-Object { $d = $_; @($called | Where-Object { $_ -eq $d }).Count -eq 0 -and @('Test-Needs64BitRelaunch') -notcontains $d })
Assert-Eq ($unused -join ',') '' 'every helper is used'
Assert-Eq (@($tokens | Where-Object { $_.Text -match [char]34 }).Count) 0 'no literal double quote in the script'

if ($failed -gt 0) {
    Write-Host ''
    Write-Host ('' + $failed + ' test(s) failed')
    exit 1
}
Write-Host ''
Write-Host 'All tests passed'
exit 0
