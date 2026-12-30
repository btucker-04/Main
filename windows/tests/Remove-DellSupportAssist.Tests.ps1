# Unit tests for Remove-DellSupportAssist.ps1 decision helpers.
# Run: pwsh -NoProfile -File windows/tests/Remove-DellSupportAssist.Tests.ps1
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$scriptPath = Join-Path (Split-Path -Parent $here) 'Remove-DellSupportAssist.ps1'
$env:DELL_SA_DOTSOURCE = '1'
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
$dq = [string][char]34
$roots = @('C:\Program Files', 'C:\Program Files (x86)')

# --- Product matching and keep-list -------------------------------------------
foreach ($n in @('Dell SupportAssist', 'Dell SupportAssist for Business PCs', 'Dell SupportAssist for Home PCs', 'Dell SupportAssist Remediation', 'Dell SupportAssist PC Analytics')) {
    Assert-Eq (Get-DellEntryAction -Name $n -Publisher 'Dell Inc.' -IsOwner $false -IncludeOSRecovery $false -SharedUsersInstalled $false) 'Remove' ('remove: ' + $n)
}
$osr = 'Dell SupportAssist OS Recovery Plugin for Dell Update'
Assert-Eq (Get-DellEntryAction -Name $osr -Publisher 'Dell Inc.' -IsOwner $false -IncludeOSRecovery $false -SharedUsersInstalled $false) 'Keep' 'OS Recovery plugin kept by default'
Assert-Eq (Get-DellEntryAction -Name $osr -Publisher 'Dell Inc.' -IsOwner $true -IncludeOSRecovery $false -SharedUsersInstalled $false) 'Keep' 'OS Recovery plugin kept even when it owns a target folder'
Assert-Eq (Get-DellEntryAction -Name $osr -Publisher 'Dell Inc.' -IsOwner $false -IncludeOSRecovery $true -SharedUsersInstalled $false) 'Remove' 'OS Recovery plugin removed with -IncludeOSRecoveryPlugin'
foreach ($n in @('Dell Command | Update', 'Dell Command | Update for Windows Universal', 'Dell Command | Configure', 'Dell Update', 'Dell Update for Windows Universal',
        'Dell Update - SupportAssist Update Plugin', 'Dell Optimizer', 'Dell Optimizer Core', 'Dell Power Manager Service', 'Dell ControlVault Host Components Installer 64 bit',
        'Realtek Audio Driver', 'Dell Touchpad Drivers')) {
    $a = Get-DellEntryAction -Name $n -Publisher 'Dell Inc.' -IsOwner $true -IncludeOSRecovery $true -SharedUsersInstalled $false
    Assert-Eq ($a -ne 'Remove') 'True' ('never removed: ' + $n + ' (' + $a + ')')
}
Assert-Eq (Get-DellEntryAction -Name 'Dell Command | Update' -Publisher 'Dell Inc.' -IsOwner $true -IncludeOSRecovery $false -SharedUsersInstalled $false) 'Protected' 'protected owner'
Assert-Eq (Get-DellEntryAction -Name 'Dell SupportAssist' -Publisher 'Contoso' -IsOwner $false -IncludeOSRecovery $false -SharedUsersInstalled $false) 'Ignore' 'publisher must be Dell'
Assert-Eq (Get-DellEntryAction -Name 'Dell SupportAssist' -Publisher 'Dell Technologies' -IsOwner $false -IncludeOSRecovery $false -SharedUsersInstalled $false) 'Remove' 'Dell Technologies publisher'
Assert-Eq (Get-DellEntryAction -Name 'Dell Core Services' -Publisher 'Dell Inc.' -IsOwner $true -IncludeOSRecovery $false -SharedUsersInstalled $false) 'Remove' 'owner of DiagnosticsSubAgent removed'
Assert-Eq (Get-DellEntryAction -Name 'Dell Core Services' -Publisher 'Dell Inc.' -IsOwner $true -IncludeOSRecovery $false -SharedUsersInstalled $true) 'Hold' 'shared platform held while Dell Optimizer uses it'
Assert-Eq (Get-DellEntryAction -Name 'Dell Core Services' -Publisher 'Dell Inc.' -IsOwner $false -IncludeOSRecovery $false -SharedUsersInstalled $false) 'Remove' 'v5: Core Services removed by default, owner or not'
Assert-Eq (Get-DellEntryAction -Name 'Dell Digital Delivery Services' -Publisher 'Dell Inc.' -IsOwner $false -IncludeOSRecovery $false -SharedUsersInstalled $false) 'Ignore' 'other Dell app ignored'

# --- Packed GUIDs, product codes ---------------------------------------------
Assert-Eq (ConvertFrom-PackedGuid '98C9560E672D77B45ACE8A2F0F247EF8') '{E0659C89-D276-4B77-A5EC-A8F2F042E78F}' 'packed GUID'
Assert-Eq (ConvertFrom-PackedGuid '98c9560e672d77b45ace8a2f0f247ef8') '{E0659C89-D276-4B77-A5EC-A8F2F042E78F}' 'packed GUID lower case'
Assert-Eq (ConvertFrom-PackedGuid 'C:\x') '' 'not a packed GUID'
Assert-Eq (Get-MsiProductCode -KeyName '{a73d9a16-c22b-4a2c-8d70-affdd50e2a72}' -UninstallString '') '{A73D9A16-C22B-4A2C-8D70-AFFDD50E2A72}' 'code from key name'
Assert-Eq (Get-MsiProductCode -KeyName 'Dell SupportAssist' -UninstallString 'MsiExec.exe /X{46A18083-9AD3-4BA5-B451-2F690D0C7C89}') '{46A18083-9AD3-4BA5-B451-2F690D0C7C89}' 'code from msiexec string'
Assert-Eq (Get-MsiProductCode -KeyName 'x' -UninstallString ($dq + 'C:\ProgramData\Package Cache\{ec40a028-983b-4213-af2c-77ed6f6fe1d5}\DellUpdateSupportAssistPlugin.exe' + $dq + ' /uninstall')) '' 'no code from a bundle path'

# --- Uninstall command building ----------------------------------------------
$msiexec = 'C:\Windows\System32\msiexec.exe'
$sa4 = [pscustomobject]@{ KeyName = '{A73D9A16-C22B-4A2C-8D70-AFFDD50E2A72}'; UninstallString = 'MsiExec.exe /X{A73D9A16-C22B-4A2C-8D70-AFFDD50E2A72}'; QuietUninstallString = '' }
$c = Get-UninstallCommand -Entry $sa4 -MsiExe $msiexec -MsiLog 'C:\Logs\CompoSecure\DellSupportAssist_msi_1.log'
Assert-Eq $c.Kind 'MSI' 'SupportAssist 4.x is MSI'
Assert-Eq $c.Path $msiexec 'msiexec by full path'
Assert-Eq $c.Arguments '/x {A73D9A16-C22B-4A2C-8D70-AFFDD50E2A72} /qn /norestart REBOOT=ReallySuppress /l*v C:\Logs\CompoSecure\DellSupportAssist_msi_1.log' 'MSI arguments'
$modify = [pscustomobject]@{ KeyName = '{3ED468C2-2235-4747-90AD-A7A34F0FE70A}'; UninstallString = 'MsiExec.exe /I{3ED468C2-2235-4747-90AD-A7A34F0FE70A}'; QuietUninstallString = '' }
Assert-Eq (Get-UninstallCommand -Entry $modify -MsiExe $msiexec -MsiLog '').Arguments '/x {3ED468C2-2235-4747-90AD-A7A34F0FE70A} /qn /norestart REBOOT=ReallySuppress' 'msiexec /I entry still uninstalls with /x'
$rem = [pscustomobject]@{
    KeyName = '{3c7a4bc1-7c12-40a9-be55-a4a2c1b415bd}'
    UninstallString = $dq + 'C:\ProgramData\Package Cache\{3c7a4bc1-7c12-40a9-be55-a4a2c1b415bd}\DellSupportAssistRemediationServiceInstaller.exe' + $dq + ' /uninstall'
    QuietUninstallString = $dq + 'C:\ProgramData\Package Cache\{3c7a4bc1-7c12-40a9-be55-a4a2c1b415bd}\DellSupportAssistRemediationServiceInstaller.exe' + $dq + ' /uninstall /quiet'
}
$c = Get-UninstallCommand -Entry $rem -MsiExe $msiexec -MsiLog 'x.log'
Assert-Eq $c.Kind 'EXE' 'Remediation bundle is EXE'
Assert-Eq $c.Path 'C:\ProgramData\Package Cache\{3c7a4bc1-7c12-40a9-be55-a4a2c1b415bd}\DellSupportAssistRemediationServiceInstaller.exe' 'bundle path unquoted'
Assert-Eq $c.Arguments '/uninstall /quiet /norestart' 'bundle arguments get /norestart'
$remNoQuiet = [pscustomobject]@{ KeyName = $rem.KeyName; UninstallString = $rem.UninstallString; QuietUninstallString = '' }
Assert-Eq (Get-UninstallCommand -Entry $remNoQuiet -MsiExe $msiexec -MsiLog '').Arguments '/uninstall /quiet /norestart' 'bundle without QuietUninstallString'
$nsis = [pscustomobject]@{ KeyName = 'PC-Doctor for Windows'; UninstallString = 'C:\Program Files\Dell\SupportAssist\uninstaller.exe /arp'; QuietUninstallString = '' }
$c = Get-UninstallCommand -Entry $nsis -MsiExe $msiexec -MsiLog ''
Assert-Eq ($c.Kind + '|' + $c.Path + '|' + $c.Arguments) 'EXE|C:\Program Files\Dell\SupportAssist\uninstaller.exe|/arp /S' 'old SupportAssist uninstaller.exe gets /S'
$nsis2 = [pscustomobject]@{ KeyName = 'SupportAssistAgent'; UninstallString = $dq + 'C:\Program Files\Dell\SupportAssistAgent\bin\SupportAssistUninstaller.exe' + $dq; QuietUninstallString = '' }
Assert-Eq (Get-UninstallCommand -Entry $nsis2 -MsiExe $msiexec -MsiLog '').Arguments '/S' 'SupportAssistUninstaller.exe /S'
$unknown = [pscustomobject]@{ KeyName = 'Foo'; UninstallString = 'C:\Program Files\Dell\Foo\setup.exe -remove'; QuietUninstallString = '' }
Assert-Eq (Get-UninstallCommand -Entry $unknown -MsiExe $msiexec -MsiLog '').Kind 'NONE' 'unknown EXE: no guessed switches'
$bare = [pscustomobject]@{ KeyName = '{900D0BCD-0B86-4DAA-B639-89BE70449569}'; UninstallString = ''; QuietUninstallString = '' }
Assert-Eq (Get-UninstallCommand -Entry $bare -MsiExe $msiexec -MsiLog '').Kind 'MSI' 'GUID key with no strings is MSI'
Assert-Eq ((Split-CommandLine ($dq + 'C:\a b\x.exe')).Arguments) '' 'quoted exe, no arguments'
Assert-Eq (Add-MissingSwitch '/uninstall /QUIET' @('/quiet', '/norestart')) '/uninstall /QUIET /norestart' 'switch match is case-insensitive'

# --- Path safety --------------------------------------------------------------
Assert-Eq (Test-SafeRemovalPath -Path 'C:\Program Files\Dell\SupportAssistAgent' -Roots $roots) 'True' 'SupportAssistAgent is removable'
Assert-Eq (Test-SafeRemovalPath -Path 'c:\program files\dell\dtp\diagnosticssubagent\' -Roots $roots) 'True' 'DiagnosticsSubAgent, any case, trailing slash'
Assert-Eq (Test-SafeRemovalPath -Path 'C:\Program Files (x86)\Dell\SupportAssistAgent' -Roots $roots) 'True' 'x86 SupportAssistAgent'
foreach ($p in @('C:\Program Files\Dell', 'C:\Program Files\Dell\DTP', 'C:\Program Files', 'C:\', '', 'C:\Program Files\Dell\CommandUpdate',
        'C:\Program Files\Dell\SupportAssistAgent\..', 'C:\Program Files\Dell\SupportAssistAgent\bin', 'C:\Program Files\Dell\DTP\InstrumentationSubAgent')) {
    Assert-Eq (Test-SafeRemovalPath -Path $p -Roots $roots) 'False' ('not removable: ' + $p)
}
Assert-Eq (Test-PathUnder -Path 'C:\Program Files\Dell\SupportAssistAgentX\a.exe' -Folder 'C:\Program Files\Dell\SupportAssistAgent') 'False' 'prefix is not enough'
Assert-Eq (Test-PathUnder -Path '/tmp/fx/Program Files/Dell/DTP/x' -Folder '\tmp\fx\Program Files\Dell\DTP') 'True' 'either separator'
Assert-Eq (Test-BroadInstallLocation -Location 'C:\Program Files\Dell\' -Roots $roots) 'True' 'Dell root is too broad to prove ownership'
Assert-Eq (Test-BroadInstallLocation -Location 'C:\Program Files\Dell\SupportAssistAgent\' -Roots $roots) 'False' 'product folder proves ownership'

# --- Ownership and plan (CSPC-041 shape) ---------------------------------------
$diag = 'C:\Program Files\Dell\DTP\DiagnosticsSubAgent'
$saa = 'C:\Program Files\Dell\SupportAssistAgent'
$folders = Get-TargetFolders -Roots $roots
Assert-Eq $folders.Count 4 'two target folders per Program Files root'
$comps = @(
    [pscustomobject]@{ Product = '{A73D9A16-C22B-4A2C-8D70-AFFDD50E2A72}'; Path = $saa + '\bin\SupportAssistAgent.exe' },
    [pscustomobject]@{ Product = '{11111111-2222-3333-4444-555555555555}'; Path = $diag + '\Dell.TechHub.Diagnostics.SubAgent.exe' },
    [pscustomobject]@{ Product = '{900D0BCD-0B86-4DAA-B639-89BE70449569}'; Path = 'C:\Program Files\Dell\SARemediation\plugin\OSRecovery\Dell.OSRecovery.dll' }
)
Assert-Eq ((Get-OwnerCodesUp -Folder ($diag + '\Battery') -Root 'C:\Program Files\Dell' -Components $comps) -join ',') '{11111111-2222-3333-4444-555555555555}' 'file owner found by walking up'
Assert-Eq (@(Get-OwnerCodesUp -Folder 'C:\Program Files\Dell\Other' -Root 'C:\Program Files\Dell' -Components $comps).Count) 0 'no owner above the Dell root'
Assert-Eq (Get-ParentFolder 'C:\Program Files\Dell\TechHub\Dell.TechHub.runtimeconfig.json') 'C:\Program Files\Dell\TechHub' 'parent folder'
$entries = @(
    [pscustomobject]@{ DisplayName = 'Dell SupportAssist'; Publisher = 'Dell Inc.'; KeyName = '{A73D9A16-C22B-4A2C-8D70-AFFDD50E2A72}'; UninstallString = 'MsiExec.exe /X{A73D9A16-C22B-4A2C-8D70-AFFDD50E2A72}'; InstallLocation = '' },
    [pscustomobject]@{ DisplayName = 'Dell Core Services'; Publisher = 'Dell Inc.'; KeyName = '{11111111-2222-3333-4444-555555555555}'; UninstallString = 'MsiExec.exe /X{11111111-2222-3333-4444-555555555555}'; InstallLocation = '' },
    [pscustomobject]@{ DisplayName = 'Dell Core Services'; Publisher = 'Dell Inc.'; KeyName = '{bbbbbbbb-2222-3333-4444-555555555555}'; UninstallString = $dq + 'C:\ProgramData\Package Cache\{bbbbbbbb-2222-3333-4444-555555555555}\CoreServices.exe' + $dq + ' /uninstall'; InstallLocation = '' },
    [pscustomobject]@{ DisplayName = $osr; Publisher = 'Dell Inc.'; KeyName = '{900D0BCD-0B86-4DAA-B639-89BE70449569}'; UninstallString = 'MsiExec.exe /X{900D0BCD-0B86-4DAA-B639-89BE70449569}'; InstallLocation = '' },
    [pscustomobject]@{ DisplayName = 'Dell Command | Update'; Publisher = 'Dell Inc.'; KeyName = '{5669AB71-1302-4412-8DA1-CB69CD7B7324}'; UninstallString = 'MsiExec.exe /X{5669AB71-1302-4412-8DA1-CB69CD7B7324}'; InstallLocation = 'C:\Program Files\Dell\CommandUpdate\' }
)
$plan = @(Get-DellPlan -Entries $entries -Folders $folders -Components $comps -Roots $roots -IncludeOSRecovery $false)
Assert-Eq (($plan | ForEach-Object { $_.Entry.DisplayName + '=' + $_.Action }) -join '; ') ('Dell SupportAssist=Remove; Dell Core Services=Remove; Dell Core Services=Remove; ' + $osr + '=Keep; Dell Command | Update=Protected') 'plan actions'
Assert-Eq ($plan[2].Owns -join ',') $diag 'bundle shares ownership with its MSI child of the same name'
Assert-Eq (Get-FolderFate -Plan $plan -Folder $diag).Delete 'True' 'DiagnosticsSubAgent deleted when its owner is removed'
$plan2 = @(Get-DellPlan -Entries ($entries + [pscustomobject]@{ DisplayName = 'Dell Optimizer'; Publisher = 'Dell Inc.'; KeyName = 'x'; UninstallString = ''; InstallLocation = '' }) -Folders $folders -Components $comps -Roots $roots -IncludeOSRecovery $false)
$f2 = Get-FolderFate -Plan $plan2 -Folder $diag
Assert-Eq ($f2.Delete.ToString() + '|' + ($f2.Staying -join ',')) 'False|Dell Core Services (Hold: used by Dell Optimizer)' 'Dell Optimizer installed: Core Services held, folder kept'

# --- .NET 8 runtimeconfig and fates --------------------------------------------
$uiHelper = '{ ' + $dq + 'runtimeOptions' + $dq + ': { ' + $dq + 'tfm' + $dq + ': ' + $dq + 'net8.0' + $dq + ', ' + $dq + 'framework' + $dq + ': { ' + $dq + 'name' + $dq + ': ' + $dq + 'Microsoft.NETCore.App' + $dq + ', ' + $dq + 'version' + $dq + ': ' + $dq + '8.0.0' + $dq + ' } } }'
Assert-Eq (Get-RuntimeConfigNet8Need -Json $uiHelper) 'Microsoft.NETCore.App 8.0.0' 'UIHelper runtimeconfig needs .NET 8'
Assert-Eq (Get-RuntimeConfigNet8Need -Json $uiHelper.Replace('8.0.0', '10.0.0')) '' '.NET 10 is not a blocker'
Assert-Eq (Get-RuntimeConfigNet8Need -Json $uiHelper.Replace('} } }', '}, ' + $dq + 'rollForward' + $dq + ': ' + $dq + 'LatestMajor' + $dq + ' } }')) '' 'LatestMajor is not a blocker'
$keep = [pscustomobject]@{ Entry = [pscustomobject]@{ DisplayName = $osr }; Action = 'Keep' }
$gone = [pscustomobject]@{ Entry = [pscustomobject]@{ DisplayName = 'Dell SupportAssist' }; Action = 'Remove' }
$prot = [pscustomobject]@{ Entry = [pscustomobject]@{ DisplayName = 'Dell Optimizer' }; Action = 'Protected' }
$r = Get-Net8ConfigFate -Owners @($gone) -InDeletedFolder $false -AfterRun $false
Assert-Eq ($r.Remains.ToString() + '|' + $r.Reason) 'False|removed with Dell SupportAssist' 'planned: removed with owner'
$r = Get-Net8ConfigFate -Owners @($keep) -InDeletedFolder $true -AfterRun $false
Assert-Eq ($r.Remains.ToString() + '|' + $r.Reason) ('True|owned by ' + $osr + ' (kept)') 'names the kept OS Recovery plugin'
$r = Get-Net8ConfigFate -Owners @($prot) -InDeletedFolder $false -AfterRun $false
Assert-Eq ($r.Remains.ToString() + '|' + $r.Reason) 'True|owned by Dell Optimizer (Protected), not removed' 'protected owner remains'
Assert-Eq (Get-Net8ConfigFate -Owners @() -InDeletedFolder $true -AfterRun $false).Remains 'False' 'orphan in a deleted folder goes'
Assert-Eq (Get-Net8ConfigFate -Owners @() -InDeletedFolder $false -AfterRun $false).Reason 'no installed product owns it; delete it by hand' 'orphan elsewhere needs a human'
Assert-Eq (Get-Net8ConfigFate -Owners @($gone) -InDeletedFolder $true -AfterRun $true).Remains 'True' 'after the run, a file still on disk remains'
$r = Get-Net8ConfigFate -Owners @() -InDeletedFolder $false -AfterRun $false -LeftoverDeletable $true
Assert-Eq ($r.Remains.ToString() + '|' + $r.Reason) 'False|no installed product owns it; its folder is deleted in step 4b' 'planned: unowned file goes in step 4b'
$installed = [pscustomobject]@{ Entry = [pscustomobject]@{ DisplayName = 'Dell Digital Delivery' }; Action = 'Installed' }
Assert-Eq (Get-Net8ConfigFate -Owners @($installed) -InDeletedFolder $false -AfterRun $false -LeftoverDeletable $true).Reason 'owned by Dell Digital Delivery (Installed), not removed' 'other installed Dell product keeps its file'

# --- CSLT-139: leftover Dell .NET 8 folders (step 4b) ---------------------------
# Step 5 on CSLT-139 after the SupportAssist PC Analytics MSI exited 0 and
# DTP\DiagnosticsSubAgent was deleted: 8 runtimeconfigs, exit 2.
$dell = 'C:\Program Files\Dell'
$pca = '{C0FFEE00-1111-2222-3333-444455556666}'
$dcuCode = '{5669AB71-1302-4412-8DA1-CB69CD7B7324}'
$osrCode = '{900D0BCD-0B86-4DAA-B639-89BE70449569}'
$csCode = '{11111111-2222-3333-4444-555555555555}'
$cslt139Files = @(
    ($dell + '\DTP\AnalyticsSubAgent\Dell.TechHub.Analytics.SubAgent.runtimeconfig.json'),
    ($dell + '\DTP\DataManagerSubAgent\Dell.TechHub.DataManager.SubAgent.runtimeconfig.json'),
    ($dell + '\DTP\InstrumentationSubAgent\Dell.TechHub.Instrumentation.SubAgent.runtimeconfig.json'),
    ($dell + '\DTP\InstrumentationSubAgent\Dell.TechHub.Instrumentation.UserProcess.runtimeconfig.json'),
    ($dell + '\TechHub\Dell.CoreServices.Client.runtimeconfig.json'),
    ($dell + '\TechHub\Dell.TechHub.runtimeconfig.json'),
    ($dell + '\Dell Connected Service Delivery\SubAgent\Dell.CSD.SubAgent.runtimeconfig.json'),
    ($dell + '\MyDell\Manager\Dell.UCA.Manager.runtimeconfig.json')
)
$leftDirs = @($cslt139Files | ForEach-Object { Get-ParentFolder $_ } | Select-Object -Unique)
Assert-Eq $leftDirs.Count 6 'CSLT-139: 8 files in 6 folders'
$compsBefore = @(
    [pscustomobject]@{ Product = $pca; Path = $dell + '\DTP\AnalyticsSubAgent\Dell.TechHub.Analytics.SubAgent.exe' },
    [pscustomobject]@{ Product = $pca; Path = $dell + '\DTP\DataManagerSubAgent\Dell.TechHub.DataManager.SubAgent.exe' },
    [pscustomobject]@{ Product = $pca; Path = $dell + '\DTP\InstrumentationSubAgent\Dell.TechHub.Instrumentation.SubAgent.exe' },
    [pscustomobject]@{ Product = $pca; Path = $dell + '\TechHub\Dell.TechHub.exe' },
    [pscustomobject]@{ Product = $pca; Path = $diag + '\Dell.TechHub.Diagnostics.SubAgent.exe' },
    [pscustomobject]@{ Product = $osrCode; Path = $dell + '\SARemediation\plugin\OSRecovery\Dell.OSRecovery.dll' }
)
$compsAfter = @($compsBefore | Where-Object { $_.Product -ne $pca })
$pcaEntry = [pscustomobject]@{ DisplayName = 'Dell SupportAssist PC Analytics'; Publisher = 'Dell Inc.'; KeyName = $pca; View = 'Registry64'; UninstallString = 'MsiExec.exe /X' + $pca; InstallLocation = '' }
$dcuEntry = [pscustomobject]@{ DisplayName = 'Dell Command | Update'; Publisher = 'Dell Inc.'; KeyName = $dcuCode; View = 'Registry64'; UninstallString = 'MsiExec.exe /X' + $dcuCode; InstallLocation = $dell + '\CommandUpdate\' }
$osrEntry = [pscustomobject]@{ DisplayName = $osr; Publisher = 'Dell Inc.'; KeyName = $osrCode; View = 'Registry64'; UninstallString = 'MsiExec.exe /X' + $osrCode; InstallLocation = '' }
$arpBefore = @($pcaEntry, $dcuEntry, $osrEntry)
$arpAfter = @($dcuEntry, $osrEntry)
$planBefore = @(Get-DellPlan -Entries $arpBefore -Folders $folders -Components $compsBefore -Roots $roots -IncludeOSRecovery $false)
$planAfter = @(Get-DellPlan -Entries $arpAfter -Folders $folders -Components $compsAfter -Roots $roots -IncludeOSRecovery $false)
$decisions = @(foreach ($d in $leftDirs) {
        $b = @(Get-FolderOwners -Folder $d -Root $dell -Plan $planBefore -Arp $arpBefore -Components $compsBefore -Roots $roots)
        $n = @(Get-FolderOwners -Folder $d -Root $dell -Plan $planAfter -Arp $arpAfter -Components $compsAfter -Roots $roots)
        Get-LeftoverDecision -Folder $d -Roots $roots -TargetFolders $folders -OwnersNow $n -OwnersBefore $b
    })
Assert-Eq (($decisions | ForEach-Object { $_.Kind }) -join ',') 'Predicted,Predicted,Predicted,Predicted,Unowned,Unowned' 'CSLT-139: 4 left behind by PC Analytics, 2 already unowned'
Assert-Eq $decisions[0].Reason 'left behind by Dell SupportAssist PC Analytics' 'predicted-leftover reason names the uninstalled product'
Assert-Eq $decisions[5].Reason 'no installed product owns it' 'unowned reason'
Assert-Eq (@(Select-LeftoverDeletions -Decisions $decisions).Count) 6 'CSLT-139: all 6 folders deleted'
$dry = @(Get-FolderOwners -Folder ($dell + '\TechHub') -Root $dell -Plan $planBefore -Arp $arpBefore -Components $compsBefore -Roots $roots)
$d = Get-LeftoverDecision -Folder ($dell + '\TechHub') -Roots $roots -TargetFolders $folders -OwnersNow @($dry | Where-Object { $_.Action -ne 'Remove' }) -OwnersBefore $dry
Assert-Eq ($d.Delete.ToString() + '|' + $d.Kind) 'True|Predicted' 'dry run: owner being removed counts as gone'
$stillThere = @(Get-FolderOwners -Folder ($dell + '\TechHub') -Root $dell -Plan $planBefore -Arp $arpBefore -Components $compsBefore -Roots $roots)
$d = Get-LeftoverDecision -Folder ($dell + '\TechHub') -Roots $roots -TargetFolders $folders -OwnersNow $stillThere -OwnersBefore $stillThere
Assert-Eq ($d.Delete.ToString() + '|' + $d.Reason) 'False|owned by Dell SupportAssist PC Analytics (still installed)' 'uninstall failed: folder kept while its owner is registered'

# Owned folders are never selected.
$dcuDir = $dell + '\CommandUpdate'
$n = @(Get-FolderOwners -Folder $dcuDir -Root $dell -Plan $planAfter -Arp $arpAfter -Components $compsAfter -Roots $roots)
$d = Get-LeftoverDecision -Folder $dcuDir -Roots $roots -TargetFolders $folders -OwnersNow $n -OwnersBefore $n
Assert-Eq ($d.Delete.ToString() + '|' + $d.Reason) 'False|owned by Dell Command | Update (Protected)' 'Dell Command | Update folder (InstallLocation) kept'
$osrDir = $dell + '\SARemediation\plugin\OSRecovery'
$n = @(Get-FolderOwners -Folder $osrDir -Root $dell -Plan $planAfter -Arp $arpAfter -Components $compsAfter -Roots $roots)
$d = Get-LeftoverDecision -Folder $osrDir -Roots $roots -TargetFolders $folders -OwnersNow $n -OwnersBefore $n
Assert-Eq ($d.Delete.ToString() + '|' + $d.Reason) ('False|owned by ' + $osr + ' (Keep)') 'kept OS Recovery Plugin folder kept'
$osrSub = $dell + '\SARemediation\plugin\OSRecovery\Tools'
$d = Get-LeftoverDecision -Folder $osrSub -Roots $roots -TargetFolders $folders -OwnersNow @(Get-FolderOwners -Folder $osrSub -Root $dell -Plan $planAfter -Arp $arpAfter -Components $compsAfter -Roots $roots) -OwnersBefore @()
Assert-Eq $d.Kind 'Kept' 'subfolder of a kept product (component one level up) kept'
$d = Get-LeftoverDecision -Folder $dcuDir -Roots $roots -TargetFolders $folders -OwnersNow @(Get-FolderOwners -Folder $dcuDir -Root $dell -Plan $planAfter -Arp @() -Components @([pscustomobject]@{ Product = $dcuCode; Path = $dcuDir + '\dcu-cli.exe' }) -Roots $roots) -OwnersBefore @()
Assert-Eq ($d.Delete.ToString() + '|' + $d.Reason) ('False|owned by Windows Installer product ' + $dcuCode + ' (Installed)') 'MSI product with no Dell ARP entry still owns its folder'
$ddd = [pscustomobject]@{ DisplayName = 'Dell Digital Delivery Services'; Publisher = 'Dell Inc.'; KeyName = 'DDD'; View = 'Registry32'; UninstallString = ''; InstallLocation = $dell + '\Dell Digital Delivery Services' }
$d = Get-LeftoverDecision -Folder ($dell + '\Dell Digital Delivery Services') -Roots $roots -TargetFolders $folders -OwnersNow @(Get-FolderOwners -Folder ($dell + '\Dell Digital Delivery Services') -Root $dell -Plan $planAfter -Arp @($ddd) -Components @() -Roots $roots) -OwnersBefore @()
Assert-Eq ($d.Delete.ToString() + '|' + $d.Reason) 'False|owned by Dell Digital Delivery Services (Installed)' 'other Dell product outside the plan keeps its folder (InstallLocation)'
$d = Get-LeftoverDecision -Folder ($dell + '\Parent') -Roots $roots -TargetFolders $folders -OwnersNow @(Get-FolderOwners -Folder ($dell + '\Parent') -Root $dell -Plan @() -Arp @([pscustomobject]@{ DisplayName = 'Dell X'; Publisher = 'Dell Inc.'; KeyName = 'X'; UninstallString = ''; InstallLocation = $dell + '\Parent\Child' }) -Components @() -Roots $roots) -OwnersBefore @()
Assert-Eq $d.Kind 'Kept' 'folder holding an installed product folder is kept'
# Core Services held because Dell Optimizer is installed: its DTP subagent stays.
$csEntry = [pscustomobject]@{ DisplayName = 'Dell Core Services'; Publisher = 'Dell Inc.'; KeyName = $csCode; View = 'Registry64'; UninstallString = 'MsiExec.exe /X' + $csCode; InstallLocation = '' }
$optEntry = [pscustomobject]@{ DisplayName = 'Dell Optimizer'; Publisher = 'Dell Inc.'; KeyName = 'Opt'; View = 'Registry64'; UninstallString = ''; InstallLocation = '' }
$csComps = @([pscustomobject]@{ Product = $csCode; Path = $diag + '\Dell.TechHub.Diagnostics.SubAgent.exe' }, [pscustomobject]@{ Product = $csCode; Path = $dell + '\DTP\InstrumentationSubAgent\Dell.TechHub.Instrumentation.SubAgent.exe' })
$csPlan = @(Get-DellPlan -Entries @($csEntry, $optEntry) -Folders $folders -Components $csComps -Roots $roots -IncludeOSRecovery $false)
$inst = $dell + '\DTP\InstrumentationSubAgent'
$o = @(Get-FolderOwners -Folder $inst -Root $dell -Plan $csPlan -Arp @($csEntry, $optEntry) -Components $csComps -Roots $roots)
$d = Get-LeftoverDecision -Folder $inst -Roots $roots -TargetFolders $folders -OwnersNow $o -OwnersBefore $o
Assert-Eq ($d.Delete.ToString() + '|' + $d.Reason) 'False|owned by Dell Core Services (Hold: used by Dell Optimizer)' 'held Core Services keeps its DTP subagent'
$ana = $dell + '\DTP\AnalyticsSubAgent'
$o = @(Get-FolderOwners -Folder $ana -Root $dell -Plan $csPlan -Arp @($csEntry, $optEntry) -Components $csComps -Roots $roots)
Assert-Eq (Get-LeftoverDecision -Folder $ana -Roots $roots -TargetFolders $folders -OwnersNow $o -OwnersBefore $o).Kind 'Kept' 'held Core Services files elsewhere in DTP keep a sibling subagent'

# Path guards.
foreach ($p in @('C:\Program Files\Dell', 'C:\Program Files\Dell\', 'c:\program files\dell\dtp', 'C:\Program Files (x86)\Dell\DTP\', 'C:\Program Files', 'C:\', '',
        'C:\Program Files\Dell\TechHub\..', 'C:\Program Files\Dell\..\Microsoft', 'C:\Program Files\DellX\SubAgent', 'C:\Windows\Dell\TechHub', 'C:\Program Files\Dell\*')) {
    Assert-Eq (Test-SafeLeftoverPath -Path $p -Roots $roots) 'False' ('leftover guard refuses: ' + $p)
}
foreach ($p in @('C:\Program Files\Dell\TechHub', 'C:\Program Files\Dell\DTP\AnalyticsSubAgent', 'C:\Program Files (x86)\Dell\MyDell\Manager', 'C:\Program Files\Dell\Sub [1]\Agent')) {
    Assert-Eq (Test-SafeLeftoverPath -Path $p -Roots $roots) 'True' ('leftover guard allows: ' + $p)
}
$d = Get-LeftoverDecision -Folder ($dell + '\DTP') -Roots $roots -TargetFolders $folders -OwnersNow @() -OwnersBefore @()
Assert-Eq ($d.Delete.ToString() + '|' + $d.Kind) 'False|Refused' 'runtimeconfig directly in DTP: DTP never deleted'
$d = Get-LeftoverDecision -Folder ($diag + '\Battery') -Roots $roots -TargetFolders $folders -OwnersNow @() -OwnersBefore @()
Assert-Eq $d.Kind 'TargetFolder' 'files inside a target folder are left to step 4'
$nested = @(
    [pscustomobject]@{ Folder = $dell + '\TechHub'; Delete = $true },
    [pscustomobject]@{ Folder = $dell + '\TechHub\Plugins'; Delete = $true },
    [pscustomobject]@{ Folder = $dell + '\TechHubX'; Delete = $true },
    [pscustomobject]@{ Folder = $dell + '\Kept'; Delete = $false }
)
Assert-Eq ((Select-LeftoverDeletions -Decisions $nested | ForEach-Object { $_.Folder }) -join ',') ($dell + '\TechHub,' + $dell + '\TechHubX') 'nested folder deleted with its parent; kept ones dropped'

# --- Processes and services ----------------------------------------------------
$procs = @(
    [pscustomobject]@{ Id = 1; Name = 'Dell.SupportAssist.Client.UIHelper.exe'; Path = $saa + '\bin\Dell.SupportAssist.Client.UIHelper.exe' },
    [pscustomobject]@{ Id = 2; Name = 'Dell.TechHub.Diagnostics.SubAgent.exe'; Path = 'c:\program files\dell\dtp\diagnosticssubagent\Dell.TechHub.Diagnostics.SubAgent.exe' },
    [pscustomobject]@{ Id = 3; Name = 'Dell.TechHub.Instrumentation.SubAgent.exe'; Path = 'C:\Program Files\Dell\DTP\InstrumentationSubAgent\x.exe' },
    [pscustomobject]@{ Id = 4; Name = 'System'; Path = '' }
)
Assert-Eq ((Select-ProcessesInFolder -Processes $procs -Folder $diag | ForEach-Object { $_.Id }) -join ',') '2' 'only processes inside the folder'
$svcs = @(
    [pscustomobject]@{ Name = 'SupportAssistAgent'; State = 'Running'; Path = $dq + $saa + '\bin\SupportAssistAgent.exe' + $dq },
    [pscustomobject]@{ Name = 'DellTechHub'; State = 'Running'; Path = $dq + 'C:\Program Files\Dell\DTP\Dell.TechHub.exe' + $dq },
    [pscustomobject]@{ Name = 'DellClientManagementService'; State = 'Running'; Path = $dq + 'C:\Program Files (x86)\Dell\UpdateService\ServiceShell.exe' + $dq },
    [pscustomobject]@{ Name = 'DiagSub'; State = 'Running'; Path = $diag + '\Dell.TechHub.Diagnostics.SubAgent.exe -service' }
)
Assert-Eq ((Select-ServicesToStop -Services $svcs -Folders @($diag) -Names $ServiceNames | ForEach-Object { $_.Name }) -join ',') 'SupportAssistAgent,DiagSub' 'SupportAssist services only; Dell Update service untouched'

# --- Outcomes and relaunch -----------------------------------------------------
Assert-Eq (Get-UninstallExitMeaning 1605) 'product not installed (already gone)' '1605'
Assert-Eq (Get-UninstallExitMeaning $null) 'UNKNOWN (no exit code)' 'blank exit code is unknown'
Assert-Eq (Get-FinalExitCode -Failed $false -NeedsHuman $true -Reboot $true) '2' 'needs a human beats reboot'
Assert-Eq (Get-FinalExitCode -Failed $false -NeedsHuman $false -Reboot $true) '3010' 'reboot'
Assert-Eq (Get-FinalExitCode -Failed $true -NeedsHuman $true -Reboot $false) '1' 'failure wins'
Assert-Eq (Test-Needs64BitRelaunch -Is64BitOS $true -Is64BitProcess $false) 'True' '32-bit agent on 64-bit OS relaunches'
$r = Get-RelaunchArguments -ScriptPath 'C:\s.ps1' -Bound @{ IncludeOSRecoveryPlugin = [switch]$true; DryRun = [switch]$false }
Assert-Eq ($r -join ' ') '-NoProfile -ExecutionPolicy Bypass -File C:\s.ps1 -IncludeOSRecoveryPlugin' 'relaunch arguments'

# --- v5, CSLT-139 rerun (12/30 08:20): v3 kept every folder and exited 2 ------
# The 8 .NET 8 runtimeconfigs were owned by two installed products with hidden
# uninstall entries: Dell Core Services (DTP\AnalyticsSubAgent, DataManagerSubAgent,
# InstrumentationSubAgent, TechHub, MyDell\Manager) and Dell Connected Service
# Delivery SubAgent (Dell Connected Service Delivery\SubAgent).
$csdName = 'Dell Connected Service Delivery SubAgent'
$csCode5 = '{D3C5C0DE-0000-4000-8000-000000000001}'
$csdCode = '{D3C5C0DE-0000-4000-8000-000000000002}'
Assert-Eq (Get-DellEntryAction -Name $csdName -Publisher 'Dell Inc.' -IsOwner $false -IncludeOSRecovery $false -SharedUsersInstalled $true -DcuVersion '5.7.2') 'Remove' 'CSD SubAgent always removed'
Assert-Eq (Get-DellEntryAction -Name 'Dell Core Services' -Publisher 'Dell Inc.' -IsOwner $false -IncludeOSRecovery $false -SharedUsersInstalled $false -DcuVersion '') 'Remove' 'Core Services removed with no DCU 5.5+'
Assert-Eq (Get-DellEntryAction -Name 'Dell Core Services' -Publisher 'Dell Inc.' -IsOwner $true -IncludeOSRecovery $false -SharedUsersInstalled $false -DcuVersion '5.5.0') 'Exception' 'Core Services kept for DCU 5.5+'
Assert-Eq (Get-DellEntryAction -Name 'Dell Core Services' -Publisher 'Dell Inc.' -IsOwner $true -IncludeOSRecovery $false -SharedUsersInstalled $true -DcuVersion '') 'Hold' 'Core Services held for Dell Optimizer'
Assert-Eq (Get-DellEntryAction -Name 'Dell Command | Update' -Publisher 'Dell Inc.' -IsOwner $true -IncludeOSRecovery $true -SharedUsersInstalled $false -DcuVersion '5.5.0') 'Protected' 'DCU itself stays protected'
Assert-Eq (Get-DellEntryAction -Name $osr -Publisher 'Dell Inc.' -IsOwner $true -IncludeOSRecovery $false -SharedUsersInstalled $false -DcuVersion '') 'Keep' 'OS Recovery plugin still kept by default'

$dcuE = { param($n, $v, $pub = 'Dell Inc.') [pscustomobject]@{ DisplayName = $n; Publisher = $pub; DisplayVersion = $v; KeyName = 'k' + $v; UninstallString = ''; InstallLocation = '' } }
Assert-Eq (Get-DcuCoreServicesNeed -Entries @()) '' 'no DCU: no Core Services need'
Assert-Eq (Get-DcuCoreServicesNeed -Entries @((& $dcuE 'Dell Command | Update' '5.4.0'))) '' 'DCU 5.4 does not bundle Core Services'
Assert-Eq (Get-DcuCoreServicesNeed -Entries @((& $dcuE 'Dell Command | Update' '5.5.0'))) '5.5.0' 'DCU 5.5.0 Classic needs it'
Assert-Eq (Get-DcuCoreServicesNeed -Entries @((& $dcuE 'Dell Command | Update' '5.5.0'), (& $dcuE 'Dell Command | Update for Windows Universal' '5.7.2'))) '5.7.2' 'highest DCU (Universal 5.7.2) named'
Assert-Eq (Get-DcuCoreServicesNeed -Entries @((& $dcuE 'Dell Command | Update Windows Universal Application' '5.10.1'))) '5.10.1' 'versions compare numerically (5.10 > 5.5)'
Assert-Eq (Get-DcuCoreServicesNeed -Entries @((& $dcuE 'Dell Command | Configure' '5.9.0'), (& $dcuE 'Dell Command | Update' '5.6.0' 'Contoso'))) '' 'only Dell Command | Update by Dell counts'
Assert-Eq (Get-DcuCoreServicesNeed -Entries @((& $dcuE 'Dell Command | Update' ''))) '' 'blank DCU version is not assumed 5.5+'

# Hidden products: SystemComponent ARP entries are read; a product with no ARP display comes from Windows Installer.
$csArp = [pscustomobject]@{ DisplayName = 'Dell Core Services'; Publisher = 'Dell Inc.'; DisplayVersion = '2.1.0'; KeyName = $csCode5; View = 'Registry64'; UninstallString = 'MsiExec.exe /X' + $csCode5; QuietUninstallString = ''; InstallLocation = ''; SystemComponent = $true }
$csdInst = [pscustomobject]@{ DisplayName = $csdName; Publisher = 'Dell Inc.'; DisplayVersion = '1.0.0'; KeyName = $csdCode; View = 'Installer'; UninstallString = ''; QuietUninstallString = ''; InstallLocation = ''; SystemComponent = $true }
$csDup = [pscustomobject]@{ DisplayName = 'Dell Core Services'; Publisher = 'Dell Inc.'; DisplayVersion = '2.1.0'; KeyName = $csCode5; View = 'Installer'; UninstallString = ''; QuietUninstallString = ''; InstallLocation = ''; SystemComponent = $true }
$other = [pscustomobject]@{ DisplayName = 'Contoso Agent'; Publisher = 'Contoso'; DisplayVersion = '1'; KeyName = '{D3C5C0DE-0000-4000-8000-000000000009}'; View = 'Installer'; UninstallString = ''; QuietUninstallString = ''; InstallLocation = ''; SystemComponent = $true }
$merged = @(Merge-InstallerProducts -Arp @($csArp) -Products @($csdInst, $csDup, $other))
Assert-Eq (($merged | ForEach-Object { $_.DisplayName + '@' + $_.View }) -join ', ') ('Dell Core Services@Registry64, ' + $csdName + '@Installer') 'Windows Installer product with no ARP entry added once; duplicates and non-Dell skipped'
$c = Get-UninstallCommand -Entry $csdInst -MsiExe $msiexec -MsiLog ''
Assert-Eq ($c.Kind + '|' + $c.Arguments) ('MSI|/x ' + $csdCode + ' /qn /norestart REBOOT=ReallySuppress') 'product with no ARP display uninstalls by product code'

$cs5Dir = $dell + '\DTP\AnalyticsSubAgent'
$cs5Comps = @(
    [pscustomobject]@{ Product = $csCode5; Path = $cs5Dir + '\Dell.TechHub.Analytics.SubAgent.dll' },
    [pscustomobject]@{ Product = $csCode5; Path = $dell + '\TechHub\Dell.TechHub.exe' },
    [pscustomobject]@{ Product = $csCode5; Path = $dell + '\MyDell\Manager\Dell.UCA.Manager.dll' },
    [pscustomobject]@{ Product = $csCode5; Path = $dell + '\DTP\Dell.TechHub.Root.dll' },
    [pscustomobject]@{ Product = $csdCode; Path = $dell + '\Dell Connected Service Delivery\SubAgent\Dell.CSD.SubAgent.dll' }
)
Assert-Eq ((Get-ProductFolders -Code $csCode5 -Components $cs5Comps -Roots $roots) -join ',') ($cs5Dir + ',' + $dell + '\TechHub,' + $dell + '\MyDell\Manager') 'product folders for stopping services, never Dell\DTP itself'
$dcu54 = [pscustomobject]@{ DisplayName = 'Dell Command | Update'; Publisher = 'Dell Inc.'; DisplayVersion = '5.4.0'; KeyName = $dcuCode; View = 'Registry64'; UninstallString = 'MsiExec.exe /X' + $dcuCode; InstallLocation = $dell + '\CommandUpdate\' }
$dcu55 = [pscustomobject]@{ DisplayName = 'Dell Command | Update'; Publisher = 'Dell Inc.'; DisplayVersion = '5.5.0'; KeyName = $dcuCode; View = 'Registry64'; UninstallString = 'MsiExec.exe /X' + $dcuCode; InstallLocation = $dell + '\CommandUpdate\' }
$planOf = { param($extra) @(Get-DellPlan -Entries (@($csArp, $csdInst) + @($extra)) -Folders $folders -Components $cs5Comps -Roots $roots -IncludeOSRecovery $false) }
$actions = { param($p) (@($p | ForEach-Object { $_.Entry.DisplayName + '=' + $_.Action }) -join '; ') }
Assert-Eq (& $actions (& $planOf @())) ('Dell Core Services=Remove; ' + $csdName + '=Remove') 'no DCU: both hidden products uninstalled'
Assert-Eq (& $actions (& $planOf @($dcu54))) ('Dell Core Services=Remove; ' + $csdName + '=Remove; Dell Command | Update=Protected') 'DCU 5.4: both uninstalled, DCU protected'
$p55 = & $planOf @($dcu55)
Assert-Eq (& $actions $p55) ('Dell Core Services=Exception; ' + $csdName + '=Remove; Dell Command | Update=Protected') 'DCU 5.5: Core Services kept, SubAgent uninstalled'
Assert-Eq $p55[0].Note 'required by Dell Command | Update 5.5.0' 'exception names the DCU version'
$pOpt = & $planOf @([pscustomobject]@{ DisplayName = 'Dell Optimizer'; Publisher = 'Dell Inc.'; DisplayVersion = '6.0'; KeyName = 'Opt'; UninstallString = ''; InstallLocation = '' })
Assert-Eq (($pOpt | Where-Object { $_.Entry.DisplayName -eq 'Dell Core Services' }).Action + '|' + ($pOpt | Where-Object { $_.Entry.DisplayName -eq 'Dell Core Services' }).Note) 'Hold|used by Dell Optimizer' 'Optimizer hold kept and named'

# Uninstall order: SupportAssist (bundle, then MSI), then the SubAgent, then Core Services last.
$saBundle = [pscustomobject]@{ Entry = $rem; Action = 'Remove' }
$saBundle.Entry | Add-Member -NotePropertyName DisplayName -NotePropertyValue 'Dell SupportAssist Remediation' -Force
$saMsi = [pscustomobject]@{ Entry = [pscustomobject]@{ DisplayName = 'Dell SupportAssist'; KeyName = $sa4.KeyName; UninstallString = $sa4.UninstallString; QuietUninstallString = ''; SystemComponent = $false }; Action = 'Remove' }
$csRow = [pscustomobject]@{ Entry = $csArp; Action = 'Remove' }
$csdRow = [pscustomobject]@{ Entry = $csdInst; Action = 'Remove' }
Assert-Eq ((Get-UninstallOrder -Rows @($csRow, $csdRow, $saMsi, $saBundle) -MsiExe $msiexec | ForEach-Object { $_.Entry.DisplayName }) -join ' > ') ('Dell SupportAssist Remediation > Dell SupportAssist > ' + $csdName + ' > Dell Core Services') 'uninstall order'

# Exception fate, leftovers and exit codes.
$excRow = $p55[0]
$r = Get-Net8ConfigFate -Owners @($excRow) -InDeletedFolder $false -AfterRun $true
Assert-Eq ($r.Remains.ToString() + '|' + $r.Exception + '|' + $r.Reason) 'True|True|Dell Core Services kept: required by Dell Command | Update 5.5.0' 'Core Services file is a known exception'
$r = Get-Net8ConfigFate -Owners @($excRow, [pscustomobject]@{ Entry = $dcu55; Action = 'Protected' }) -InDeletedFolder $false -AfterRun $true
Assert-Eq ($r.Exception.ToString() + '|' + $r.Reason) 'False|owned by Dell Command | Update (Protected), not removed' 'a file DCU itself owns is not the exception'
$r = Get-Net8ConfigFate -Owners @() -InDeletedFolder $false -AfterRun $true
Assert-Eq $r.Exception 'False' 'unowned leftover is not the exception'
$n = @(Get-FolderOwners -Folder $cs5Dir -Root $dell -Plan $p55 -Arp @($csArp, $csdInst, $dcu55) -Components $cs5Comps -Roots $roots)
$d = Get-LeftoverDecision -Folder $cs5Dir -Roots $roots -TargetFolders $folders -OwnersNow $n -OwnersBefore $n
Assert-Eq ($d.Delete.ToString() + '|' + $d.Reason) 'False|owned by Dell Core Services (kept: required by Dell Command | Update 5.5.0)' 'step 4b keeps Core Services folders for DCU 5.5+'
$excReason = 'Dell Core Services kept: required by Dell Command | Update 5.5.0'
$rowsExc = @(
    [pscustomobject]@{ Path = $cs5Dir + '\a.runtimeconfig.json'; Remains = $true; Exception = $true; Reason = $excReason },
    [pscustomobject]@{ Path = $dell + '\TechHub\Dell.TechHub.runtimeconfig.json'; Remains = $true; Exception = $true; Reason = $excReason },
    [pscustomobject]@{ Path = $dell + '\X\gone.runtimeconfig.json'; Remains = $false; Exception = $false; Reason = 'removed with X' }
)
$o = Get-Net8Outcome -Rows $rowsExc
Assert-Eq ($o.Remains.Count.ToString() + '|' + $o.Exceptions.Count + '|' + $o.Exceptions[0].Files.Count + '|' + $o.Exceptions[0].Reason) ('0|1|2|' + $excReason) 'exception files grouped, not REMAINS'
$final = Get-FinalExitCode -Failed $false -NeedsHuman ($o.Remains.Count -gt 0) -Reboot $false
Assert-Eq $final '0' 'exception only: exit 0'
Assert-Eq (Get-ResultLine -Final $final -ExceptionText 'Dell Core Services kept for Dell Command | Update 5.5.0') 'RESULT: done with known exception (Dell Core Services kept for Dell Command | Update 5.5.0); .NET 8 stays on this machine until Dell Command | Update drops it.' 'exception RESULT line'
$o = Get-Net8Outcome -Rows ($rowsExc + [pscustomobject]@{ Path = $dell + '\Odd\x.runtimeconfig.json'; Remains = $true; Exception = $false; Reason = 'no installed product owns it; delete it by hand' })
$final = Get-FinalExitCode -Failed $false -NeedsHuman ($o.Remains.Count -gt 0) -Reboot $false
Assert-Eq ($o.Remains.Count.ToString() + '|' + $final) '1|2' 'exception plus an unexpected leftover: exit 2'
Assert-Eq (Get-ResultLine -Final 2 -ExceptionText 'x') 'RESULT: something remains that needs a human (see HELD / REMAINS).' 'exit 2 RESULT unchanged'
Assert-Eq (Get-ResultLine -Final 0 -ExceptionText '') 'RESULT: Dell SupportAssist is gone and no Dell file needs .NET 8 (verified).' 'exit 0 RESULT without exception'

# Windows proof run (b774aa6): the SubAgent MSI removed its runtimeconfig but left
# an unowned exe, so step 4b only scanning current .NET 8 files skipped the folder
# the dry run had promised to delete.
$csdDir = $dell + '\Dell Connected Service Delivery\SubAgent'
$cands = @(Get-LeftoverCandidates -BeforePaths @(($csdDir + '\Dell.CSD.SubAgent.runtimeconfig.json'), ($dell + '\TechHub\Dell.TechHub.runtimeconfig.json')) -NowConfigs @([pscustomobject]@{ Path = $dell + '\techhub\Dell.TechHub.runtimeconfig.json' }, [pscustomobject]@{ Path = 'C:\Program Files (x86)\Dell\X\x.runtimeconfig.json' }) -Roots $roots)
Assert-Eq (($cands | ForEach-Object { $_.Folder + '@' + $_.Root }) -join ', ') ($dell + '\techhub@' + $dell + ', C:\Program Files (x86)\Dell\X@C:\Program Files (x86)\Dell, ' + $csdDir + '@' + $dell) 'step 4b also looks at folders that held a .NET 8 file before the uninstalls, once each'
Assert-Eq (@(Get-LeftoverCandidates -BeforePaths @('C:\Other\App\a.runtimeconfig.json') -NowConfigs @() -Roots $roots).Count) '0' 'folders outside Program Files\Dell are never candidates'

# --- Parse / AST checks --------------------------------------------------------
$tokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
Assert-Eq $parseErrors.Count 0 'script parses'
$defined = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name })
$called = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) |
    ForEach-Object { $_.GetCommandName() } | Where-Object { $_ -match '^[A-Za-z0-9]+-[A-Za-z0-9]+$' } | Sort-Object -Unique)
$windowsOnly = @('Get-CimInstance')
$unknownCmds = @($called | Where-Object { $defined -notcontains $_ -and $windowsOnly -notcontains $_ -and -not (Get-Command $_ -ErrorAction SilentlyContinue) })
Assert-Eq ($unknownCmds -join ',') '' 'every Verb-Noun command the script calls exists'
$unused = @($defined | Where-Object { $d = $_; @($called | Where-Object { $_ -eq $d }).Count -eq 0 })
Assert-Eq ($unused -join ',') '' 'every helper is used'
Assert-Eq (@($tokens | Where-Object { $_.Text -match [char]34 }).Count) 0 'no literal double quote in the script'
$params = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath + ':' + $_.StaticType.Name })
Assert-Eq ($params -join ',') 'IncludeOSRecoveryPlugin:SwitchParameter,DryRun:SwitchParameter' 'bare switches only'
# CSPC-043 (Windows PowerShell 5.1), `return @($out)` on a Generic.List[object] in Read-DellComponents:
#   [2026-12-29 11:51:56] [ERROR] Unhandled: Argument types do not match (line 568)
# pwsh 7 does not throw, so check the source instead of running it.
$genericTypes = @($ast.FindAll({ param($n)
            ($n -is [System.Management.Automation.Language.TypeExpressionAst] -or $n -is [System.Management.Automation.Language.TypeConstraintAst]) -and
            $n.TypeName.FullName -match '(?i)Collections\.Generic|^List\b|ArrayList'
        }, $true) | ForEach-Object { $_.Extent.Text })
$genericStrings = @($ast.FindAll({ param($n)
            ($n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) -and
            $n.Value -match '(?i)Collections\.Generic|^List\[|ArrayList'
        }, $true) | ForEach-Object { $_.Extent.Text })
Assert-Eq (($genericTypes + $genericStrings) -join ',') '' 'no generic List / ArrayList (New-Object or type literal)'
$toArray = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and ('' + $n.Member.Value) -in @('ToArray', 'Add') }, $true) | ForEach-Object { $_.Extent.Text })
Assert-Eq ($toArray -join ',') '' 'no .Add() / .ToArray() collection calls'
$readDell = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Read-DellComponents' }, $true)
$tryStmt = $readDell.Find({ param($n) $n -is [System.Management.Automation.Language.TryStatementAst] }, $true)
$outsideTry = @($readDell.Body.EndBlock.Statements | Where-Object { $_ -isnot [System.Management.Automation.Language.TryStatementAst] -and $_ -isnot [System.Management.Automation.Language.IfStatementAst] -and $_.Extent.Text -notmatch '^\$out = @\(\)$' } | ForEach-Object { $_.Extent.Text })
Assert-Eq ($outsideTry -join ' | ') '' 'Read-DellComponents: registry read and return are inside try/catch'
Assert-Eq (@($tryStmt.CatchClauses[0].Body.FindAll({ param($n) $n -is [System.Management.Automation.Language.ReturnStatementAst] }, $true)).Count -gt 0) 'True' 'Read-DellComponents: catch returns an empty result'

# CSMEPC-03: Update-CitrixWorkspace died on an uninstall key named
#   BeyondTrust Remote Support Jump Client [composecure.beyondtrustcloud.com-62729770]
# passed to Get-ItemProperty as a -Path wildcard. Keep every path here literal.
. (Join-Path $here 'LiteralPathAudit.ps1')
Assert-Eq ((Get-WildcardPathCalls -Ast $ast) -join ' | ') '' 'CSMEPC-03: every provider cmdlet on a derived path uses -LiteralPath'
$likeData = @($ast.FindAll({ param($n)
            $n -is [System.Management.Automation.Language.BinaryExpressionAst] -and ('' + $n.Operator) -match '(?i)like' -and
            $n.Right -isnot [System.Management.Automation.Language.StringConstantExpressionAst]
        }, $true) | ForEach-Object { $_.Extent.Text })
Assert-Eq ($likeData -join ' | ') '' '-like / -notlike patterns are only strings we wrote'
$bracketName = 'BeyondTrust Remote Support Jump Client [composecure.beyondtrustcloud.com-62729770]'
$bracketEntry = [pscustomobject]@{ DisplayName = $bracketName; Publisher = 'BeyondTrust Corporation'; DisplayVersion = '24.3.1'; KeyName = $bracketName; UninstallString = ''; QuietUninstallString = ''; InstallLocation = ''; SystemComponent = 0 }
Assert-Eq (@(Get-DellPlan -Entries @($bracketEntry) -Folders @() -Components @() -Roots @('C:\Program Files') -IncludeOSRecovery $false).Count) '0' 'CSMEPC-03: bracketed non-Dell entry is ignored, not an error'

$gateLine = @($tokens | Where-Object { $_.Text -eq 'DELL_SA_DOTSOURCE' -or $_.Text -match 'DELL_SA_DOTSOURCE' })[0].Extent.StartLineNumber
$firstRuntime = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in @('Write-Log', 'Read-ArpEntries') }, $true) | ForEach-Object { $_.Extent.StartLineNumber } | Sort-Object)[0]
Assert-Eq ($gateLine -lt $firstRuntime) 'True' 'test gate comes before any runtime call'

if ($failed -gt 0) { Write-Host "$failed test(s) failed"; exit 1 }
Write-Host 'All tests passed'
