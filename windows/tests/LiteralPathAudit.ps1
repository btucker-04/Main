# Dot-sourced by the *.Tests.ps1 files. Finds provider cmdlets whose -Path
# (named or positional) is built from data rather than a string we wrote.
# -Path treats [ ] * ? as wildcards; CSMEPC-03 died on an uninstall key named
#   BeyondTrust Remote Support Jump Client [composecure.beyondtrustcloud.com-62729770]
# with: Cannot retrieve the dynamic parameters for the cmdlet. The specified
# wildcard character pattern is not valid.
$script:ProviderPathCmdlets = @(
    'Get-ItemProperty', 'Set-ItemProperty', 'Remove-ItemProperty', 'Get-ChildItem', 'Get-Item',
    'Test-Path', 'Remove-Item', 'Rename-Item', 'Copy-Item', 'Move-Item', 'Clear-Item', 'Invoke-Item',
    'Get-Content', 'Set-Content', 'Add-Content', 'Get-Acl', 'Set-Acl', 'Resolve-Path', 'Get-FileHash'
)

function Test-ConstantPathAst {
    param($Ast)
    if ($Ast -is [System.Management.Automation.Language.StringConstantExpressionAst]) { return $true }
    if ($Ast -is [System.Management.Automation.Language.ArrayLiteralAst]) {
        return (@($Ast.Elements | Where-Object { -not (Test-ConstantPathAst $_) }).Count -eq 0)
    }
    return $false
}

function Get-WildcardPathCalls {
    # Returns 'line N: <command>' for each provider cmdlet whose -Path is not a
    # constant. AllowedVariables names variables that hold only patterns we
    # wrote (e.g. 'Uninstall\*'); their data side is never a pattern.
    param($Ast, [string[]]$AllowedVariables = @())
    $calls = $Ast.FindAll({ param($n)
            $n -is [System.Management.Automation.Language.CommandAst] -and $script:ProviderPathCmdlets -contains $n.GetCommandName()
        }, $true)
    foreach ($c in $calls) {
        $bound = [System.Management.Automation.Language.StaticParameterBinder]::BindCommand($c, $true)
        if (-not $bound.BoundParameters.ContainsKey('Path')) { continue }
        $v = $bound.BoundParameters['Path'].Value
        if (Test-ConstantPathAst $v) { continue }
        if ($v -is [System.Management.Automation.Language.VariableExpressionAst] -and $AllowedVariables -contains $v.VariablePath.UserPath) { continue }
        'line ' + $c.Extent.StartLineNumber + ': ' + $c.Extent.Text
    }
}
