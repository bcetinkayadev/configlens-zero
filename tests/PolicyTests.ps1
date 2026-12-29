# Windows PowerShell 5.1, after building from source. No system scan or elevation.
param([string] $AssemblyPath = "$PSScriptRoot\..\src\bin\Release\BTester.exe")
$ErrorActionPreference = 'Stop'
$assembly = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes((Resolve-Path $AssemblyPath).Path))
$engine = $assembly.GetType('BTester.Engine', $true)
$flags = [Reflection.BindingFlags]'Instance,NonPublic'
$static = [Reflection.BindingFlags]'Static,NonPublic'
$instance = $engine.GetConstructors()[0].Invoke([object[]]@( $null ))
$results = $engine.GetField('results', $flags).GetValue($instance)
function Test-Condition([bool] $Valid, [string] $Name) {
    if (-not $Valid) { throw "Failed $Name" }
    "OK $Name"
}
$ids = $engine.GetField('Ids',$static).GetValue($null)
Test-Condition ($ids.Count -eq 80) "catalog"
$policy = @'
SeManageVolumePrivilege = Users
SeSystemtimePrivilege = ExampleRole
SeDenyRemoteInteractiveLogonRight = Everyone
LockoutBadCount = 0
MinimumPasswordLength = 14
ClearTextPassword = 0
PasswordComplexity = 1
'@
[void]$engine.GetMethod('ReadPolicy',$flags).Invoke($instance, @($policy))
Test-Condition ($results['volume'].level -eq 'high') 'broad group'
Test-Condition ($results['time'].level -eq 'review') 'extra role'
Test-Condition ($results['rdeny'].level -eq 'info') 'deny right'
Test-Condition ($results['lock'].level -eq 'review') 'lockout disabled'
Test-Condition ($results['clear'].level -eq 'pass') 'cleartext disabled'
Test-Condition ($results['complex'].level -eq 'pass') 'complexity enabled'
Test-Condition (-not $results.ContainsKey('rlogon')) 'missing key stays absent'
$gpo = $engine.GetMethod('ReadGpo',$flags)
[void]$gpo.Invoke($instance,@('AD (8), SYSVOL (8) Error Code: 0x00000000'))
Test-Condition ($results['gpover'].level -eq 'info' -and $results['gpoerr'].level -eq 'info') 'matched versions'
[void]$gpo.Invoke($instance,@('AD (7), SYSVOL (8) Hata Kodu: 0x80070005'))
Test-Condition ($results['gpover'].level -eq 'review' -and $results['gpoerr'].level -eq 'review') 'different versions and error'
$rows = [Array]::CreateInstance($assembly.GetType('BTester.Finding'),1)
$rows[0] = $results['volume']
$rows[0].detail = '</script><script>untrusted</script>'
$summary = $engine.GetMethod('Summary',$static).Invoke($null,(,$rows))
$html = $engine.GetMethod('ToHtml',$static).Invoke($null,(,$rows))
Test-Condition ($summary -notmatch 'detail|untrusted' -and ($summary | ConvertFrom-Json).format -eq 'btester/1') 'minimal summary'
Test-Condition ($html -notmatch '<script>untrusted|/\*(CATALOG|LOGIC|DATA|STYLE)\*/' -and $html.Contains('window.auditRows=')) 'HTML escaping and embedded assets'
