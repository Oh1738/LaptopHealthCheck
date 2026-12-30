<#
.SYNOPSIS
    Tests for HealthCheck.ps1: thresholds, redaction, error handling and a read-only audit.
.DESCRIPTION
    Needs no extra modules. Makes no network calls: the API call is replaced by a fake.
    Run: powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Test-HealthCheck.ps1
#>
$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path -Path $PSScriptRoot -ChildPath 'HealthCheck.ps1'
. $scriptPath   # load the functions without running a health check

$script:passed = 0
$script:failed = 0

function Test-Condition {
    param([string]$Label, [bool]$Condition, [string]$Info = '')
    if ($Condition) { $script:passed++ }
    else {
        $script:failed++
        Write-Host "FAIL: $Label $Info" -ForegroundColor Red
    }
}

function Test-Value {
    param([string]$Label, $Expected, $Actual)
    Test-Condition -Label $Label -Condition ("$Expected" -ceq "$Actual") -Info "(expected '$Expected', got '$Actual')"
}

Write-Host 'Thresholds...' -ForegroundColor Cyan
function Get-DiskTestStatus($free) { (ConvertTo-DiskResult ([pscustomobject]@{ Drive = 'C:'; SizeGB = 100; FreeGB = $free })).Status }
Test-Value 'disk 15% free' 'OK' (Get-DiskTestStatus 15)
Test-Value 'disk 14.9% free' 'Warning' (Get-DiskTestStatus 14.9)
Test-Value 'disk 5% free' 'Warning' (Get-DiskTestStatus 5)
Test-Value 'disk 4.9% free' 'Critical' (Get-DiskTestStatus 4.9)
Test-Value 'disk size unknown' 'Skipped' (ConvertTo-DiskResult ([pscustomobject]@{ Drive = 'E:'; SizeGB = 0; FreeGB = 0 })).Status
Test-Value 'two drives give two results' 2 @(ConvertTo-DiskResult @(
        [pscustomobject]@{ Drive = 'C:'; SizeGB = 100; FreeGB = 50 }
        [pscustomobject]@{ Drive = 'D:'; SizeGB = 100; FreeGB = 1 })).Count

Test-Value 'uptime 7 days' 'OK' (ConvertTo-UptimeResult ([pscustomobject]@{ Days = 7 })).Status
Test-Value 'uptime 7.1 days' 'Warning' (ConvertTo-UptimeResult ([pscustomobject]@{ Days = 7.1 })).Status

function Get-MemoryTestStatus($used) { (ConvertTo-MemoryResult ([pscustomobject]@{ TotalGB = 100; FreeGB = 100 - $used; TopProcesses = @() })).Status }
Test-Value 'memory 85%' 'OK' (Get-MemoryTestStatus 85)
Test-Value 'memory 86%' 'Warning' (Get-MemoryTestStatus 86)
Test-Value 'memory 96%' 'Critical' (Get-MemoryTestStatus 96)

Test-Value 'cpu average 80' 'OK' (ConvertTo-CpuResult ([pscustomobject]@{ Samples = @(70, 90) })).Status
Test-Value 'cpu average 81' 'Warning' (ConvertTo-CpuResult ([pscustomobject]@{ Samples = @(81, 81) })).Status
Test-Value 'cpu average 96' 'Critical' (ConvertTo-CpuResult ([pscustomobject]@{ Samples = @(96) })).Status
Test-Value 'cpu without samples' 'Skipped' (ConvertTo-CpuResult ([pscustomobject]@{ Samples = @() })).Status

Test-Value 'adapter down' 'Critical' (ConvertTo-AdapterResult ([pscustomobject]@{ IsUp = $false })).Status
Test-Value 'self-assigned IP' 'Critical' (ConvertTo-IPResult ([pscustomobject]@{ IPv4 = @('169.254.10.1') })).Status
Test-Value 'normal IP' 'OK' (ConvertTo-IPResult ([pscustomobject]@{ IPv4 = @('10.0.0.5') })).Status
Test-Value 'no IP' 'Critical' (ConvertTo-IPResult ([pscustomobject]@{ IPv4 = @() })).Status
Test-Value 'no gateway' 'Critical' (ConvertTo-GatewayResult ([pscustomobject]@{ Gateway = $null; Replied = $false })).Status
Test-Value 'gateway ignores ping' 'Warning' (ConvertTo-GatewayResult ([pscustomobject]@{ Gateway = '10.0.0.1'; Replied = $false })).Status
Test-Value 'DNS dead' 'Critical' (ConvertTo-DnsResult ([pscustomobject]@{ Servers = @('10.0.0.1'); Working = $false; FallbackWorking = $false })).Status
Test-Value 'DNS partly' 'Warning' (ConvertTo-DnsResult ([pscustomobject]@{ Servers = @('10.0.0.1'); Working = $false; FallbackWorking = $true })).Status
Test-Value 'internet down' 'Critical' (ConvertTo-InternetResult ([pscustomobject]@{ Reachable = $false })).Status

function Get-UpdateTestStatus($titles, $days, $timedOut) {
    (ConvertTo-UpdateResult ([pscustomobject]@{ TimedOut = $timedOut; Titles = $titles; LastScanDaysAgo = $days })).Status
}
Test-Value 'no updates' 'OK' (Get-UpdateTestStatus @() 1 $false)
Test-Value 'updates pending' 'Warning' (Get-UpdateTestStatus @('KB1') 1 $false)
Test-Value 'stale scan' 'Warning' (Get-UpdateTestStatus @() 30 $false)
Test-Value 'update search timed out' 'Skipped' (Get-UpdateTestStatus @() $null $true)
Test-Value 'restart pending' 'Warning' (ConvertTo-RestartResult ([pscustomobject]@{ Reasons = @('Windows Update') })).Status
Test-Value 'no restart pending' 'OK' (ConvertTo-RestartResult ([pscustomobject]@{ Reasons = @() })).Status

function Get-DefenderTestStatus($on, $age, $others) {
    @(ConvertTo-DefenderResult ([pscustomobject]@{ DefenderOn = $on; SignatureAgeDays = $age; OtherAntivirus = $others })).Status -join ','
}
Test-Value 'Defender healthy' 'OK,OK' (Get-DefenderTestStatus $true 3 @())
Test-Value 'definitions 4 days' 'OK,Warning' (Get-DefenderTestStatus $true 4 @())
Test-Value 'definitions 8 days' 'OK,Critical' (Get-DefenderTestStatus $true 8 @())
Test-Value 'Defender off, nothing else' 'Critical,OK' (Get-DefenderTestStatus $false 0 @())
Test-Value 'Defender off, other antivirus' 'OK,Skipped' (Get-DefenderTestStatus $false 65535 @('Other AV'))

Test-Value 'firewall off' 'Critical' (ConvertTo-FirewallResult ([pscustomobject]@{ Profile = 'Public'; Enabled = $false })).Status
Test-Value 'firewall on' 'OK' (ConvertTo-FirewallResult ([pscustomobject]@{ Profile = 'Public'; Enabled = $true })).Status

function Get-BatteryTestStatus($charge, $onBattery, $health) {
    (ConvertTo-BatteryResult ([pscustomobject]@{ Present = $true; ChargePercent = $charge; OnBattery = $onBattery; HealthPercent = $health })).Status
}
Test-Value 'battery healthy' 'OK' (Get-BatteryTestStatus 80 $false 90)
Test-Value 'battery worn' 'Warning' (Get-BatteryTestStatus 80 $false 69)
Test-Value 'battery very worn' 'Critical' (Get-BatteryTestStatus 80 $false 49)
Test-Value 'battery nearly empty' 'Warning' (Get-BatteryTestStatus 10 $true 90)
Test-Value 'low charge but plugged in' 'OK' (Get-BatteryTestStatus 10 $false $null)
Test-Value 'no battery' 'Skipped' (ConvertTo-BatteryResult ([pscustomobject]@{ Present = $false })).Status

function Get-EventTestStatus($critical, $errorCount) {
    (ConvertTo-EventResult ([pscustomobject]@{ Critical = $critical; Error = $errorCount; Sources = @() })).Status
}
Test-Value '9 errors' 'OK' (Get-EventTestStatus 0 9)
Test-Value '10 errors' 'Warning' (Get-EventTestStatus 0 10)
Test-Value '1 critical event' 'Warning' (Get-EventTestStatus 1 0)
Test-Value '3 critical events' 'Critical' (Get-EventTestStatus 3 0)
Test-Value '50 errors' 'Critical' (Get-EventTestStatus 0 50)

Write-Host 'Redaction...' -ForegroundColor Cyan
$hebrewName = -join [char[]](0x05D3, 0x05E0, 0x05D4)   # written as codes so this file stays plain ASCII
$identity = [pscustomobject]@{
    ComputerNames = @('SAM-LAPTOP')
    UserNames     = @('sam', $hebrewName)
    Domains       = @('CORP', 'SAM-LAPTOP')
    NetworkNames  = @("Sam's Phone", 'Network 2')
    SerialNumbers = @('PF3ABC12', 'Default string', '')
}
$list = @(Get-RedactionList -Identity $identity)
$dirty = "Host SAM-LAPTOP, user sam and $hebrewName at CORP on Sam's Phone, serial PF3ABC12. " +
    'IP 192.168.1.44, IPv6 fe80::1c2d:3e4f:5a6b:7c8d%12 and 2001:db8::1. ' +
    'MAC 00-1A-2B-3C-4D-5E / 00:1a:2b:3c:4d:5f. Path C:\Users\bob\AppData. SID S-1-5-21-1111111111-222-333-1001. Mail a.b@example.com'
$clean = Protect-Text -Text $dirty -RedactionList $list
foreach ($secret in 'SAM-LAPTOP', $hebrewName, 'CORP', "Sam's Phone", 'PF3ABC12', '192.168.1.44', 'fe80::', '2001:db8', '00-1A-2B', '00:1a:2b', '\bob\', 'S-1-5-21', 'example.com') {
    Test-Condition "removes $secret" (-not $clean.Contains($secret)) "-> $clean"
}
Test-Condition 'removes user name' ($clean -notmatch '\bsam\b') "-> $clean"
Test-Condition 'computer name is tagged as computer' ($clean.Contains('Host [COMPUTER],')) "-> $clean"
foreach ($tag in '[COMPUTER]', '[USER]', '[DOMAIN]', '[WIFI]', '[SERIAL]', '[IP]', '[MAC]') {
    Test-Condition "uses tag $tag" ($clean.Contains($tag)) "-> $clean"
}
$harmless = 'CPU samples at 12:34:56 on build 10.0.26100, 99% used, Network adapter, Default string, drive C: and D:'
Test-Value 'leaves harmless text alone' $harmless (Protect-Text -Text $harmless -RedactionList $list)

$longResult = New-CheckResult -Name 'Test' -Status 'OK' -Value 'x' -Details (('a' * 295) + ' 192.168.100.200 end')
Test-Condition 'redacts before shortening' ((ConvertTo-AIText -Results $longResult -RedactionList $list) -notmatch '192\.16')

Write-Host 'Demo data...' -ForegroundColor Cyan
$demoData = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'demo_data.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$demoResults = @(Get-SortedResult -Results @(Get-HealthResult -DemoData $demoData))
Test-Condition 'demo shows critical problems' (@($demoResults | Where-Object Status -eq 'Critical').Count -ge 2)
Test-Condition 'demo shows warnings' (@($demoResults | Where-Object Status -eq 'Warning').Count -ge 3)
Test-Condition 'no demo check failed' (@($demoResults | Where-Object Value -eq 'Check failed').Count -eq 0)
Test-Value 'worst problem listed first' 'Critical' $demoResults[0].Status
$demoText = ConvertTo-AIText -Results $demoResults -RedactionList @(Get-RedactionList -Identity $demoData.Identity)
$demoBody = New-AIRequestBody -DataText $demoText
foreach ($secret in 'DEMO-LAPTOP-07', 'dana.demo', 'CONTOSO', 'Contoso-Guest-WiFi', 'DEMOSN4821X', '192.168.50') {
    Test-Condition "request body has no $secret" (-not $demoBody.Contains($secret))
}
Test-Value 'request uses the model set at the top' $Model ($demoBody | ConvertFrom-Json).model

Write-Host 'Errors and safety nets...' -ForegroundColor Cyan
$failedCheck = Invoke-SafeCheck -Name 'Boom' -Action { throw 'something broke' }
Test-Value 'a failing check is skipped' 'Skipped' $failedCheck.Status
Test-Value 'a failing check says so' 'Check failed' $failedCheck.Value
$denied = Invoke-SafeCheck -Name 'Locked' -Action { throw (New-Object System.UnauthorizedAccessException) }
Test-Value 'access denied is explained' 'Skipped (needs admin)' $denied.Value
Test-Value 'a soft error is caught too' 'Check failed' (Invoke-SafeCheck -Name 'Soft' -Action { Write-Error 'soft' }).Value

# Fake searches, so the tests never touch Windows Update. A stuck one must end itself, not hang.
$normalLimit = $Thresholds.UpdateSearchTimeoutSeconds
$Thresholds.UpdateSearchTimeoutSeconds = 2
$stuck = Start-UpdateSearch -Search { [System.Threading.Thread]::Sleep(30000) }
Test-Value 'a stuck update search gives up' $true (Get-UpdateData -Job $stuck).TimedOut
$Thresholds.UpdateSearchTimeoutSeconds = $normalLimit
$quick = Start-UpdateSearch -Search { [pscustomobject]@{ Titles = @('KB1'); LastScan = $null } }
Test-Value 'a finished update search is read' 'KB1' (Get-UpdateData -Job $quick).Titles[0]

Test-Value '.env quoted key' 'abc-123' (ConvertFrom-EnvText -Lines '# comment', 'ANTHROPIC_API_KEY="abc-123"')
Test-Value '.env empty key' '' (ConvertFrom-EnvText -Lines 'ANTHROPIC_API_KEY=')

$accented = "caf$([char]0x00E9) $([char]0x2014) done"
$misread = [System.Text.Encoding]::GetEncoding(28591).GetString([System.Text.Encoding]::UTF8.GetBytes($accented))
Test-Value 'repairs misread UTF-8' $accented (ConvertTo-Utf8Text -Text $misread)
Test-Value 'keeps correct text' $accented (ConvertTo-Utf8Text -Text $accented)
Test-Value 'keeps a lone accent' "caf$([char]0x00E9)" (ConvertTo-Utf8Text -Text "caf$([char]0x00E9)")

$evil = New-CheckResult -Name '<b>n</b>' -Status 'OK' -Value '<script>alert(1)</script>' -Details '"q" & more'
$summary = [pscustomobject]@{ UserSummary = '<img src=x>'; ITSummary = 'it'; NextSteps = @('<a>', 'b', 'c') }
$html = New-HtmlReport -Results $evil -Summary $summary -ComputerName '<pc>' -IsDemo
Test-Condition 'HTML escapes values' (-not ($html -match '<script>|<img|<pc>|<b>n</b>|<a>'))
Test-Condition 'HTML labels the AI section' ($html.Contains('AI-generated, please verify'))
Test-Condition 'HTML labels demo reports' ($html.Contains('DEMO - this is fake data'))

Write-Host 'AI path with a fake API (nothing is sent)...' -ForegroundColor Cyan
# These functions replace the real commands for the rest of this test run.
$script:confirmAnswer = $false
$script:apiCalls = 0
$script:apiMode = 'good'
function Confirm-AISend { $script:confirmAnswer }
function Invoke-RestMethod {
    param($Method, $Uri, $Headers, $Body, $ContentType, $TimeoutSec)
    $script:apiCalls++
    if ($script:apiMode -eq 'offline') { throw (New-Object System.Net.WebException 'The remote name could not be resolved') }
    if ($script:apiMode -eq 'refusal') { return [pscustomobject]@{ stop_reason = 'refusal'; content = @() } }
    $json = '{"user_summary":"' + $misread + '","it_summary":"ok","next_steps":["1","2","3","4"]}'
    [pscustomobject]@{
        stop_reason = 'end_turn'
        content     = @([pscustomobject]@{ type = 'thinking'; thinking = '' }, [pscustomobject]@{ type = 'text'; text = $json })
    }
}

$savedKey = $env:ANTHROPIC_API_KEY
try {
    $env:ANTHROPIC_API_KEY = 'test-key-SHOULD-NEVER-PRINT'

    $screen = & { $script:aiResult = Get-AISummary -Results $demoResults -Identity $demoData.Identity } *>&1 | Out-String
    Test-Value 'answering No sends nothing' 0 $script:apiCalls
    Test-Condition 'preview shows the request' ($screen.Contains('Exactly what will be sent'))
    Test-Condition 'preview never shows the key' (-not $screen.Contains('SHOULD-NEVER-PRINT'))

    $script:confirmAnswer = $true
    $good = Get-AISummary -Results $demoResults -Identity $demoData.Identity 6>$null
    Test-Value 'answering Yes calls once' 1 $script:apiCalls
    Test-Value 'reads the text block and repairs UTF-8' $accented $good.Summary.UserSummary
    Test-Value 'keeps three next steps' 3 $good.Summary.NextSteps.Count

    $script:apiMode = 'offline'
    $offline = Get-AISummary -Results $demoResults -Identity $demoData.Identity 6>$null
    Test-Condition 'offline gives a short message' ($offline.Note -like 'Could not reach the Claude API*') "-> $($offline.Note)"

    $script:apiMode = 'refusal'
    $refused = Get-AISummary -Results $demoResults -Identity $demoData.Identity 6>$null
    Test-Condition 'refusal gives a short message' ($refused.Note -like '*stop reason: refusal*') "-> $($refused.Note)"
}
finally { $env:ANTHROPIC_API_KEY = $savedKey }

Write-Host 'Read-only audit of HealthCheck.ps1...' -ForegroundColor Cyan
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
Test-Value 'script parses without errors' 0 $parseErrors.Count

$ownFunctions = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name })
# Every outside command the script may use. A new one fails this test until someone reviews it.
$allowed = @(
    'ConvertFrom-Json', 'ConvertTo-Json', 'ForEach-Object', 'Get-CimInstance', 'Get-Content', 'Get-Date',
    'Get-MpComputerStatus', 'Get-NetAdapter', 'Get-NetConnectionProfile', 'Get-NetFirewallProfile', 'Get-Process',
    'Get-WinEvent', 'Group-Object', 'Invoke-RestMethod', 'Invoke-WebRequest', 'Join-Path', 'Measure-Object',
    'New-Item', 'New-Object', 'Read-Host', 'Receive-Job', 'Resolve-DnsName', 'Select-Object', 'Sort-Object',
    'Split-Path', 'Start-Job', 'Start-Sleep', 'Test-Path', 'Wait-Job', 'Where-Object', 'Write-Host', 'Write-Verbose'
)
$commands = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
$unknown = @($commands | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ -and $ownFunctions -notcontains $_ -and $allowed -notcontains $_ } | Sort-Object -Unique)
Test-Condition 'only reviewed commands are used' ($unknown.Count -eq 0) "-> $($unknown -join ', ')"

$dynamic = @($commands | Where-Object { -not $_.GetCommandName() } | ForEach-Object { $_.Extent.Text } | Sort-Object)
Test-Value 'only the known indirect calls' '& $Action|& $item.Collect|& $item.Judge $data' ($dynamic -join '|')

$methods = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true))
$forbidden = 'Delete|Kill|Stop|BeginStop|SetValue|DeleteValue|CreateSubKey|DeleteSubKey|DeleteSubKeyTree|Put|Install|Download|Uninstall|Move|Copy|Terminate|Shutdown|Reboot|SetEnvironmentVariable|AppendAllText|WriteAllBytes|WriteAllLines'
$badMethods = @($methods | Where-Object { "$($_.Member)" -match "^($forbidden)$" } | ForEach-Object { $_.Extent.Text })
Test-Condition 'no methods that change things' ($badMethods.Count -eq 0) "-> $($badMethods -join ', ')"
Test-Value 'writes a file in exactly one place' 1 @($methods | Where-Object { "$($_.Member)" -eq 'WriteAllText' }).Count
Test-Value 'creates a folder in exactly one place' 1 @($commands | Where-Object { $_.GetCommandName() -eq 'New-Item' }).Count

$comObjects = @($commands | Where-Object { $_.Extent.Text -match '-ComObject' } | ForEach-Object { $_.CommandElements[-1].Extent.Text } | Sort-Object)
Test-Value 'only read-only COM objects' 'Microsoft.Update.AutoUpdate|Microsoft.Update.Session' ($comObjects -join '|')

$redirects = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FileRedirectionAst] }, $true))
Test-Value 'no output redirected into files' 0 $redirects.Count

Write-Host ''
$color = if ($script:failed) { 'Red' } else { 'Green' }
Write-Host "$($script:passed) passed, $($script:failed) failed" -ForegroundColor $color
if ($script:failed) { exit 1 }
