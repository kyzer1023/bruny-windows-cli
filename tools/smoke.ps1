#Requires -Version 5.1
<#
.SYNOPSIS
Runs the Windows smoke checks against Bruny with the key in BRUNY_API_KEY.
.DESCRIPTION
Creates a disposable machine and, when requested, a snapshot and two forks.
The run records their names and checks that cleanup removed them.
#>
[CmdletBinding()]
param(
    [string]$BrunyExe = 'bruny',
    [ValidatePattern('^[a-z0-9][a-z0-9-]*$')]
    [string]$Region = 'kul1',
    [ValidatePattern('^[a-z0-9][a-z0-9-]*$')]
    [string]$Plan = 'tiny-2g',
    [switch]$IncludeSnapshots,
    [switch]$SkipSSH,
    [switch]$SkipConPTY,
    [string]$BaseUrl
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:NO_COLOR -and $PSVersionTable.PSVersion -ge [version]'7.4') {
    $PSStyle.OutputRendering = 'PlainText'
}

function Invoke-SmokeProcess {
    param(
        [string]$FilePath,
        [string]$Arguments,
        [string]$Label,
        [int]$TimeoutSeconds = 60,
        [string]$InputText,
        [hashtable]$Environment = @{}
    )

    $start = [Diagnostics.ProcessStartInfo]::new($FilePath, $Arguments)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.WorkingDirectory = $workDir
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = [Text.Encoding]::UTF8
    $start.StandardErrorEncoding = [Text.Encoding]::UTF8
    $utf8 = [Text.UTF8Encoding]::new($false)
    $inputEncoding = $null
    if ($start.PSObject.Properties['StandardInputEncoding']) {
        $start.StandardInputEncoding = $utf8
    } elseif ([Console]::InputEncoding.GetPreamble().Length) {
        # .NET Framework initializes the stdin writer from the console encoding.
        $inputEncoding = [Console]::InputEncoding
    }
    foreach ($key in $Environment.Keys) {
        $start.EnvironmentVariables[$key] = $Environment[$key]
    }

    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $start
    try {
        try {
            if ($inputEncoding) { [Console]::InputEncoding = $utf8 }
            if (-not $process.Start()) { throw "Could not start $Label." }
        } finally {
            if ($inputEncoding) { [Console]::InputEncoding = $inputEncoding }
        }
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if ($InputText) {
            $inputBytes = $utf8.GetBytes($InputText)
            $write = $process.StandardInput.BaseStream.WriteAsync($inputBytes, 0, $inputBytes.Length)
            if (-not $write.Wait($TimeoutSeconds * 1000)) { throw "Writing stdin for $Label timed out." }
        }
        $process.StandardInput.Close()
        if (-not $process.WaitForExit($TimeoutSeconds * 1000) -or
            -not [Threading.Tasks.Task]::WaitAll(@($stdout, $stderr), 5000)) {
            throw "$Label timed out after $TimeoutSeconds seconds."
        }
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            Stdout = $stdout.GetAwaiter().GetResult()
            Stderr = $stderr.GetAwaiter().GetResult()
        }
    } finally {
        try {
            # cmd.exe can own a Bruny child when testing stdin redirection.
            if ($process.Id -and -not $process.HasExited) {
                & $taskkill /PID $process.Id /T /F 2>&1 | Out-Null
            }
        } catch {
            # Preserve the original error when start failed or the child exited.
        } finally {
            $process.Dispose()
        }
    }
}

function Invoke-SmokeBruny {
    param(
        [string]$Label,
        [string[]]$Argv,
        [int]$ExpectedExit = 0,
        [int]$TimeoutSeconds = 60
    )

    # ProcessStartInfo.Arguments takes a Windows command line on .NET Framework.
    $quoted = foreach ($arg in $Argv) {
        '"' + ($arg -creplace '(\\*)"', '$1$1\"' -creplace '(\\+)$', '$1$1') + '"'
    }
    $result = Invoke-SmokeProcess -FilePath $BrunyExe -Arguments ($quoted -join ' ') -Label $Label -TimeoutSeconds $TimeoutSeconds
    if ($result.ExitCode -ne $ExpectedExit) {
        $message = "$Label exited $($result.ExitCode), expected $ExpectedExit."
        # Hosting diagnostics can contain a protected link's token.
        if ($Argv[0] -cne 'host' -and $result.Stderr) {
            $detail = Protect-SmokeDiagnostic $result.Stderr
            if ($detail) { $message += " $detail" }
        }
        throw $message
    }
    return $result
}

function Protect-SmokeDiagnostic {
    param([string]$Message)

    foreach ($secret in @($env:BRUNY_API_KEY, $env:ATTABOX_API_KEY)) {
        if ($secret) { $Message = $Message.Replace($secret, '[redacted]') }
    }
    $Message = ($Message -replace 'https?://[^\s]+', '[url]' -replace '[\p{Cc}\p{Cf}]+', ' ').Trim()
    if ($Message.Length -gt 400) { return $Message.Substring(0, 400) + '...' }
    return $Message
}

function Read-SmokeJson {
    param([string]$Json, [string]$Label, [switch]$Array)

    $prefix = '{'
    if ($Array) { $prefix = '[' }
    if (-not $Json.TrimStart().StartsWith($prefix, [StringComparison]::Ordinal)) {
        throw "$Label returned an unexpected JSON shape."
    }
    $parseOptions = @{ InputObject = $Json }
    # Windows PowerShell already returns the top-level array as one object.
    if ($Array -and $PSVersionTable.PSVersion.Major -ge 7) { $parseOptions.NoEnumerate = $true }
    try {
        $parsed = ConvertFrom-Json @parseOptions
    } catch {
        throw "$Label returned invalid JSON."
    }
    if ($Array) {
        if ($parsed -isnot [array]) { throw "$Label returned an unexpected JSON shape." }
        foreach ($item in $parsed) {
            if ($item -isnot [pscustomobject]) { throw "$Label returned an invalid list item." }
        }
        return ,$parsed
    }
    return $parsed
}

function Get-SmokeMachines {
    $list = Invoke-SmokeBruny 'list --json' @('list', '--json')
    return ,(Read-SmokeJson $list.Stdout 'list --json' -Array)
}

function Get-SmokeSnapshots {
    $list = Invoke-SmokeBruny 'snapshot list --all --json' @('snapshot', 'list', '--all', '--json')
    return ,(Read-SmokeJson $list.Stdout 'snapshot list --all --json' -Array)
}

function Get-SmokeLinks {
    $list = Invoke-SmokeBruny 'host list --json' @('host', 'list', $name, '--json')
    $links = Read-SmokeJson $list.Stdout 'host list --json' -Array
    foreach ($link in $links) {
        if ([string]::IsNullOrWhiteSpace($link.id) -or [string]::IsNullOrWhiteSpace($link.vm_id) -or
            $link.port -le 0 -or $link.port -gt 65535) {
            throw 'host list --json returned an incomplete link.'
        }
    }
    return ,$links
}

function Get-SmokeResource {
    param([AllowEmptyCollection()][object[]]$Items, [string]$ResourceName, [string]$ResourceId)

    foreach ($item in $Items) {
        if ($item.name -isnot [string] -or [string]::IsNullOrWhiteSpace($item.name) -or
            $item.id -isnot [string] -or [string]::IsNullOrWhiteSpace($item.id)) {
            throw "The list used to verify $ResourceName contains a resource without a name or ID."
        }
    }
    $matches = @($Items | Where-Object { $_.name -ceq $ResourceName })
    if ($matches.Count -gt 1) { throw "Multiple resources are named $ResourceName." }
    if ($matches.Count -eq 0) {
        if ($ResourceId -and @($Items | Where-Object { $_.id -ceq $ResourceId }).Count) {
            throw "The resource $ResourceName was renamed during the run."
        }
        return
    }
    if ($ResourceId -and $matches[0].id -cne $ResourceId) {
        throw "Could not confirm the identity of $ResourceName."
    }
    return $matches[0]
}

function Assert-SmokeState {
    param([string]$State)

    $machine = Get-SmokeResource (Get-SmokeMachines) $name $machineId
    if (-not $machine -or $machine.status -cne $State -or $machine.desired_state -cne $State) {
        throw "Machine $name did not reach $State."
    }
    return $machine
}

function Remove-SmokeMachine {
    param([string]$MachineName, [string]$Id)

    # An interrupted create or fork may have reached the API before it appeared in list.
    foreach ($delay in @(0, 1, 2, 4, 8)) {
        if ($delay) { Start-Sleep -Seconds $delay }
        $machines = Get-SmokeMachines
        $machine = Get-SmokeResource $machines $MachineName $Id
        if ($machine) { break }
        if ($Id) { return }
    }
    if (-not $machine) { throw 'Discovery did not find a matching machine after five attempts.' }
    if (@($machines | Where-Object { $_.name -ceq $machine.id -and $_.id -cne $machine.id }).Count) {
        throw "The ID of $MachineName also names another machine."
    }
    $null = Invoke-SmokeBruny "delete $MachineName" @('delete', $machine.id, '--yes') -TimeoutSeconds 660
    if (Get-SmokeResource (Get-SmokeMachines) $MachineName $machine.id) {
        throw "Machine $MachineName is still present after deletion."
    }
}

function Remove-SmokeSnapshot {
    $snapshot = Get-SmokeResource (Get-SmokeSnapshots) $snapshotName $snapshotId
    if (-not $snapshot) { return }
    if ($snapshot.source_vm_id -cne $machineId -or $snapshot.visibility -cne 'private') {
        throw "Could not confirm ownership of snapshot $snapshotName."
    }
    $null = Invoke-SmokeBruny "delete snapshot $snapshotName" @('snapshot', 'delete', $snapshot.id, '--yes')
    if (Get-SmokeResource (Get-SmokeSnapshots) $snapshotName $snapshot.id) {
        throw "Snapshot $snapshotName is still present after deletion."
    }
}

function Remove-SmokeLink {
    $machine = Get-SmokeResource (Get-SmokeMachines) $name $machineId
    if (-not $machine) { return }
    $links = @((Get-SmokeLinks) | Where-Object { $_.vm_id -ceq $machineId -and $_.port -eq 8000 })
    if ($links.Count -eq 0) { return }
    if ($links.Count -ne 1 -or ($linkId -and $links[0].id -cne $linkId)) {
        throw "Could not confirm the hosted link for $name."
    }
    $null = Invoke-SmokeBruny 'host rm' @('host', 'rm', $name, '8000')
    if (@((Get-SmokeLinks) | Where-Object { $_.vm_id -ceq $machineId -and $_.port -eq 8000 }).Count) {
        throw "The hosted link for $name is still present after removal."
    }
}

function Test-SmokeExec {
    $result = Invoke-SmokeBruny 'exec uname' @('exec', $name, '--', 'uname -a')
    if ($result.Stdout -cnotmatch '^Linux\b') { throw 'exec uname did not report Linux.' }
    $null = Invoke-SmokeBruny 'exec exit 7' @('exec', $name, '--', 'exit 7') -ExpectedExit 7
    $streams = "printf '%s\n' bruny-smoke-stdout; printf '%s\n' bruny-smoke-stderr >&2"
    $result = Invoke-SmokeBruny 'exec stream separation' @('exec', $name, '--', $streams)
    if ($result.Stdout.Trim() -cne 'bruny-smoke-stdout' -or $result.Stderr.Trim() -cne 'bruny-smoke-stderr') {
        throw 'exec did not separate stdout from stderr.'
    }

    $fixture = Join-Path $workDir 'fixture.bin'
    $bytes = [byte[]]::new(128KB)
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    [IO.File]::WriteAllBytes($fixture, $bytes)
    $expected = Get-SmokeWindowsFileHash $fixture
    $cmdArgs = '/d /v:off /s /c ""%BRUNY_SMOKE_EXE%" exec ' + $name + ' -- sha256sum < "%BRUNY_SMOKE_FIXTURE%""'
    $result = Invoke-SmokeProcess -FilePath $cmdExe -Arguments $cmdArgs -Label 'cmd binary stdin' -Environment @{
        BRUNY_SMOKE_EXE = $BrunyExe
        BRUNY_SMOKE_FIXTURE = $fixture
    }
    if ($result.ExitCode -ne 0) { throw "cmd binary stdin exited $($result.ExitCode)." }
    if ($result.Stdout -cnotmatch ('^' + $expected + '\s+\*?-\s*$')) {
        throw 'cmd binary stdin did not produce the local SHA-256.'
    }

    # A three-byte UTF-8 character reaches the wire limit within Windows' argv limit.
    $prefix = "printf '%s\n' bruny-smoke-large # "
    $padding = [string][char]0x754C
    $result = Invoke-SmokeBruny 'exec long command' @('exec', $name, '--', ($prefix + $padding * 21800))
    if ($result.Stdout.Trim() -cne 'bruny-smoke-large') { throw 'The long exec command did not run.' }
    $result = Invoke-SmokeBruny 'exec command over 64 KiB' @('exec', $name, '--', ($prefix + $padding * 22000)) -ExpectedExit 1
    if ($result.Stderr -cnotmatch 'over the 64 KiB limit') { throw 'exec did not report the 64 KiB command limit.' }

    $script = '# ' + ('x' * 70KB) + [char]10 + 'echo bruny-smoke-script-tail' + [char]10
    $result = Invoke-SmokeProcess -FilePath $BrunyExe -Arguments "exec $name -- sh" -Label 'exec script from stdin' -InputText $script
    if ($result.ExitCode -ne 0 -or $result.Stdout.Trim() -cne 'bruny-smoke-script-tail') {
        throw 'exec did not run the script larger than 64 KiB from stdin.'
    }
}

function Invoke-SmokeHostRequest {
    param([Uri]$Uri, [string]$Arguments)

    # Link URLs travel through stdin, outside the process arguments and diagnostics.
    $curlConfig = 'url = "' + $Uri.AbsoluteUri.Replace('\', '\\').Replace('"', '\"') + '"' + [char]10
    $curlArgs = '--disable --globoff --silent --max-time 5 --config - ' + $Arguments
    if ($Uri.IsLoopback) { $curlArgs += ' --noproxy "*"' }
    return (Invoke-SmokeProcess -FilePath $curlExe -Arguments $curlArgs -Label 'curl hosted link' -InputText $curlConfig -Environment @{
        BRUNY_API_KEY = ''
        ATTABOX_API_KEY = ''
    })
}

function Remove-SmokeLinkToken {
    param([string]$Query)

    $fields = $Query -split '&'
    return (($fields | Where-Object {
        [Uri]::UnescapeDataString(($_ -split '=', 2)[0]) -ne '_token'
    }) -join '&')
}

function Test-SmokeAnonymousHost {
    param([Uri]$LinkUri)

    $originalQuery = $LinkUri.GetComponents([UriComponents]::Query, [UriFormat]::UriEscaped)
    $query = Remove-SmokeLinkToken $originalQuery
    if ($query -ceq $originalQuery) { throw 'The protected hosted link has no token parameter.' }
    $address = $LinkUri.GetLeftPart([UriPartial]::Path)
    if ($query) { $address += '?' + $query }
    $uri = [Uri]$address
    for ($hop = 0; $hop -le 5; $hop++) {
        # Each request starts with an empty cookie and credential state.
        $result = Invoke-SmokeHostRequest $uri '--write-out "\n%{http_code}\n%{redirect_url}"'
        $metadata = [regex]::Match($result.Stdout, '\n([2-5][0-9]{2})\n([^\r\n]*)\z')
        if ($result.ExitCode -ne 0 -or -not $metadata.Success) {
            throw 'The anonymous hosted link request did not complete with an HTTP response.'
        }
        if ($result.Stdout.Substring(0, $metadata.Index).Trim() -ceq 'bruny-smoke-host') {
            throw 'The hosted link returned the smoke fixture without its token.'
        }
        $status = [int]$metadata.Groups[1].Value
        if ($status -lt 300 -or $status -ge 400) { return }
        $redirect = $metadata.Groups[2].Value
        if (-not $redirect -and $status -notin @(301, 302, 303, 307, 308)) { return }
        if ($hop -eq 5) { throw 'The anonymous hosted link exceeded five redirects.' }
        if (-not [Uri]::TryCreate($redirect, [UriKind]::Absolute, [ref]$uri) -or
            $uri.GetLeftPart([UriPartial]::Authority).Contains('@') -or $uri.IsLoopback -ne $LinkUri.IsLoopback -or
            ($uri.Scheme -ne 'https' -and ($uri.Scheme -ne 'http' -or -not $uri.IsLoopback))) {
            throw 'The anonymous hosted link returned an invalid redirect.'
        }
        $query = $uri.GetComponents([UriComponents]::Query, [UriFormat]::UriEscaped)
        if ($query -cne (Remove-SmokeLinkToken $query)) {
            throw 'The anonymous hosted link redirected to a tokenized address.'
        }
    }
}

function Test-SmokeHost {
    param([string]$LinkUrl)

    $uri = $null
    if (-not [Uri]::TryCreate($LinkUrl, [UriKind]::Absolute, [ref]$uri) -or
        ($uri.Scheme -ne 'https' -and ($uri.Scheme -ne 'http' -or -not $uri.IsLoopback)) -or
        $uri.GetLeftPart([UriPartial]::Authority).Contains('@')) {
        throw 'host returned an invalid link address.'
    }
    if ($origin.IsLoopback -and -not $uri.IsLoopback) {
        throw 'A loopback Bruny endpoint returned a non-loopback hosted link.'
    }

    $curlArgs = '--fail'
    if (-not $uri.IsLoopback) {
        $curlArgs += ' --location --max-redirs 5 --proto-redir =https --cookie ""'
    }
    $until = [DateTime]::UtcNow.AddSeconds(30)
    do {
        $result = Invoke-SmokeHostRequest $uri $curlArgs
        if ($result.ExitCode -eq 0 -and $result.Stdout.Trim() -ceq 'bruny-smoke-host') {
            Test-SmokeAnonymousHost $uri
            return
        }
        Start-Sleep -Seconds 1
    } while ([DateTime]::UtcNow -lt $until)
    throw 'The hosted link did not return the smoke fixture.'
}

if ($env:OS -ne 'Windows_NT') { throw 'Run this smoke test on Windows.' }
if ([string]::IsNullOrWhiteSpace($env:BRUNY_API_KEY)) { throw 'Set BRUNY_API_KEY for the smoke test account.' }
if (-not $BaseUrl) { $BaseUrl = $env:BRUNY_URL }
if (-not $BaseUrl) { $BaseUrl = 'https://app.bruny.dev' }
$origin = $null
if (-not [Uri]::TryCreate($BaseUrl, [UriKind]::Absolute, [ref]$origin) -or
    ($origin.Scheme -ne 'https' -and ($origin.Scheme -ne 'http' -or -not $origin.IsLoopback)) -or
    $origin.UserInfo -or $origin.Query -or $origin.Fragment) {
    throw 'BaseUrl must be an HTTPS URL or a loopback HTTP URL, without credentials, query, or fragment.'
}

$BrunyExe = [string](Get-Command -Name $BrunyExe -CommandType Application -TotalCount 1 -ErrorAction Stop).Source
$Region = $Region.ToLowerInvariant()
$Plan = $Plan.ToLowerInvariant()
$cmdExe = [string](Get-Command cmd.exe -CommandType Application -TotalCount 1 -ErrorAction Stop).Source
$curlExe = [string](Get-Command curl.exe -CommandType Application -TotalCount 1 -ErrorAction Stop).Source
$taskkill = [string](Get-Command taskkill.exe -CommandType Application -TotalCount 1 -ErrorAction Stop).Source
. (Join-Path $PSScriptRoot 'smoke-windows.ps1')

$name = 'wincli-smoke-' + [DateTime]::UtcNow.ToString('yyyyMMddHHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$snapshotName = "$name-snapshot"
$forkPrefix = "$name-fork"
$forkNames = @("$forkPrefix-1", "$forkPrefix-2")
$tempDir = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$workDir = [IO.Path]::GetFullPath((Join-Path $tempDir $name))
$savedEnvironment = @{}
$testEnvironment = @{
    BRUNY_CONFIG = (Join-Path $workDir 'config.json')
    BRUNY_URL = $origin.AbsoluteUri.TrimEnd('/')
    NO_COLOR = '1'
    USERPROFILE = $workDir
    HOME = $workDir
}
$machineId = ''
$snapshotId = ''
$linkId = ''
$forkIds = @{}
$createAttempted = $false
$linkAttempted = $false
$snapshotAttempted = $false
$forkAttempted = $false
$step = 'Configure isolated environment'
$failure = $null
$cleanupFailures = [Collections.Generic.List[string]]::new()

$null = New-Item -ItemType Directory -Path $workDir
try {
    foreach ($key in $testEnvironment.Keys) {
        $savedEnvironment[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
        [Environment]::SetEnvironmentVariable($key, $testEnvironment[$key], 'Process')
    }
    $step = 'Account and CLI preflight'
    Write-Host "$step for $name"
    $version = Invoke-SmokeBruny 'version' @('version')
    if (-not $version.Stdout.Trim()) { throw 'version returned an empty response.' }
    $me = Read-SmokeJson (Invoke-SmokeBruny 'whoami' @('whoami', '--json')).Stdout 'whoami --json'
    if (-not $me.account.id -or -not $me.user.id) { throw 'whoami did not identify an account and user.' }
    $existing = Get-SmokeMachines
    foreach ($item in $existing) {
        if (-not $item.id -or -not $item.name -or -not $item.status) { throw 'list returned an incomplete machine.' }
        if ($item.name -cin (@($name) + $forkNames)) { throw 'A generated smoke machine name already exists.' }
    }
    if ($IncludeSnapshots -and (Get-SmokeResource (Get-SmokeSnapshots) $snapshotName)) {
        throw 'The generated smoke snapshot name already exists.'
    }

    $step = 'Create machine'
    Write-Host $step
    $createAttempted = $true
    $created = Read-SmokeJson (Invoke-SmokeBruny 'create' @('create', $name, '--region', $Region, '--size', $Plan, '--no-agent-logins', '--json') -TimeoutSeconds 660).Stdout 'create --json'
    if ($created.name -cne $name -or -not $created.id) { throw 'create did not identify the requested machine.' }
    $machineId = $created.id
    if ($created.status -cne 'running' -or $created.region -cne $Region) { throw 'create did not return a running machine in the requested region.' }
    if ($Plan -cnotin @('tiny', 'small', 'medium', 'large') -and $created.plan -cne $Plan) {
        throw 'create did not return a machine on the requested plan.'
    }
    $null = Assert-SmokeState 'running'

    $step = 'Exec and binary stdin'
    Write-Host $step
    Test-SmokeExec

    $step = 'Host a protected link'
    Write-Host $step
    $hostDir = "/tmp/$name-host"
    $startServer = "mkdir '$hostDir' && printf '%s' bruny-smoke-host > '$hostDir/index.html' && (nohup python3 -m http.server 8000 --bind 0.0.0.0 --directory '$hostDir' </dev/null >'$hostDir/server.log' 2>&1 &)"
    $null = Invoke-SmokeBruny 'start HTTP fixture' @('exec', $name, '--', $startServer)
    $linkAttempted = $true
    $link = Read-SmokeJson (Invoke-SmokeBruny 'host' @('host', $name, '8000', '--json')).Stdout 'host --json'
    if (-not $link.id -or $link.vm_id -cne $machineId -or $link.port -ne 8000) {
        throw 'host did not identify a link to the smoke machine.'
    }
    $linkId = $link.id
    $public = $link.PSObject.Properties['public']
    $visibility = $link.PSObject.Properties['visibility']
    if (($public -and $public.Value) -or ($visibility -and $visibility.Value -ceq 'public')) {
        throw 'host did not create a protected link.'
    }
    Test-SmokeHost $link.url
    $links = @((Get-SmokeLinks) | Where-Object { $_.id -ceq $linkId -and $_.vm_id -ceq $machineId -and $_.port -eq 8000 })
    if ($links.Count -ne 1) { throw 'host list did not show the smoke link.' }
    Remove-SmokeLink
    $linkAttempted = $false

    $step = 'Push and pull'
    Write-Host $step
    Test-SmokeSync -BrunyExe $BrunyExe -Name $name -WorkDir $workDir
    if ($origin.IsLoopback) {
        Write-Host 'Skipped the 200 MiB interrupted push on the loopback fixture'
    } else {
        $step = 'Interrupt and resume a 200 MiB push'
        Write-Host $step
        Test-SmokeSyncResume -BrunyExe $BrunyExe -Name $name -WorkDir $workDir
    }
    if (-not $SkipSSH) {
        $step = 'OpenSSH, scp and forwarding'
        Write-Host $step
        Test-SmokeSSH -BrunyExe $BrunyExe -Name $name -WorkDir $workDir
    } else {
        Write-Host 'Skipped OpenSSH checks'
    }

    $step = 'Pause, auto-wake and --no-wake'
    Write-Host $step
    $null = Invoke-SmokeBruny 'set idle and auto-wake' @('set', $name, '--idle', '10', '--auto-wake', 'on')
    $machine = Assert-SmokeState 'running'
    if ($machine.idle_pause_minutes -ne 10 -or $machine.auto_wake -ne $true) {
        throw 'The machine did not retain the idle and auto-wake settings.'
    }
    $null = Invoke-SmokeBruny 'pause' @('pause', $name) -TimeoutSeconds 660
    $null = Assert-SmokeState 'stopped'
    $result = Invoke-SmokeBruny 'exec auto-wake' @('exec', $name, '--', 'echo bruny-smoke-wake') -TimeoutSeconds 660
    if ($result.Stdout.Trim() -cne 'bruny-smoke-wake') { throw 'exec did not run after auto-wake.' }
    $null = Assert-SmokeState 'running'
    $null = Invoke-SmokeBruny 'pause again' @('pause', $name) -TimeoutSeconds 660
    $null = Assert-SmokeState 'stopped'
    $result = Invoke-SmokeBruny 'exec --no-wake' @('exec', '--no-wake', $name, '--', 'true') -ExpectedExit 1
    if ($result.Stderr -cnotmatch '\bis paused, and --no-wake was given\b') {
        throw 'exec --no-wake did not report the paused machine.'
    }
    $null = Assert-SmokeState 'stopped'
    $null = Invoke-SmokeBruny 'resume' @('resume', $name) -TimeoutSeconds 660
    $null = Assert-SmokeState 'running'

    if (-not $SkipConPTY) {
        $step = 'ConPTY attach and interactive SSH'
        Write-Host $step
        Test-SmokeConPTY -BrunyExe $BrunyExe -Name $name -WorkDir $workDir
    } else {
        Write-Host 'Skipped ConPTY checks'
    }

    if ($IncludeSnapshots) {
        $step = 'Snapshot, fork and restore'
        Write-Host $step
        $snapshotAttempted = $true
        $snapshot = Read-SmokeJson (Invoke-SmokeBruny 'snapshot create' @('snapshot', 'create', $name, '--name', $snapshotName, '--json') -TimeoutSeconds 660).Stdout 'snapshot create --json'
        if ($snapshot.name -cne $snapshotName -or $snapshot.source_vm_id -cne $machineId -or -not $snapshot.id) {
            throw 'snapshot create did not identify the requested snapshot.'
        }
        $snapshotId = $snapshot.id
        $listed = Get-SmokeResource (Get-SmokeSnapshots) $snapshotName $snapshotId
        if ($snapshot.status -cne 'ready' -or -not $listed -or $listed.status -cne 'ready') {
            throw 'The smoke snapshot is missing or not ready.'
        }
        $forkAttempted = $true
        $forks = Read-SmokeJson (Invoke-SmokeBruny 'fork --count 2' @('fork', $snapshotId, '--snapshot', '--name', $forkPrefix, '--count', '2', '--json') -TimeoutSeconds 1260).Stdout 'fork --json' -Array
        if ($forks.Count -ne 2) { throw 'fork did not return two machines.' }
        foreach ($forkName in $forkNames) {
            $fork = Get-SmokeResource $forks $forkName
            if (-not $fork) { throw "fork did not return $forkName." }
            $forkIds[$forkName] = $fork.id
            if ($fork.status -cne 'running') { throw "Fork $forkName is not running." }
        }
        $null = Invoke-SmokeBruny 'restore snapshot' @('restore', $name, $snapshotId, '--no-undo', '--yes') -TimeoutSeconds 660
        $null = Assert-SmokeState 'running'
    } else {
        Write-Host 'Skipped snapshot, fork and restore checks'
    }
} catch {
    $message = Protect-SmokeDiagnostic $_.Exception.Message
    $failure = "$step failed. $message"
} finally {
    try {
        if ($createAttempted) { Write-Host "Cleaning up resources for $name" }
        if ($linkAttempted) {
            try { Remove-SmokeLink } catch { $cleanupFailures.Add("Could not remove or verify the hosted link for $name.") }
        }
        if ($forkAttempted) {
            foreach ($forkName in $forkNames) {
                try { Remove-SmokeMachine $forkName $forkIds[$forkName] } catch {
                    $cleanupFailures.Add("Could not remove or verify fork $forkName. $(Protect-SmokeDiagnostic $_.Exception.Message)")
                }
            }
        }
        if ($snapshotAttempted) {
            try { Remove-SmokeSnapshot } catch { $cleanupFailures.Add("Could not remove or verify snapshot $snapshotName.") }
        }
        if ($createAttempted) {
            try { Remove-SmokeMachine $name $machineId } catch {
                $cleanupFailures.Add("Could not remove or verify machine $name. $(Protect-SmokeDiagnostic $_.Exception.Message)")
            }
        }
    } finally {
        foreach ($key in $savedEnvironment.Keys) {
            [Environment]::SetEnvironmentVariable($key, $savedEnvironment[$key], 'Process')
        }
        try {
            if ($workDir -cne [IO.Path]::GetFullPath((Join-Path $tempDir $name))) {
                throw 'The run directory no longer matches the allocated temporary directory.'
            }
            if (Test-Path -LiteralPath $workDir) {
                [IO.Directory]::Delete((ConvertTo-SmokeWindowsLongPath $workDir), $true)
            }
            if (Test-Path -LiteralPath $workDir) { throw 'The run directory still exists.' }
        } catch {
            $cleanupFailures.Add("Could not remove temporary directory $workDir.")
        }
    }
}

if ($failure -or $cleanupFailures.Count) {
    throw ((@($failure) + $cleanupFailures | Where-Object { $_ }) -join [Environment]::NewLine)
}
Write-Host "Smoke passed. Confirmed $name was removed."
