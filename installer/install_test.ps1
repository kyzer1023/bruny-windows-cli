param([switch]$RunCase)

$ErrorActionPreference = 'Stop'
$scenario = $env:BRUNY_INSTALL_TEST_CASE
$release = $env:BRUNY_INSTALL_TEST_BASE
$installDir = $env:BRUNY_INSTALL_TEST_DIR
$inputDir = $env:BRUNY_INSTALL_TEST_INPUT_DIR
if (-not $inputDir) {
    $inputDir = $installDir
}
$envRegPath = $env:BRUNY_INSTALL_TEST_REG_PATH

if ($envRegPath -notmatch '^HKCU:\\Software\\BrunyInstallTest-[0-9a-f]{32}$' -or
    $release -notmatch '^http://127\.0\.0\.1:\d+$' -or -not $installDir -or
    -not (Test-Path -LiteralPath $env:BRUNY_INSTALL_TEST_PROBE -PathType Leaf)) {
    throw 'Run the installer tests with go test ./installer to configure an isolated fixture.'
}

if ($scenario -eq 'InheritedModulePath' -and $PSVersionTable.PSEdition -eq 'Core') {
    $env:BRUNY_INSTALL_TEST_PWSH_MODULES = Join-Path $PSHOME 'Modules'
    $windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    # Start-Process inherits PSModulePath. Direct invocation filters the PowerShell 7 entries.
    $child = Start-Process -FilePath $windowsPowerShell -ArgumentList @(
        '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath)
    ) -NoNewWindow -PassThru -Wait
    try {
        exit $child.ExitCode
    } finally {
        $child.Dispose()
    }
}

$actualPSVersion = $PSVersionTable.PSVersion.ToString()
if ($actualPSVersion -notmatch ('^' + [regex]::Escape($env:BRUNY_INSTALL_TEST_PS_VERSION) + '\.')) {
    throw "Expected PowerShell $env:BRUNY_INSTALL_TEST_PS_VERSION, found $actualPSVersion."
}

if ($scenario -eq 'InheritedModulePath' -and
    (-not $env:BRUNY_INSTALL_TEST_PWSH_MODULES -or
        ($env:PSModulePath -split ';') -notcontains $env:BRUNY_INSTALL_TEST_PWSH_MODULES)) {
    throw 'Windows PowerShell did not inherit the PowerShell 7 module path.'
}

if (-not $RunCase -and (Get-Module -ListAvailable -Name Pester)) {
    $env:BRUNY_INSTALL_TEST_SCRIPT = $PSCommandPath
    $result = Invoke-Pester -Path (Join-Path $PSScriptRoot 'testdata/installer.Tests.ps1') -PassThru
    if ($result.FailedCount -ne 0 -or $result.PassedCount -ne 1) {
        throw "Pester failed the installer case $scenario."
    }
    return
}

$installer = Join-Path $PSScriptRoot 'install.ps1'
$exe = Join-Path $installDir 'bruny.exe'
$rawPath = '%BRUNY_INSTALL_TEST_SEED%;C:\Some Other Program'
$env:BRUNY_INSTALL_TEST_SEED = Join-Path $env:SystemRoot 'System32'
$env:PROCESSOR_ARCHITECTURE = 'AMD64'
Remove-Item Env:PROCESSOR_ARCHITEW6432 -ErrorAction SilentlyContinue
$initialProcessPath = "$env:SystemRoot\System32;$env:SystemRoot"
$env:Path = $initialProcessPath

function Invoke-TestInstaller([string]$BaseUrl = $release) {
    $params = @{
        BaseUrl = $BaseUrl
        InstallDir = $inputDir
        EnvRegPath = $envRegPath
        SkipWSLCheck = $true
        SkipBroadcast = $true
    }
    $LASTEXITCODE = 0
    $output = & $installer @params 6>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        throw "Installer exited $LASTEXITCODE.`n$output"
    }
    $output
}

function Assert-InstalledVersion([string]$Expected) {
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
        throw "Installer did not create $exe."
    }
    $actual = (& $exe version | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $actual -cne $Expected) {
        throw "Expected bruny $Expected, found '$actual' (exit $LASTEXITCODE)."
    }
}

function Assert-InstallerFailure([string]$Reason) {
    $failure = ''
    try {
        $null = Invoke-TestInstaller
    } catch {
        $failure = $_.Exception.Message
    }
    if ($failure -notmatch $Reason) {
        throw "Expected installer failure matching '$Reason'. Found '$failure'."
    }
    Assert-UserPath $rawPath
    if ($env:Path -cne $initialProcessPath) {
        throw 'The installer changed the process Path after a failure.'
    }
}

function Get-FixtureFileIdentity([string]$Path) {
    $identity = (& $env:BRUNY_INSTALL_TEST_PROBE identity $Path | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $identity -cnotmatch '\A[0-9a-f]{24}\z') {
        throw "Could not read the Windows file identity of '$Path'."
    }
    $identity
}

function Get-FixtureFileHash([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    try {
        $sha256 = [Security.Cryptography.SHA256]::Create()
        try {
            [BitConverter]::ToString($sha256.ComputeHash($stream)).Replace('-', '').ToLowerInvariant()
        } finally {
            $sha256.Dispose()
        }
    } finally {
        $stream.Dispose()
    }
}

function Assert-BackupSentinels {
    foreach ($suffix in '.old', '.old-123') {
        if ([IO.File]::ReadAllText("$exe$suffix") -cne "user backup $suffix") {
            throw "The user backup '$exe$suffix' was modified."
        }
    }
}

function Assert-UserPath([string]$Expected, [string]$ExpectedKind = 'ExpandString') {
    $registryKey = Get-Item -LiteralPath $envRegPath
    try {
        $actual = $registryKey.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $kind = $registryKey.GetValueKind('Path')
        if ($actual -cne $Expected -or $kind -ne $ExpectedKind) {
            throw "Expected registry Path '$Expected' ($ExpectedKind), found '$actual' ($kind)."
        }
    } finally {
        $registryKey.Dispose()
    }
}

function Assert-ProcessPath {
    $entries = @($env:Path -split ';')
    $installEntries = @($entries | Where-Object { $_.TrimEnd('\') -ieq $installDir })
    if ($installEntries.Count -ne 1 -or
        $entries -notcontains "$env:SystemRoot\System32" -or $entries -notcontains $env:SystemRoot) {
        throw "Installer did not preserve the process Path and add '$installDir' once. Found '$env:Path'."
    }
}

function Set-PublishBreakpoint([scriptblock]$Action) {
    $publish = Select-String -LiteralPath $installer -Pattern '^\s*\$staged\.Publish\(\$exe\)\s*$'
    if (@($publish).Count -ne 1) {
        throw 'Could not locate the installer staging publication statement.'
    }
    Set-PSBreakpoint -Script $installer -Line $publish.LineNumber -Action $Action
}

Write-Host "PowerShell $actualPSVersion installer case $scenario"
$null = New-Item -Path $envRegPath
try {
    $kind = 'ExpandString'
    if ($scenario -eq 'ChecksumMismatch' -or $scenario -eq 'Arm64') {
        $kind = 'String'
    }
    $null = New-ItemProperty -LiteralPath $envRegPath -Name Path -PropertyType $kind -Value $rawPath

    switch ($scenario) {
        { $_ -in 'FreshInstall', 'ShortInstallDir', 'InheritedModulePath' } {
            $output = Invoke-TestInstaller
            if ($output -notmatch '(?m)^v0\.6\.2\r?$' -or $output -notmatch 'bruny login') {
                throw "Installer did not report the installed version and login command.`n$output"
            }
            Assert-InstalledVersion 'v0.6.2'
            Assert-UserPath "$rawPath;$installDir"
            Assert-ProcessPath

            $variantPath = "$rawPath;$($installDir.ToUpperInvariant())\"
            Set-ItemProperty -LiteralPath $envRegPath -Name Path -Value $variantPath
            $null = Invoke-TestInstaller
            Assert-InstalledVersion 'v0.6.2'
            Assert-UserPath $variantPath
            Assert-ProcessPath
        }
        'ChecksumMismatch' {
            $failure = $null
            try {
                $null = Invoke-TestInstaller "$release/bad"
            } catch {
                $failure = $_ | Out-String
            }
            if ($failure -notmatch 'checksum|SHA-?256' -or $failure -notmatch 'mismatch|did not match') {
                throw "Expected a checksum failure. Found '$failure'."
            }
            if ((Test-Path -LiteralPath $installDir) -and (Get-ChildItem -LiteralPath $installDir -Force)) {
                throw 'The installer left files in the install directory after a checksum failure.'
            }
            Assert-UserPath $rawPath 'String'
            if ($env:Path -cne $initialProcessPath) {
                throw 'The installer changed the process Path after a checksum failure.'
            }
        }
        'Arm64' {
            $env:PROCESSOR_ARCHITECTURE = 'ARM64'
            $null = Invoke-TestInstaller
            Assert-InstalledVersion 'v0.6.3'
            Assert-UserPath "$rawPath;$installDir"
        }
        'WowOverride' {
            $env:PROCESSOR_ARCHITECTURE = 'x86'
            $env:PROCESSOR_ARCHITEW6432 = 'ARM64'
            $null = Invoke-TestInstaller
            Assert-InstalledVersion 'v0.6.3'
        }
        'CrossOriginRedirect' {
            Assert-InstallerFailure '(?=.*redirect)(?=.*origin)'
        }
        'PercentInstallDir' {
            Assert-InstallerFailure '(?=.*(?:percent|%))(?=.*(?:directory|PATH))'
            if (Test-Path -LiteralPath $installDir) {
                throw 'The installer created the rejected installation directory.'
            }
        }
        'ProtectedStage' {
            # Run the competing process after verification, immediately before the real publish call.
            $breakpoint = Set-PublishBreakpoint {
                $dir = $env:BRUNY_INSTALL_TEST_DIR
                try {
                    $stages = @(Get-ChildItem -LiteralPath $dir -Filter '.bruny-install-*.exe' -File -Force)
                    if ($stages.Count -ne 1) {
                        throw "Expected one executable stage, found $($stages.Count)."
                    }
                    $result = (& $env:BRUNY_INSTALL_TEST_PROBE probe-stage $stages[0].FullName 2>&1 | Out-String).Trim()
                } catch {
                    $result = ($_ | Out-String).Trim()
                }
                [IO.File]::WriteAllText("$dir.stage-probe", $result)
            }
            try {
                $null = Invoke-TestInstaller
            } finally {
                Remove-PSBreakpoint -Breakpoint $breakpoint
            }
            if (-not [IO.File]::Exists("$installDir.stage-probe")) {
                throw 'The staging probe did not run before publish.'
            }
            $stagedIdentity = [IO.File]::ReadAllText("$installDir.stage-probe")
            $publishedIdentity = Get-FixtureFileIdentity $exe
            if ($stagedIdentity -cne $publishedIdentity) {
                throw "Published file identity was '$publishedIdentity'. The staging probe reported '$stagedIdentity'."
            }
            if (Get-ChildItem -LiteralPath $installDir -Filter '.bruny-install-*.exe' -File -Force) {
                throw 'The published executable still has a staging path.'
            }
            Assert-InstalledVersion 'v0.6.2'
        }
        'OccupiedPublish' {
            $null = New-Item -ItemType Directory -Path $installDir
            Copy-Item -LiteralPath $env:BRUNY_INSTALL_TEST_PROBE -Destination $exe
            $previousIdentity = Get-FixtureFileIdentity $exe
            $previousHash = Get-FixtureFileHash $exe
            # Occupy the vacated path after the original has been moved to its backup.
            $breakpoint = Set-PublishBreakpoint {
                $path = Join-Path $env:BRUNY_INSTALL_TEST_DIR 'bruny.exe'
                $file = [IO.File]::Open($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
                try {
                    $content = [Text.Encoding]::ASCII.GetBytes('competing executable')
                    $file.Write($content, 0, $content.Length)
                } finally {
                    $file.Dispose()
                }
            }
            try {
                Assert-InstallerFailure '(?s)Installation failed: .*Rollback failed: .*The previous executable is at'
            } finally {
                Remove-PSBreakpoint -Breakpoint $breakpoint
            }
            if ([IO.File]::ReadAllText($exe) -cne 'competing executable') {
                throw 'Installer modified the competing executable.'
            }
            $files = @(Get-ChildItem -LiteralPath $installDir -File -Force | Where-Object { $_.Name -ine 'bruny.exe' })
            if ($files.Count -ne 1 -or $files[0].Name -cnotmatch '\Abruny\.exe\.old-[0-9a-f]{32}\z') {
                throw "Expected only the prior executable alongside the competing file, found '$($files.Name -join ', ')'."
            }
            $backup = $files[0].FullName
            if ((Get-FixtureFileIdentity $backup) -cne $previousIdentity -or
                (Get-FixtureFileHash $backup) -cne $previousHash) {
                throw 'Installer failed to preserve the original executable when rollback was blocked.'
            }
        }
        'ReplaceRunningExe' {
            $null = Invoke-TestInstaller
            Assert-InstalledVersion 'v0.6.2'
            $previousIdentity = Get-FixtureFileIdentity $exe
            $previousSize = (Get-Item -LiteralPath $exe).Length.ToString([Globalization.CultureInfo]::InvariantCulture)
            $previousHash = Get-FixtureFileHash $exe
            foreach ($suffix in '.old', '.old-123') {
                [IO.File]::WriteAllText("$exe$suffix", "user backup $suffix")
            }
            $running = Start-Process -FilePath $exe -ArgumentList hold -WorkingDirectory $installDir -WindowStyle Hidden -PassThru
            try {
                $ready = Join-Path $installDir 'ready'
                $timer = [System.Diagnostics.Stopwatch]::StartNew()
                while (-not (Test-Path -LiteralPath $ready)) {
                    if ($running.HasExited -or $timer.Elapsed.TotalSeconds -ge 10) {
                        throw 'The original executable did not start.'
                    }
                    Start-Sleep -Milliseconds 25
                }

                $null = Invoke-TestInstaller "$release/cleanup"
                if ($running.HasExited) {
                    throw 'The original executable stopped during replacement.'
                }
                Assert-BackupSentinels
                $backups = @(Get-ChildItem -LiteralPath $installDir -File -Force |
                    Where-Object { $_.Name -cmatch '\Abruny\.exe\.old-[0-9a-f]{32}\z' })
                if ($backups.Count -ne 1) {
                    throw "Expected one Bruny-owned backup after replacing a running executable, found $($backups.Count)."
                }
                $backup = $backups[0].FullName
                $marker = "$backup.bruny-owner"
                $record = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($marker))
                if ($record -cne "$previousIdentity $previousSize $previousHash") {
                    throw "The owner marker for '$backup' did not record the exact file identity, size and SHA-256 of the original executable."
                }
                if ((Get-FixtureFileIdentity $backup) -cne $previousIdentity) {
                    throw "The installer did not move the original executable to '$backup'."
                }
                Assert-UserPath "$rawPath;$installDir"
            } finally {
                if (-not $running.HasExited) {
                    $running.Kill()
                    $running.WaitForExit()
                }
                $running.Dispose()
            }
            # Mutate the bytes in place, then restore them to check both cleanup outcomes.
            $original = [IO.File]::ReadAllBytes($backup)
            $changed = $original.Clone()
            $changed[-1] = $changed[-1] -bxor 1
            [IO.File]::WriteAllBytes($backup, $changed)
            if ((Get-FixtureFileIdentity $backup) -cne $previousIdentity -or
                (Get-Item -LiteralPath $backup).Length -ne $original.Length) {
                throw 'The changed backup must retain the original file identity and size.'
            }
            Assert-InstalledVersion 'v0.6.3'
            if ([IO.File]::ReadAllBytes($backup)[-1] -ne $changed[-1] -or
                [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($marker)) -cne $record) {
                throw 'Startup cleanup modified the changed backup or its marker.'
            }

            [IO.File]::WriteAllBytes($backup, $original)
            Assert-InstalledVersion 'v0.6.3'
            $remaining = @($backup, $marker | Where-Object { Test-Path -LiteralPath $_ })
            if ($remaining.Count -ne 0) {
                throw "The next Bruny launch left installer-owned files: $($remaining -join ', ')."
            }
            Assert-BackupSentinels
        }
        default { throw "Unknown installer test case '$scenario'." }
    }
} finally {
    Remove-Item -LiteralPath $envRegPath
}
