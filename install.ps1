& {
    $ErrorActionPreference = 'Stop'
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        throw 'Run this installer in PowerShell on Windows.'
    }

    $processor = $env:PROCESSOR_ARCHITEW6432
    if (-not $processor) {
        $processor = $env:PROCESSOR_ARCHITECTURE
    }
    $arch = switch ($processor) {
        AMD64 { 'amd64' }
        ARM64 { 'arm64' }
        default { throw "Bruny supports x64 and Arm64 Windows. Detected architecture: '$processor'." }
    }

    function Add-BrunyPathEntry([string] $PathValue, [string] $Directory) {
        foreach ($entry in $PathValue.Split(';')) {
            $expanded = [Environment]::ExpandEnvironmentVariables($entry.Trim('"')).TrimEnd('\', '/')
            if ($expanded -eq $Directory) { return $PathValue }
        }
        if (-not $PathValue -or $PathValue.EndsWith(';')) { return $PathValue + $Directory }
        return "$PathValue;$Directory"
    }

    $repository = 'kyzer1023/bruny-windows-cli'
    $assetName = "bruny-windows-$arch.exe"
    $tag = $null
    $releasePath = 'latest'
    if (-not [string]::IsNullOrWhiteSpace($env:BRUNY_VERSION)) {
        $tag = 'v' + ($env:BRUNY_VERSION.Trim() -replace '^v', '')
        $releasePath = 'tags/' + [uri]::EscapeDataString($tag)
    }
    $requestOptions = @{ UserAgent = 'bruny-windows-installer'; TimeoutSec = 60 }

    $directory = Join-Path $env:LOCALAPPDATA 'Programs\bruny'
    $executable = Join-Path $directory 'bruny.exe'
    $staged = Join-Path $directory ('.bruny-' + [guid]::NewGuid().ToString('N') + '.tmp')
    $desktopPowerShell = $PSVersionTable.PSEdition -eq 'Desktop'
    $originalProtocol = [Net.ServicePointManager]::SecurityProtocol
    try {
        if ($desktopPowerShell) {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        }
        try {
            $release = Invoke-RestMethod @requestOptions "https://api.github.com/repos/$repository/releases/$releasePath"
        } catch {
            $responseProperty = $_.Exception.PSObject.Properties['Response']
            $response = if ($responseProperty) { $responseProperty.Value }
            if ($null -ne $response) {
                switch ([int] $response.StatusCode) {
                    404 {
                        if ($tag) { throw "No published Bruny release was found for $tag." }
                        throw 'No latest Bruny release is available on GitHub yet.'
                    }
                    { $_ -in 403, 429 } {
                        throw "GitHub denied the release lookup (HTTP $_). If the API rate limit was reached, try again later."
                    }
                }
            }
            throw "Could not query GitHub for a Bruny release. $($_.Exception.Message)"
        }

        $assetNames = foreach ($asset in $release.assets) { $asset.name }
        foreach ($name in 'SHA256SUMS', $assetName) {
            if ($assetNames -cnotcontains $name) {
                throw "Bruny release $($release.tag_name) is missing $name."
            }
        }
        $download = "https://github.com/$repository/releases/download/$([uri]::EscapeDataString($release.tag_name))"
        try {
            $response = Invoke-WebRequest @requestOptions -UseBasicParsing "$download/SHA256SUMS"
            $reader = [IO.StreamReader]::new($response.RawContentStream)
            try {
                $checksums = $reader.ReadToEnd()
            } finally {
                $reader.Dispose()
            }
            $pattern = '^([0-9a-fA-F]{64})  ' + [regex]::Escape($assetName) + '$'
            $hashes = @($checksums -split '\r?\n' | ForEach-Object {
                if ($_ -cmatch $pattern) { $Matches[1] }
            })
            if ($hashes.Count -ne 1) {
                throw "Expected exactly one SHA-256 checksum for $assetName in SHA256SUMS."
            }
            $null = New-Item -ItemType Directory -Force -Path $directory
            Invoke-WebRequest @requestOptions -UseBasicParsing "$download/$assetName" -OutFile $staged
        } catch {
            throw "Could not download Bruny release $($release.tag_name). $($_.Exception.Message)"
        }
        if ((Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash -ne $hashes[0]) {
            throw "SHA-256 checksum mismatch for $assetName. The downloaded executable was discarded."
        }

        # Share the install lock with bruny update and the release installer.
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            $mutex = [Threading.Mutex]::new($false, "Global\Bruny.WindowsCli.Install.$($identity.User.Value)")
        } finally {
            $identity.Dispose()
        }
        $locked = $false
        try {
            try {
                $locked = $mutex.WaitOne([TimeSpan]::FromSeconds(30))
            } catch [Threading.AbandonedMutexException] {
                $locked = $true
            }
            if (-not $locked) { throw 'Another Bruny installation or update is in progress. Try again shortly.' }

            $userEnvironment = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
            try {
                $userPath = $userEnvironment.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                $newPath = Add-BrunyPathEntry $userPath $directory
                if ([IO.File]::Exists($executable)) {
                    [IO.File]::Replace($staged, $executable, [NullString]::Value)
                } else {
                    [IO.File]::Move($staged, $executable)
                }
                if ($newPath -cne $userPath) {
                    $kind = if ($userPath) { $userEnvironment.GetValueKind('Path') } else { 'ExpandString' }
                    $userEnvironment.SetValue('Path', $newPath, $kind)
                }
            } finally {
                $userEnvironment.Dispose()
            }
            $env:Path = Add-BrunyPathEntry $env:Path $directory
        } finally {
            if ($locked) { $mutex.ReleaseMutex() }
            $mutex.Dispose()
        }
    } finally {
        if ($desktopPowerShell) {
            [Net.ServicePointManager]::SecurityProtocol = $originalProtocol
        }
        if ([IO.File]::Exists($staged)) { [IO.File]::Delete($staged) }
    }

    if ($newPath -cne $userPath) {
        # Let Explorer and other interested processes refresh the user environment.
        if (-not ('BrunyRootInstaller.EnvironmentChange' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace BrunyRootInstaller {
    public static class EnvironmentChange {
        [DllImport("user32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern IntPtr SendMessageTimeoutW(IntPtr window, uint message,
            UIntPtr wParam, string lParam, uint flags, uint timeout, out UIntPtr result);

        public static void Broadcast() {
            UIntPtr result;
            SendMessageTimeoutW(new IntPtr(0xffff), 0x001a, UIntPtr.Zero, "Environment", 2, 100, out result);
        }
    }
}
'@
        }
        [BrunyRootInstaller.EnvironmentChange]::Broadcast()
    }

    & $executable version
    if ($LASTEXITCODE -ne 0) { throw "Could not run '$executable version' (exit code $LASTEXITCODE)." }
    Write-Host 'Next: run bruny login'
}
