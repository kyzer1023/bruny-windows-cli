function Start-SmokeWindowsProcess {
    param([string]$File, [string[]]$Arguments, [string]$Directory)

    # ProcessStartInfo.ArgumentList is unavailable in Windows PowerShell 5.1.
    # Quote for Windows argv parsing, including embedded quotes and trailing slashes.
    $quoted = foreach ($argument in $Arguments) {
        if ($argument.Length -eq 0 -or $argument -match '[\s"]') {
            '"' + (($argument -replace '(\\*)"', '$1$1\"') -replace '(\\+)$', '$1$1') + '"'
        }
        else {
            $argument
        }
    }
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $File
    $info.Arguments = $quoted -join ' '
    $info.WorkingDirectory = $Directory
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.StandardOutputEncoding = [Text.Encoding]::UTF8
    $info.StandardErrorEncoding = [Text.Encoding]::UTF8
    $process = [Diagnostics.Process]::Start($info)
    return [pscustomobject]@{
        Label = "$([IO.Path]::GetFileName($File)) $($Arguments[0])"
        Process = $process
        Out = $process.StandardOutput.ReadToEndAsync()
        Err = $process.StandardError.ReadToEndAsync()
    }
}

function Stop-SmokeWindowsProcess {
    param($Run)

    try {
        if (-not $Run.Process.HasExited) {
            $Run.Process.Kill()
            [void]$Run.Process.WaitForExit(5000)
        }
    }
    finally {
        $Run.Process.Dispose()
    }
}

function Complete-SmokeWindowsProcess {
    param($Run, [int]$TimeoutSeconds)

    $Run.Process.StandardInput.BaseStream.Close()
    if (-not $Run.Process.WaitForExit($TimeoutSeconds * 1000) -or
        -not [Threading.Tasks.Task]::WaitAll(@($Run.Out, $Run.Err), 5000)) {
        throw "$($Run.Label) timed out after $TimeoutSeconds seconds."
    }
    $stdout = $Run.Out.Result
    $stderr = $Run.Err.Result
    if ($env:BRUNY_API_KEY) {
        $stdout = $stdout.Replace($env:BRUNY_API_KEY, '[redacted]')
        $stderr = $stderr.Replace($env:BRUNY_API_KEY, '[redacted]')
    }
    return [pscustomobject]@{ ExitCode = $Run.Process.ExitCode; Out = $stdout; Err = $stderr }
}

function Invoke-SmokeWindowsProcess {
    param(
        [string]$File,
        [string[]]$Arguments,
        [string]$Directory,
        [int]$TimeoutSeconds = 90,
        [switch]$AllowFailure
    )

    $run = Start-SmokeWindowsProcess $File $Arguments $Directory
    try {
        $result = Complete-SmokeWindowsProcess $run $TimeoutSeconds
        if (-not $AllowFailure -and $result.ExitCode -ne 0) {
            throw "$($run.Label) exited $($result.ExitCode). $($result.Err.Trim())"
        }
        return $result
    }
    finally {
        Stop-SmokeWindowsProcess $run
    }
}

function ConvertTo-SmokeWindowsLongPath {
    param([string]$Path)

    if ($Path.StartsWith('\\?\')) { return $Path }
    if ($Path.StartsWith('\\')) { return '\\?\UNC\' + $Path.Substring(2) }
    return '\\?\' + $Path
}

function Get-SmokeWindowsFileHash {
    param([string]$Path)

    $file = [IO.File]::OpenRead((ConvertTo-SmokeWindowsLongPath $Path))
    $digest = [Security.Cryptography.SHA256]::Create()
    try {
        return [BitConverter]::ToString($digest.ComputeHash($file)).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $digest.Dispose()
        $file.Dispose()
    }
}

function Test-SmokeSync {
    param([string]$BrunyExe, [string]$Name, [string]$WorkDir)

    $git = [string](Get-Command git.exe -CommandType Application -TotalCount 1 -ErrorAction Stop).Source
    $root = Join-Path $WorkDir 'sync'
    $source = Join-Path $root 'push source'
    $pulled = Join-Path $root 'pull destination'
    $rejected = Join-Path $root 'rejected pull'
    $remote = "~/$Name-sync"
    $tree = 'set -eu; cd -- "$HOME/{0}-sync/tree"; ' -f $Name
    $utf8 = New-Object Text.UTF8Encoding($false)
    $mtime = [DateTime]::new(2024, 3, 9, 12, 30, 45, [DateTimeKind]::Utc)
    $nested = (1..20 | ForEach-Object { 'level-{0:00}-nested' -f $_ }) -join '\'
    $files = [ordered]@{
        'with space.txt' = 'filename with a space'
        ('caf' + [char]0x00E9 + '-' + [char]0x96EA + '.txt') = 'Unicode filename'
        "$nested\leaf.txt" = 'long filename'
        'shebang.sh' = "#!/bin/sh" + [char]10 + 'echo shebang' + [char]10
        'git-executable.txt' = 'executable by Git index mode'
    }

    [void][IO.Directory]::CreateDirectory($root)
    $succeeded = $false
    try {
        foreach ($file in $files.GetEnumerator()) {
            $path = ConvertTo-SmokeWindowsLongPath ([IO.Path]::Combine($source, $file.Key))
            [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
            [IO.File]::WriteAllText($path, $file.Value, $utf8)
            [IO.File]::SetLastWriteTimeUtc($path, $mtime)
        }
        if ([IO.Path]::Combine($source, "$nested\leaf.txt").Length -le 260) {
            throw 'The sync fixture must have a path longer than 260 characters.'
        }
        Invoke-SmokeWindowsProcess $git @('init', '--quiet', '--template=') $source | Out-Null
        Invoke-SmokeWindowsProcess $git @('update-index', '--add', '--chmod=+x', '--', 'git-executable.txt') $source | Out-Null
        $index = Invoke-SmokeWindowsProcess $git @('ls-files', '--stage', '--', 'git-executable.txt') $source
        if ($index.Out -cnotmatch '^100755 ') { throw 'Git did not stage the fixture with mode 100755.' }

        $link = Invoke-SmokeWindowsProcess $env:ComSpec @('/d', '/c', 'mklink', 'launcher.lnk', 'with space.txt') $source -AllowFailure
        if ($link.ExitCode -ne 0) {
            throw "Could not create the fixture symlink. Enable Windows Developer Mode or run with symlink privileges. $($link.Out) $($link.Err)"
        }
        [IO.File]::WriteAllText((Join-Path $source 'omit.tmp'), 'exclude me', $utf8)

        $setup = 'set -eu; mkdir -p -- "$HOME/{0}-sync/tree"; cd -- "$HOME/{0}-sync/tree"; printf %s remote > keep.tmp; touch -- stale.txt' -f $Name
        Invoke-SmokeWindowsProcess $BrunyExe @('exec', $Name, '--', $setup) $root | Out-Null
        $push = @('push', $Name, ($source + '/'), "$remote/tree/", '--exclude', '.git', '--exclude', '*.tmp', '--delete')
        $dry = Invoke-SmokeWindowsProcess $BrunyExe ($push + '--dry-run') $root
        if ($dry.Out -cnotmatch '(?m)^copy   with space\.txt\r?$' -or $dry.Out -cnotmatch '(?m)^delete stale\.txt\r?$') {
            throw "Push --dry-run did not report the expected copy and deletion. $($dry.Out)"
        }
        Invoke-SmokeWindowsProcess $BrunyExe @('exec', $Name, '--',
            ($tree + 'test ! -e "with space.txt"; test -e stale.txt; test "$(cat keep.tmp)" = remote')) $root | Out-Null
        Invoke-SmokeWindowsProcess $BrunyExe $push $root | Out-Null
        Invoke-SmokeWindowsProcess $BrunyExe @('exec', $Name, '--',
            ($tree + 'test ! -e stale.txt; test ! -e omit.tmp; test ! -e .git; test "$(cat keep.tmp)" = remote; test "$(readlink launcher.lnk)" = "with space.txt"')) $root | Out-Null
        $modes = Invoke-SmokeWindowsProcess $BrunyExe @('exec', $Name, '--',
            ($tree + "stat -c %a -- 'with space.txt' shebang.sh git-executable.txt")) $root
        if (($modes.Out.Trim() -split '\s+' -join ',') -cne '644,755,755') {
            throw "Unexpected remote modes for the plain, shebang, and Git-tracked files. $($modes.Out.Trim())"
        }

        [void][IO.Directory]::CreateDirectory($pulled)
        $keep = Join-Path $pulled 'keep.tmp'
        $stale = Join-Path $pulled 'stale.txt'
        [IO.File]::WriteAllText($keep, 'local', $utf8)
        [IO.File]::WriteAllText($stale, 'delete me', $utf8)
        $pull = @('pull', $Name, "$remote/tree/", $pulled, '--exclude', '*.tmp', '--delete')
        $dry = Invoke-SmokeWindowsProcess $BrunyExe ($pull + '--dry-run') $root
        if ($dry.Out -cnotmatch '(?m)^copy   with space\.txt\r?$' -or $dry.Out -cnotmatch '(?m)^delete stale\.txt\r?$' -or
            [IO.File]::Exists((Join-Path $pulled 'with space.txt')) -or -not [IO.File]::Exists($stale)) {
            throw "Pull --dry-run did not leave the expected plan and untouched files. $($dry.Out)"
        }
        $result = Invoke-SmokeWindowsProcess $BrunyExe $pull $root
        if ([IO.File]::Exists($stale) -or [IO.File]::ReadAllText($keep) -cne 'local') {
            throw 'Pull --delete did not remove the stale file and preserve the excluded file.'
        }
        foreach ($file in $files.Keys) {
            $localPath = [IO.Path]::Combine($source, $file)
            $pulledPath = [IO.Path]::Combine($pulled, $file)
            if ((Get-SmokeWindowsFileHash $localPath) -cne (Get-SmokeWindowsFileHash $pulledPath)) {
                throw "SHA-256 mismatch after pulling $file."
            }
            $pulledMTime = [IO.File]::GetLastWriteTimeUtc((ConvertTo-SmokeWindowsLongPath $pulledPath))
            if ([Math]::Abs(($pulledMTime - $mtime).TotalSeconds) -gt 1) {
                throw "Modification time of $file differs by more than one second."
            }
        }
        $link = Get-Item -LiteralPath (Join-Path $pulled 'launcher.lnk') -ErrorAction SilentlyContinue
        if (-not $link -or $link.LinkType -ne 'SymbolicLink' -or @($link.Target)[0] -cne 'with space.txt') {
            throw "Pull did not recreate launcher.lnk as a relative symlink. $($result.Err.Trim())"
        }
        if ([IO.File]::ReadAllText($link.FullName) -cne $files['with space.txt']) {
            throw 'The pulled symlink did not resolve to the copied file.'
        }

        $names = 'set -eu; mkdir -p -- "$HOME/{0}-sync/names"; cd -- "$HOME/{0}-sync/names"; printf ''%s'' fresh > ordinary.txt; touch -- new.txt CON ''a:b'' X x' -f $Name
        Invoke-SmokeWindowsProcess $BrunyExe @('exec', $Name, '--', $names) $root | Out-Null
        [void][IO.Directory]::CreateDirectory($rejected)
        $ordinary = Join-Path $rejected 'ordinary.txt'
        $stale = Join-Path $rejected 'stale.txt'
        [IO.File]::WriteAllText($ordinary, 'original', $utf8)
        [IO.File]::WriteAllText($stale, 'preserve me', $utf8)
        $invalid = @('pull', $Name, "$remote/names/", $rejected, '--delete')
        $rejections = @(
            @{ Args = $invalid; Diagnostic = 'cannot copy these paths to Windows'; Paths = @('CON', 'a:b') }
            @{ Args = $invalid + @('--exclude', 'CON', '--exclude', 'a:b'); Diagnostic = 'case collisions'; Paths = @('X', 'x') }
        )
        foreach ($rejection in $rejections) {
            $failure = Invoke-SmokeWindowsProcess $BrunyExe $rejection.Args $root -AllowFailure
            if ($failure.ExitCode -eq 0 -or -not $failure.Err.Contains($rejection.Diagnostic)) {
                throw "Invalid pull did not report $($rejection.Diagnostic). $($failure.Err.Trim())"
            }
            foreach ($path in $rejection.Paths) {
                if (-not $failure.Err.Contains('"' + $path + '"')) {
                    throw "Invalid pull did not identify $path. $($failure.Err.Trim())"
                }
            }
            if ([IO.Directory]::GetFileSystemEntries($rejected).Length -ne 2 -or
                [IO.File]::ReadAllText($ordinary) -cne 'original' -or [IO.File]::ReadAllText($stale) -cne 'preserve me') {
                throw 'The rejected pull changed the destination.'
            }
        }
        $succeeded = $true
    }
    finally {
        try {
            $objects = ConvertTo-SmokeWindowsLongPath (Join-Path $source '.git\objects')
            if ([IO.Directory]::Exists($objects)) {
                # Git's loose objects are read-only on Windows.
                foreach ($object in [IO.Directory]::EnumerateFiles($objects, '*', [IO.SearchOption]::AllDirectories)) {
                    $attributes = [IO.File]::GetAttributes($object)
                    if ($attributes -band [IO.FileAttributes]::ReadOnly) {
                        [IO.File]::SetAttributes($object, $attributes -band (-bnot [IO.FileAttributes]::ReadOnly))
                    }
                }
            }
            [IO.Directory]::Delete((ConvertTo-SmokeWindowsLongPath $root), $true)
        }
        catch {
            if ($succeeded) { throw }
            Write-Warning "Could not remove the sync fixture. $($_.Exception.Message)"
        }
    }
}

function Test-SmokeSyncResume {
    param([string]$BrunyExe, [string]$Name, [string]$WorkDir)

    $size = 200MB
    $chunkSize = 95MB
    $file = 'payload.bin'
    $local = Join-Path $WorkDir $file
    $remote = "~/$Name-sync/large/"
    $inLarge = 'set -eu; cd -- "$HOME/{0}-sync/large"; ' -f $Name
    $push = @('push', $Name, $local, $remote)

    # Half of each chunk is incompressible, giving the partial file time
    # to become observable even on a fast link.
    $noise = New-Object byte[] (2MB)
    [Random]::new(4026).NextBytes($noise)
    $stream = [IO.File]::Create($local)
    try {
        $stream.SetLength($size)
        for ($offset = 0; $offset -lt $size; $offset += 2 * $noise.Length) {
            $stream.Position = $offset
            $stream.Write($noise, 0, $noise.Length)
        }
    }
    finally {
        $stream.Dispose()
    }
    $hash = Get-SmokeWindowsFileHash $local
    $setup = 'set -eu; mkdir -p -- "$HOME/{0}-sync/large"; cd -- "$HOME/{0}-sync/large"; printf %s original > payload.bin' -f $Name
    Invoke-SmokeWindowsProcess $BrunyExe @('exec', $Name, '--', $setup) $WorkDir | Out-Null

    $stat = $inLarge + 'if test -f payload.bin.bruny-part; then stat -c %s -- payload.bin.bruny-part; else printf "0\n"; fi'
    $first = Start-SmokeWindowsProcess $BrunyExe $push $WorkDir
    try {
        $deadline = [DateTime]::UtcNow.AddSeconds(90)
        $interrupted = $false
        while (-not $first.Process.HasExited -and [DateTime]::UtcNow -lt $deadline) {
            $probe = Invoke-SmokeWindowsProcess $BrunyExe @('exec', $Name, '--', $stat) $WorkDir -TimeoutSeconds 25
            $bytes = [long]$probe.Out.Trim()
            if ($bytes -ge $chunkSize -and $bytes -lt $size -and -not $first.Process.HasExited) {
                $first.Process.Kill()
                $interrupted = $true
                break
            }
            Start-Sleep -Milliseconds 200
        }
        $result = Complete-SmokeWindowsProcess $first 10
        if (-not $interrupted -or $result.ExitCode -eq 0) {
            throw "The first 200 MiB push did not stop with a partial transfer. $($result.Err.Trim())"
        }
    }
    finally {
        Stop-SmokeWindowsProcess $first
    }

    $part = Invoke-SmokeWindowsProcess $BrunyExe @('exec', $Name, '--',
        ($inLarge + 'test "$(head -c 9 -- payload.bin)" = original; stat -c %s -- payload.bin.bruny-part')) $WorkDir
    $partialSize = [long]$part.Out.Trim()
    if ($partialSize -lt $chunkSize -or $partialSize -ge $size) {
        throw "Expected a partially uploaded 200 MiB fixture. The staging file has $partialSize bytes."
    }
    # Keep the partial inode open across the retry. Reusing it without
    # truncation demonstrates that the new push used the staged prefix.
    $watchScript = $inLarge + (('exec 3< payload.bin.bruny-part; touch -- resume-ready; ' +
        'while test -f payload.bin.bruny-part; do ' +
        'if test "$(stat -Lc %s -- /proc/self/fd/3)" -lt {0}; then echo "staging file was truncated" >&2; exit 1; fi; ' +
        'sleep 0.05; done; test "$(stat -Lc %d:%i -- /proc/self/fd/3)" = "$(stat -c %d:%i -- payload.bin)"') -f $partialSize)
    $watch = Start-SmokeWindowsProcess $BrunyExe @('exec', $Name, '--', $watchScript) $WorkDir
    try {
        $watch.Process.StandardInput.BaseStream.Close()
        $deadline = [DateTime]::UtcNow.AddSeconds(15)
        $ready = $false
        while (-not $watch.Process.HasExited -and [DateTime]::UtcNow -lt $deadline) {
            $check = Invoke-SmokeWindowsProcess $BrunyExe @('exec', $Name, '--',
                ($inLarge + 'test -f resume-ready')) $WorkDir -TimeoutSeconds 15 -AllowFailure
            if ($check.ExitCode -eq 0) {
                $ready = $true
                break
            }
            Start-Sleep -Milliseconds 200
        }
        if (-not $ready) {
            if ($watch.Process.HasExited) {
                $observed = Complete-SmokeWindowsProcess $watch 5
                throw "The remote staging file watcher exited before retry. $($observed.Err.Trim())"
            }
            throw 'The remote staging file watcher did not become ready.'
        }
        Invoke-SmokeWindowsProcess $BrunyExe $push $WorkDir -TimeoutSeconds 600 | Out-Null
        $observed = Complete-SmokeWindowsProcess $watch 15
        if ($observed.ExitCode -ne 0) {
            throw "The resumed push did not preserve the existing staging file and its $partialSize bytes. $($observed.Err.Trim())"
        }
    }
    finally {
        Stop-SmokeWindowsProcess $watch
    }
    $verified = Invoke-SmokeWindowsProcess $BrunyExe @('exec', $Name, '--',
        ($inLarge + 'test ! -e payload.bin.bruny-part; stat -c %s -- payload.bin; sha256sum -- payload.bin')) $WorkDir
    $fields = $verified.Out.Trim() -split '\s+'
    if ($fields.Length -ne 3 -or $fields[0] -ne $size -or $fields[1] -cne $hash) {
        throw "The resumed push did not produce the expected length and SHA-256. $($verified.Out.Trim())"
    }
}

function Test-SmokeSSH {
    param([string]$BrunyExe, [string]$Name, [string]$WorkDir)

    $inbox = Join-Path $env:SystemRoot 'System32\OpenSSH'
    $git = [string](Get-Command git.exe -CommandType Application -TotalCount 1 -ErrorAction Stop).Source
    $gitRoot = Split-Path -Parent (Split-Path -Parent $git)
    if ((Split-Path -Leaf $gitRoot) -in @('mingw64', 'mingw32', 'ucrt64', 'clangarm64', 'usr')) {
        $gitRoot = Split-Path -Parent $gitRoot
    }
    $gitSSH = Join-Path $gitRoot 'usr\bin'
    $clients = @(
        @{ Label = 'Windows OpenSSH'; Dir = $inbox; Destination = 'inbox-upload.bin'; ScpOptions = @('-S', (Join-Path $inbox 'ssh.exe')) }
        @{ Label = 'Git for Windows OpenSSH'; Dir = $gitSSH; Destination = 'git-upload.bin'; ScpOptions = @() }
    )
    foreach ($client in $clients) {
        foreach ($binary in @('ssh.exe', 'scp.exe')) {
            if (-not [IO.File]::Exists((Join-Path $client.Dir $binary))) {
                throw "$($client.Label) is missing $binary in $($client.Dir)."
            }
        }
    }
    $curl = [string](Get-Command curl.exe -CommandType Application -TotalCount 1 -ErrorAction Stop).Source
    Invoke-SmokeWindowsProcess $BrunyExe @('ssh-config', $Name) $WorkDir | Out-Null
    $config = Join-Path $env:USERPROFILE '.ssh\config'
    $options = @('-F', $config, '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
        '-o', 'UpdateHostKeys=no', '-o', 'ConnectTimeout=20')

    $remotePort = 18081
    $marker = 'bruny-smoke-forward'
    $web = 'set -eu; d="$HOME/{0}-forward"; mkdir -p -- "$d"; printf %s {1} > "$d/probe"; nohup python3 -m http.server {2} --bind 127.0.0.1 --directory "$d" </dev/null > "$d/server.log" 2>&1 &' -f $Name, $marker, $remotePort
    Invoke-SmokeWindowsProcess $BrunyExe @('exec', $Name, '--', $web) $WorkDir | Out-Null
    $upload = 'ssh-upload.bin'
    $download = 'ssh-download.bin'
    [IO.File]::WriteAllBytes((Join-Path $WorkDir $upload), [byte[]](0, 255, 10, 13, 128, 42))
    $uploadHash = Get-SmokeWindowsFileHash (Join-Path $WorkDir $upload)

    foreach ($client in $clients) {
        $ssh = Join-Path $client.Dir 'ssh.exe'
        $scp = Join-Path $client.Dir 'scp.exe'
        Invoke-SmokeWindowsProcess $ssh ($options + @($Name, 'true')) $WorkDir | Out-Null
        $remoteFile = '{0}:{1}' -f $Name, $client.Destination
        $scpOptions = @('-O') + $options + $client.ScpOptions
        Invoke-SmokeWindowsProcess $scp ($scpOptions + @($upload, $remoteFile)) $WorkDir | Out-Null
        $downloadPath = Join-Path $WorkDir $download
        [IO.File]::Delete($downloadPath)
        Invoke-SmokeWindowsProcess $scp ($scpOptions + @($remoteFile, $download)) $WorkDir | Out-Null
        if ((Get-SmokeWindowsFileHash $downloadPath) -cne $uploadHash) {
            throw "$($client.Label) scp changed the fixture bytes."
        }

        $portProbe = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
        $portProbe.Start()
        try { $localPort = $portProbe.LocalEndpoint.Port }
        finally { $portProbe.Stop() }
        $forwarding = '127.0.0.1:{0}:127.0.0.1:{1}' -f $localPort, $remotePort
        # cat keeps the SSH session open until closing stdin ends it and the proxy.
        $forward = Start-SmokeWindowsProcess $ssh ($options + @('-o', 'ExitOnForwardFailure=yes', '-L', $forwarding, $Name, 'cat')) $WorkDir
        try {
            $deadline = [DateTime]::UtcNow.AddSeconds(30)
            $matched = $false
            while (-not $forward.Process.HasExited -and [DateTime]::UtcNow -lt $deadline) {
                $http = Invoke-SmokeWindowsProcess $curl @('--fail', '--silent', '--show-error',
                    '--noproxy', '*', '--max-time', '2', "http://127.0.0.1:$localPort/probe") $WorkDir -TimeoutSeconds 5 -AllowFailure
                if ($http.ExitCode -eq 0 -and $http.Out -ceq $marker) {
                    $matched = $true
                    break
                }
                Start-Sleep -Milliseconds 200
            }
            $result = Complete-SmokeWindowsProcess $forward 15
            if (-not $matched -or $result.ExitCode -ne 0) {
                throw "$($client.Label) ssh -L did not serve the fixture with a clean exit. $($result.Err.Trim())"
            }
        }
        finally {
            Stop-SmokeWindowsProcess $forward
        }
    }
}

function Test-SmokeConPTY {
    param([string]$BrunyExe, [string]$Name, [string]$WorkDir)

    $go = [string](Get-Command go.exe -CommandType Application -TotalCount 1 -ErrorAction Stop).Source
    $repo = Split-Path -Parent $PSScriptRoot
    $helper = Join-Path $WorkDir 'bruny-smoke-conpty.exe'
    Invoke-SmokeWindowsProcess $go @('build', '-o', $helper, './tools/smokeconpty') $repo -TimeoutSeconds 180 | Out-Null
    Invoke-SmokeWindowsProcess $helper @($BrunyExe, $Name) $WorkDir -TimeoutSeconds 180 | Out-Null
}
