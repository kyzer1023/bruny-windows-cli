#Requires -Version 5.1
[CmdletBinding()]
param(
    [string] $BaseUrl = $env:BRUNY_DOWNLOAD_BASE,
    [string] $InstallDir = $env:BRUNY_INSTALL_DIR,
    [string] $EnvRegPath = 'HKCU:\Environment',
    [switch] $SkipBroadcast,
    [switch] $SkipWSLCheck
)

# Keep helpers and preferences scoped to the installer when invoked through iex.
& {
    $ErrorActionPreference = 'Stop'

    function Assert-BrunyDownloadUri([Uri] $Uri) {
        if ($Uri.GetLeftPart([UriPartial]::Authority).Contains('@') -or -not $Uri.Host -or
            ($Uri.Scheme -ne 'https' -and ($Uri.Scheme -ne 'http' -or -not $Uri.IsLoopback))) {
            throw 'Bruny downloads require HTTPS or loopback HTTP, without URL credentials.'
        }
    }

    function Test-BrunyGitHubReleaseBase([Uri] $Uri) {
        # System.Uri can normalize traversal and escaping in AbsolutePath.
        $releaseBase = '\A[A-Za-z]+://[A-Za-z.]+(?::[0-9]+)?(?<path>/[A-Za-z0-9-]+/[A-Za-z0-9._-]+/releases/(?:latest/download|download/[-A-Za-z0-9._!$&''()+,=@]+))/?\z'
        if ($Uri.Scheme -ne 'https' -or $Uri.Port -ne 443 -or
            -not [string]::Equals($Uri.DnsSafeHost, 'github.com', [StringComparison]::OrdinalIgnoreCase) -or
            $Uri.OriginalString -cnotmatch $releaseBase) {
            return $false
        }
        $segments = $Matches['path'].Split('/')
        return $segments -cnotcontains '.' -and $segments -cnotcontains '..'
    }

    function Save-BrunyReleaseAsset(
        [System.Net.Http.HttpClient] $Client,
        [Uri] $BaseUri,
        [string] $Asset,
        [IO.Stream] $Destination,
        [long] $MaxBytes
    ) {
        Assert-BrunyDownloadUri $BaseUri
        $githubReleases = Test-BrunyGitHubReleaseBase $BaseUri
        $assetBase = [Uri]::new($BaseUri.AbsoluteUri.TrimEnd('/') + '/')
        $Uri = [Uri]::new($assetBase, $Asset)
        $deadline = [Threading.CancellationTokenSource]::new([TimeSpan]::FromMinutes(2))
        try {
            for ($redirects = 0; ; $redirects++) {
                $request = $Client.GetAsync($Uri, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead, $deadline.Token)
                $request.Wait($deadline.Token)
                $response = $request.GetAwaiter().GetResult()
                try {
                    $status = [int] $response.StatusCode
                    if ($status -in 301, 302, 303, 307, 308) {
                        if ($redirects -ge 5 -or -not $response.Headers.Location) {
                            throw 'The release server returned too many redirects or omitted the redirect location.'
                        }

                        $nextUri = [Uri]::new($Uri, $response.Headers.Location)
                        Assert-BrunyDownloadUri $nextUri
                        $nextHost = $nextUri.DnsSafeHost
                        $sameOrigin = $nextUri.Scheme -eq $BaseUri.Scheme -and $nextUri.Port -eq $BaseUri.Port -and
                            [string]::Equals($nextHost, $BaseUri.DnsSafeHost, [StringComparison]::OrdinalIgnoreCase)
                        $githubAsset = $githubReleases -and $nextUri.Scheme -eq 'https' -and $nextUri.Port -eq 443 -and (
                            [string]::Equals($nextHost, 'objects.githubusercontent.com', [StringComparison]::OrdinalIgnoreCase) -or
                            [string]::Equals($nextHost, 'release-assets.githubusercontent.com', [StringComparison]::OrdinalIgnoreCase))
                        if (-not $sameOrigin -and -not $githubAsset) {
                            throw 'The release server redirected the download outside the configured release origin.'
                        }
                        $Uri = $nextUri
                        continue
                    }
                    if ($status -ne 200) {
                        throw "The release server returned HTTP $status for $([IO.Path]::GetFileName($Uri.AbsolutePath))."
                    }
                    if ($response.Content.Headers.ContentLength -gt $MaxBytes) {
                        throw 'The release asset exceeds the download size limit.'
                    }

                    $streamTask = $response.Content.ReadAsStreamAsync()
                    $streamTask.Wait($deadline.Token)
                    $source = $streamTask.GetAwaiter().GetResult()
                    $buffer = [byte[]]::new(64KB)
                    $totalBytes = 0L
                    while ($true) {
                        $read = $source.ReadAsync($buffer, 0, $buffer.Length, $deadline.Token)
                        $read.Wait($deadline.Token)
                        $count = $read.GetAwaiter().GetResult()
                        if ($count -eq 0) {
                            break
                        }
                        $totalBytes += $count
                        if ($totalBytes -gt $MaxBytes) {
                            throw 'The release asset exceeds the download size limit.'
                        }
                        $Destination.Write($buffer, 0, $count)
                    }
                    return $Uri
                } finally {
                    $response.Dispose()
                }
            }
        } catch {
            if ($deadline.IsCancellationRequested) {
                throw 'The Bruny release download timed out.'
            }
            throw
        } finally {
            $deadline.Dispose()
        }
    }

    function Get-BrunyReleaseHash([byte[]] $Checksums, [string] $Asset) {
        $utf8 = [Text.UTF8Encoding]::new($false, $true)
        $manifest = $utf8.GetString($Checksums).Replace("`r`n", "`n")
        if ($manifest.EndsWith("`n")) {
            $manifest = $manifest.Substring(0, $manifest.Length - 1)
        }
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $hash = $null
        foreach ($line in $manifest.Split("`n")) {
            if ($line -cnotmatch '\A([0-9A-Fa-f]{64})  ([A-Za-z0-9][A-Za-z0-9._-]*)\z') {
                throw 'Each SHA256SUMS entry must contain a 64-digit SHA-256 hash and a release asset filename separated by two spaces.'
            }
            $name = $Matches[2]
            if (-not $seen.Add($name)) {
                throw "SHA256SUMS contains a duplicate entry for $name."
            }
            if ($name -ceq $Asset) {
                $hash = $Matches[1]
            }
        }
        if ($null -eq $hash) {
            throw "SHA256SUMS does not contain an entry for $Asset."
        }
        return $hash
    }

    function Get-BrunySha256([IO.Stream] $Stream) {
        $sha256 = [Security.Cryptography.SHA256]::Create()
        try {
            return [BitConverter]::ToString($sha256.ComputeHash($Stream)).Replace('-', '').ToLowerInvariant()
        } finally {
            $sha256.Dispose()
        }
    }

    function Initialize-BrunyOwnedFile {
        if ('BrunyInstaller.OwnedFile' -as [type]) {
            return
        }
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Win32.SafeHandles;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace BrunyInstaller {
    public sealed class OwnedFile : IDisposable {
        private const uint GenericRead = 0x80000000;
        private const uint GenericWrite = 0x40000000;
        private const uint DeleteAccess = 0x10000;
        private const uint ReadAttributes = 0x80;
        private const uint ShareRead = 1;
        private const uint ShareWrite = 2;
        private const uint CreateNew = 1;
        private const uint OpenExistingFile = 3;
        private const uint BackupSemantics = 0x02000000;
        private const uint OpenReparsePoint = 0x00200000;
        private const uint DirectoryAttribute = 0x10;
        private const uint ReparsePointAttribute = 0x400;
        private const int FileRenameInfo = 3;
        private const int FileDispositionInfo = 4;
        private const int TrustENoSignature = unchecked((int)0x800b0100);

        private readonly SafeFileHandle handle;
        public FileStream Stream { get; private set; }

        private OwnedFile(SafeFileHandle handle, FileAccess access) {
            this.handle = handle;
            Stream = new FileStream(handle, access);
        }

        public static OwnedFile Create(string path) {
            var handle = CreateFileW(NativePath(path), GenericRead | GenericWrite | DeleteAccess,
                ShareRead, IntPtr.Zero, CreateNew, OpenReparsePoint, IntPtr.Zero);
            if (handle.IsInvalid) {
                throw LastError("Creating " + path);
            }
            try {
                return new OwnedFile(handle, FileAccess.ReadWrite);
            } catch {
                MarkForDeletion(handle);
                handle.Dispose();
                throw;
            }
        }

        public static OwnedFile OpenExisting(string path) {
            var handle = CreateFileW(NativePath(path), GenericRead | DeleteAccess,
                ShareRead, IntPtr.Zero, OpenExistingFile, OpenReparsePoint, IntPtr.Zero);
            if (handle.IsInvalid) {
                int error = Marshal.GetLastWin32Error();
                if (error == 2) { // ERROR_FILE_NOT_FOUND
                    return null;
                }
                throw FileError("Opening " + path, error);
            }
            try {
                if ((FileInfo(handle).Attributes & (DirectoryAttribute | ReparsePointAttribute)) != 0) {
                    throw new IOException("Expected a regular executable at " + path);
                }
                return new OwnedFile(handle, FileAccess.Read);
            } catch {
                handle.Dispose();
                throw;
            }
        }

        public static SafeFileHandle PinDirectory(string path) {
            string expected = NativePath(path);
            var handle = CreateFileW(expected, ReadAttributes, ShareRead | ShareWrite, IntPtr.Zero,
                OpenExistingFile, BackupSemantics | OpenReparsePoint, IntPtr.Zero);
            if (handle.IsInvalid) {
                throw LastError("Opening installation directory " + path);
            }
            try {
                var finalPath = new StringBuilder(32768);
                uint length = GetFinalPathNameByHandleW(handle, finalPath, (uint)finalPath.Capacity, 0);
                if (length == 0) {
                    throw LastError("Resolving installation directory " + path);
                }
                if ((FileInfo(handle).Attributes & (DirectoryAttribute | ReparsePointAttribute)) != DirectoryAttribute ||
                    length >= finalPath.Capacity ||
                    !String.Equals(expected.TrimEnd('\\'), finalPath.ToString().TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) {
                    throw new IOException("The installation directory moved or resolves through a link: " + path);
                }
                return handle;
            } catch {
                handle.Dispose();
                throw;
            }
        }

        public void Publish(string path) {
            byte[] name = Encoding.Unicode.GetBytes(NativePath(path) + "\0");
            // FILE_RENAME_INFO aligns RootDirectory to a pointer, then stores the inline UTF-16 name.
            int lengthOffset = 2 * IntPtr.Size;
            int nameOffset = lengthOffset + sizeof(uint);
            int size = nameOffset + name.Length;
            IntPtr info = Marshal.AllocHGlobal(size);
            try {
                Marshal.WriteInt32(info, 0);
                Marshal.WriteIntPtr(info, IntPtr.Size, IntPtr.Zero);
                Marshal.WriteInt32(info, lengthOffset, name.Length - sizeof(char));
                Marshal.Copy(name, 0, IntPtr.Add(info, nameOffset), name.Length);
                if (!SetFileInformationByHandle(handle, FileRenameInfo, info, (uint)size)) {
                    throw LastError("Renaming the executable to " + path);
                }
            } finally {
                Marshal.FreeHGlobal(info);
            }
        }

        public bool TryMarkForDeletion() {
            return MarkForDeletion(handle);
        }

        private static bool MarkForDeletion(SafeFileHandle handle) {
            byte deleteFile = 1;
            return SetDisposition(handle, FileDispositionInfo, ref deleteFile, 1);
        }

        public string Identity() {
            var info = FileInfo(handle);
            return String.Format(CultureInfo.InvariantCulture, "{0:x8}{1:x8}{2:x8}",
                info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow);
        }

        public sealed class Signature {
            public int Status { get; private set; }
            public string Publisher { get; private set; }
            public bool IsUnsigned { get; private set; }

            internal Signature(int status, string publisher, bool isUnsigned) {
                Status = status;
                Publisher = publisher;
                IsUnsigned = isUnsigned;
            }
        }

        public Signature VerifySignature(string path, bool offline) {
            const uint WtdUiNone = 2;
            const uint WtdRevokeWholeChain = 1;
            const uint WtdChoiceFile = 1;
            const uint WtdStateActionVerify = 1;
            const uint WtdStateActionClose = 2;
            const uint WtdRevocationCheckNone = 0x10;
            const uint WtdRevocationCheckChainExcludeRoot = 0x80;
            const uint WtdCacheOnlyUrlRetrieval = 0x1000;
            const uint WtdDisableMd2Md4 = 0x2000;
            var action = new Guid("00aac56b-cd44-11d0-8cc2-00c04fc295ee");
            IntPtr pathPointer = Marshal.StringToHGlobalUni(NativePath(path));
            IntPtr filePointer = IntPtr.Zero;
            try {
                var file = new WinTrustFileInfo {
                    Size = (uint)Marshal.SizeOf(typeof(WinTrustFileInfo)),
                    Path = pathPointer,
                    File = handle.DangerousGetHandle()
                };
                filePointer = Marshal.AllocHGlobal((int)file.Size);
                Marshal.StructureToPtr(file, filePointer, false);
                var trust = new WinTrustData {
                    Size = (uint)Marshal.SizeOf(typeof(WinTrustData)),
                    UIChoice = WtdUiNone,
                    RevocationChecks = offline ? 0 : WtdRevokeWholeChain,
                    UnionChoice = WtdChoiceFile,
                    FileInfo = filePointer,
                    StateAction = WtdStateActionVerify,
                    ProviderFlags = WtdDisableMd2Md4 | (offline
                        ? WtdCacheOnlyUrlRetrieval | WtdRevocationCheckNone
                        : WtdRevocationCheckChainExcludeRoot)
                };
                int status;
                string publisher;
                try {
                    status = WinVerifyTrust(new IntPtr(-1), ref action, ref trust);
                    publisher = status == 0 ? PublisherSubject(trust.StateData) : null;
                } finally {
                    trust.StateAction = WtdStateActionClose;
                    WinVerifyTrust(new IntPtr(-1), ref action, ref trust);
                    GC.KeepAlive(handle);
                }
                return new Signature(status, publisher, status == TrustENoSignature && HasNoCertificateTable());
            } finally {
                Marshal.FreeHGlobal(filePointer);
                Marshal.FreeHGlobal(pathPointer);
            }
        }

        private bool HasNoCertificateTable() {
            // WinVerifyTrust can return TRUST_E_NOSIGNATURE for a malformed embedded signature.
            long originalPosition = Stream.Position;
            try {
                using (var pe = new BinaryReader(Stream, Encoding.UTF8, true)) {
                    Stream.Position = 0;
                    if (Stream.Length < 64 || pe.ReadUInt16() != 0x5a4d) { // MZ
                        return false;
                    }
                    Stream.Position = 0x3c;
                    uint peOffset = pe.ReadUInt32();
                    long optionalHeader = peOffset + 24L;
                    if (peOffset < 64 || optionalHeader > Stream.Length) {
                        return false;
                    }
                    Stream.Position = peOffset;
                    if (pe.ReadUInt32() != 0x00004550) { // PE\0\0
                        return false;
                    }
                    Stream.Position = peOffset + 20L;
                    ushort optionalSize = pe.ReadUInt16();
                    if (optionalSize < sizeof(ushort) || optionalHeader + optionalSize > Stream.Length) {
                        return false;
                    }
                    Stream.Position = optionalHeader;
                    ushort magic = pe.ReadUInt16();
                    int dataDirectories = magic == 0x10b ? 96 : magic == 0x20b ? 112 : 0;
                    const int SecurityDirectory = 4;
                    int certificateTable = dataDirectories + SecurityDirectory * 2 * sizeof(uint);
                    if (dataDirectories == 0 || optionalSize < certificateTable + 2 * sizeof(uint)) {
                        return false;
                    }
                    Stream.Position = optionalHeader + certificateTable;
                    return pe.ReadUInt32() == 0 && pe.ReadUInt32() == 0;
                }
            } finally {
                Stream.Position = originalPosition;
            }
        }

        private static string PublisherSubject(IntPtr state) {
            if (state == IntPtr.Zero) {
                return null;
            }
            IntPtr data = WTHelperProvDataFromStateData(state);
            IntPtr signer = data == IntPtr.Zero ? IntPtr.Zero : WTHelperGetProvSignerFromChain(data, 0, false, 0);
            IntPtr cert = signer == IntPtr.Zero ? IntPtr.Zero : WTHelperGetProvCertFromChain(signer, 0);
            if (cert == IntPtr.Zero) {
                return null;
            }
            // CRYPT_PROVIDER_CERT starts with a DWORD size followed by PCCERT_CONTEXT.
            IntPtr context = Marshal.ReadIntPtr(cert, IntPtr.Size);
            if (context == IntPtr.Zero) {
                return null;
            }
            using (var certificate = new X509Certificate2(context)) {
                return Convert.ToBase64String(certificate.SubjectName.RawData);
            }
        }

        public void Dispose() {
            Stream.Dispose();
        }

        private static string NativePath(string path) {
            if (path.StartsWith(@"\\?\", StringComparison.Ordinal)) {
                return path;
            }
            return path.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + path.Substring(2) : @"\\?\" + path;
        }

        private static ByHandleFileInformation FileInfo(SafeFileHandle handle) {
            ByHandleFileInformation info;
            if (!GetFileInformationByHandle(handle, out info)) {
                throw LastError("Reading file information");
            }
            return info;
        }

        private static IOException LastError(string operation) {
            return FileError(operation, Marshal.GetLastWin32Error());
        }

        private static IOException FileError(string operation, int code) {
            var error = new Win32Exception(code);
            return new IOException(operation + ": " + error.Message, error);
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ByHandleFileInformation {
            public uint Attributes;
            public System.Runtime.InteropServices.ComTypes.FILETIME CreationTime, LastAccessTime, LastWriteTime;
            public uint VolumeSerialNumber, FileSizeHigh, FileSizeLow, NumberOfLinks, FileIndexHigh, FileIndexLow;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WinTrustFileInfo {
            public uint Size;
            public IntPtr Path, File, KnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WinTrustData {
            public uint Size;
            public IntPtr PolicyCallbackData, SIPClientData;
            public uint UIChoice, RevocationChecks, UnionChoice;
            public IntPtr FileInfo;
            public uint StateAction;
            public IntPtr StateData, URLReference;
            public uint ProviderFlags, UIContext;
            public IntPtr SignatureSettings;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
            IntPtr security, uint creation, uint flags, IntPtr template);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint length, uint flags);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool SetFileInformationByHandle(SafeFileHandle file, int informationClass, IntPtr data, uint size);

        [DllImport("kernel32.dll", EntryPoint = "SetFileInformationByHandle", ExactSpelling = true, SetLastError = true)]
        private static extern bool SetDisposition(SafeFileHandle file, int informationClass, ref byte deleteFile, uint size);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle file, out ByHandleFileInformation info);

        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref WinTrustData data);

        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);

        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr data, uint index, bool counterSigner, uint counterIndex);

        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer, uint index);
    }
}
'@
    }

    function Add-BrunyPathEntry([string] $PathValue, [string] $Directory) {
        $target = $Directory.TrimEnd('\')
        foreach ($entry in $PathValue.Split(';')) {
            $expanded = [Environment]::ExpandEnvironmentVariables($entry.Trim('"')).TrimEnd('\')
            if ([string]::Equals($expanded, $target, [StringComparison]::OrdinalIgnoreCase)) {
                return $PathValue
            }
        }
        if (-not $PathValue -or $PathValue.EndsWith(';')) {
            return $PathValue + $Directory
        }
        return "$PathValue;$Directory"
    }

    function Send-BrunyEnvironmentChange {
        if (-not ('BrunyInstaller.EnvironmentChange' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Threading.Tasks;

namespace BrunyInstaller {
    public static class EnvironmentChange {
        [DllImport("user32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern IntPtr SendMessageTimeoutW(IntPtr window, uint message,
            UIntPtr wParam, string lParam, uint flags, uint timeout, out UIntPtr result);

        public static void Broadcast() {
            const int HWND_BROADCAST = 0xffff;
            const uint WM_SETTINGCHANGE = 0x001a;
            const uint SMTO_ABORTIFHUNG = 0x0002;

            // The native timeout applies to each recipient. Bound the caller's total wait too.
            Task.Run(() => {
                UIntPtr result;
                SendMessageTimeoutW(new IntPtr(HWND_BROADCAST), WM_SETTINGCHANGE,
                    UIntPtr.Zero, "Environment", SMTO_ABORTIFHUNG, 1000, out result);
            }).Wait(1500);
        }
    }
}
'@
        }
        [BrunyInstaller.EnvironmentChange]::Broadcast()
    }

    function Test-BrunyInWsl {
        $wsl = Join-Path $env:SystemRoot 'Sysnative\wsl.exe'
        if (-not [IO.File]::Exists($wsl)) {
            $wsl = Join-Path $env:SystemRoot 'System32\wsl.exe'
        }
        if (-not [IO.File]::Exists($wsl)) {
            return $false
        }

        $start = [Diagnostics.ProcessStartInfo]::new($wsl)
        $start.Arguments = '-e sh -c "command -v bruny >/dev/null 2>&1 || test -x ~/.local/bin/bruny"'
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $process = $null
        try {
            $process = [Diagnostics.Process]::Start($start)
            if ($process.WaitForExit(4000)) {
                return $process.ExitCode -eq 0
            }
            $process.Kill()
            return $false
        } catch {
            return $false
        } finally {
            if ($null -ne $process) {
                $process.Dispose()
            }
        }
    }

    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        throw 'Run this installer in PowerShell on Windows.'
    }
    $processor = $env:PROCESSOR_ARCHITEW6432
    if (-not $processor) {
        $processor = $env:PROCESSOR_ARCHITECTURE
    }
    $architecture = switch ($processor) {
        AMD64 { 'amd64' }
        ARM64 { 'arm64' }
        default { throw "Bruny for Windows supports AMD64 and ARM64. Detected architecture: '$processor'." }
    }
    if ([string]::IsNullOrWhiteSpace($BaseUrl)) {
        $BaseUrl = 'https://github.com/kyzer1023/bruny-windows-cli/releases/latest/download'
    }
    if ([string]::IsNullOrWhiteSpace($InstallDir)) {
        $InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\bruny'
    }
    $baseUri = $null
    if (-not [Uri]::TryCreate($BaseUrl, [UriKind]::Absolute, [ref] $baseUri) -or
        $baseUri.Query -or $baseUri.Fragment) {
        throw 'The release base URL must be absolute and have no query or fragment.'
    }
    Assert-BrunyDownloadUri $baseUri
    $InstallDir = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InstallDir))
    if ($InstallDir.Contains(';')) {
        throw 'Choose an installation directory without a semicolon so it can be added to PATH.'
    }
    if ($InstallDir.Contains('%')) {
        throw 'Choose an installation directory without a percent sign so it can be added to PATH.'
    }

    [void] [IO.Directory]::CreateDirectory($InstallDir)
    $asset = "bruny-windows-$architecture.exe"
    $exe = Join-Path $InstallDir 'bruny.exe'
    $stage = Join-Path $InstallDir ('.bruny-install-' + [Guid]::NewGuid().ToString('N'))
    $download = "$stage.exe"

    Initialize-BrunyOwnedFile
    Add-Type -AssemblyName System.Net.Http
    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $handler.UseCookies = $false
    $handler.UseDefaultCredentials = $false
    # Loopback fixtures must connect directly, including on machines with a system proxy.
    $handler.UseProxy = $baseUri.Scheme -eq 'https'
    $client = [System.Net.Http.HttpClient]::new($handler)
    $desktopPowerShell = $PSVersionTable.PSEdition -eq 'Desktop'
    $originalProtocol = [Net.ServicePointManager]::SecurityProtocol
    $installDirectory = $null
    $staged = $null
    $published = $false
    try {
        if ($desktopPowerShell) {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        }
        $installDirectory = [BrunyInstaller.OwnedFile]::PinDirectory($InstallDir)
        $manifest = [IO.MemoryStream]::new()
        try {
            $manifestUri = Save-BrunyReleaseAsset $client $baseUri 'SHA256SUMS' $manifest 1MB
            $expected = Get-BrunyReleaseHash $manifest.ToArray() $asset
        } finally {
            $manifest.Dispose()
        }
        $staged = [BrunyInstaller.OwnedFile]::Create($download)
        $assetUri = Save-BrunyReleaseAsset $client $baseUri $asset $staged.Stream 256MB
        $staged.Stream.Flush($true)
        $staged.Stream.Position = 0
        $actual = Get-BrunySha256 $staged.Stream
        if ($actual -ne $expected) {
            throw "SHA-256 checksum mismatch for $asset. Try downloading the release again."
        }
        $localRelease = $baseUri.Scheme -eq 'http' -and $baseUri.IsLoopback -and
            $manifestUri.Scheme -eq 'http' -and $manifestUri.IsLoopback -and
            $assetUri.Scheme -eq 'http' -and $assetUri.IsLoopback
        $signature = $staged.VerifySignature($download, $localRelease)
        if (-not $signature.Publisher -and -not ($localRelease -and $signature.IsUnsigned)) {
            throw ('The Bruny release requires a trusted Authenticode signature (WinVerifyTrust 0x{0:x8}).' -f $signature.Status)
        }

        # Share the per-user lock with bruny update to protect both the executable and user PATH.
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            $mutex = [Threading.Mutex]::new($false, "Global\Bruny.WindowsCli.Install.$($identity.User.Value)")
        } finally {
            $identity.Dispose()
        }
        $ownsMutex = $false
        try {
            try {
                $ownsMutex = $mutex.WaitOne([TimeSpan]::FromSeconds(30))
            } catch [Threading.AbandonedMutexException] {
                $ownsMutex = $true
            }
            if (-not $ownsMutex) {
                throw 'Another Bruny installer is still running. Try again after it finishes.'
            }

            $envKey = Get-Item -LiteralPath $EnvRegPath
            if ($envKey -isnot [Microsoft.Win32.RegistryKey]) {
                throw "The environment path '$EnvRegPath' must be a registry key."
            }
            $writeKey = $null
            try {
                $oldPath = $envKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if ($oldPath -isnot [string]) {
                    throw "The Path value under '$EnvRegPath' must be a registry string."
                }
                $newPath = Add-BrunyPathEntry $oldPath $InstallDir
                $pathChanged = $newPath -cne $oldPath -or
                    $envKey.GetValueKind('Path') -ne [Microsoft.Win32.RegistryValueKind]::ExpandString
                if ($pathChanged) {
                    $writeKey = $envKey.OpenSubKey('', $true)
                    if ($null -eq $writeKey) {
                        throw "Could not open '$EnvRegPath' for writing."
                    }
                }

                $previous = [BrunyInstaller.OwnedFile]::OpenExisting($exe)
                $previousExe = $null
                $owner = $null
                $backedUp = $false
                $committed = $false
                $recorded = $false
                try {
                    if ($null -ne $previous) {
                        $previousSignature = $previous.VerifySignature($exe, $localRelease)
                        if (-not $previousSignature.IsUnsigned) {
                            if (-not $previousSignature.Publisher) {
                                throw ('The installed executable has an invalid Authenticode signature (WinVerifyTrust 0x{0:x8}).' -f $previousSignature.Status)
                            }
                            if ($signature.IsUnsigned) {
                                throw 'An unsigned Bruny release cannot replace a signed installation.'
                            }
                            if ($signature.Publisher -cne $previousSignature.Publisher) {
                                throw 'The Bruny release signer does not match the installed publisher.'
                            }
                        }

                        $previous.Stream.Position = 0
                        $digest = Get-BrunySha256 $previous.Stream
                        $size = $previous.Stream.Position.ToString([Globalization.CultureInfo]::InvariantCulture)
                        $record = [Text.Encoding]::ASCII.GetBytes("$($previous.Identity()) $size $digest")

                        $previousExe = "$exe.old-$([Guid]::NewGuid().ToString('N'))"
                        $owner = [BrunyInstaller.OwnedFile]::Create("$previousExe.bruny-owner")
                        $previous.Publish($previousExe)
                        $backedUp = $true
                    }
                    $staged.Publish($exe)
                    $published = $true
                    if ($pathChanged) {
                        $writeKey.SetValue('Path', $newPath, [Microsoft.Win32.RegistryValueKind]::ExpandString)
                    }
                    $committed = $true
                } catch {
                    $failure = $_
                    try {
                        if ($published) {
                            if (-not $staged.TryMarkForDeletion()) {
                                throw 'Could not remove the newly published executable.'
                            }
                            $staged.Dispose()
                            $staged = $null
                        }
                        if ($backedUp) {
                            $previous.Publish($exe)
                            $backedUp = $false
                        }
                    } catch {
                        $backup = if ($backedUp) { " The previous executable is at '$previousExe'." }
                        throw "Installation failed: $($failure.Exception.Message) Rollback failed: $($_.Exception.Message)$backup"
                    }
                    throw $failure
                } finally {
                    if ($null -ne $previous) {
                        if ($committed -and $backedUp -and -not $previous.TryMarkForDeletion()) {
                            # Authorize cleanup only after the new executable and PATH are committed.
                            try {
                                $owner.Stream.Write($record, 0, $record.Length)
                                $owner.Stream.Flush($true)
                                $recorded = $true
                            } catch {
                                Write-Warning "Could not record the backup at '$previousExe' for automatic cleanup." -WarningAction Continue
                            }
                        }
                        $previous.Dispose()
                    }
                    if ($null -ne $owner) {
                        if (-not $recorded) {
                            [void] $owner.TryMarkForDeletion()
                        }
                        $owner.Dispose()
                    }
                }
                $env:Path = Add-BrunyPathEntry $env:Path $InstallDir
            } finally {
                if ($null -ne $writeKey) {
                    $writeKey.Dispose()
                }
                $envKey.Dispose()
            }
        } finally {
            if ($ownsMutex) {
                $mutex.ReleaseMutex()
            }
            $mutex.Dispose()
        }
    } finally {
        if ($desktopPowerShell) {
            [Net.ServicePointManager]::SecurityProtocol = $originalProtocol
        }
        $client.Dispose()
        if ($null -ne $staged) {
            if (-not $published) {
                [void] $staged.TryMarkForDeletion()
            }
            $staged.Dispose()
        }
        if ($null -ne $installDirectory) {
            $installDirectory.Dispose()
        }
    }

    if ($pathChanged -and -not $SkipBroadcast) {
        try {
            Send-BrunyEnvironmentChange
        } catch {
            Write-Warning 'The user PATH was saved. Open a new terminal if other applications do not pick it up.'
        }
    }
    if (-not $SkipWSLCheck -and (Test-BrunyInWsl)) {
        Write-Warning 'Bruny is also installed in your default WSL distribution. Windows and WSL use separate home directories and Bruny logins.'
    }
    Write-Output "Installed Bruny to $exe"
    try {
        & $exe version
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "bruny version exited with code $LASTEXITCODE."
        }
    } catch {
        Write-Warning "Could not read the installed Bruny version: $($_.Exception.Message)"
    }
    Write-Output 'Next step: bruny login'
}
