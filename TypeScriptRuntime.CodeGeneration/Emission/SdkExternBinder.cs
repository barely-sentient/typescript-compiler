using System.Runtime.InteropServices;

namespace TypeScriptRuntime.CodeGeneration;

/// <summary>Failure to resolve an SDK extern, naming the missing symbol (TR-015-B).</summary>
/// <param name="symbolName">The extern name that could not be resolved.</param>
/// <param name="message">Why resolution failed.</param>
/// <param name="innerException">Underlying loader/resolver failure, when any.</param>
public sealed class SdkExternException(string symbolName, string message, Exception? innerException = null)
    : Exception(message, innerException)
{
    /// <summary>The extern name that could not be resolved.</summary>
    public string SymbolName { get; } = symbolName;
}

/// <summary>Catalogue entry for one extern: the DLL and export it binds to.</summary>
/// <param name="Name">The extern name generated code references.</param>
/// <param name="DllName">Library the export lives in (e.g. "kernel32.dll").</param>
/// <param name="ExportName">Exported symbol name within that library.</param>
public sealed record SdkExternInfo(string Name, string DllName, string ExportName);

/// <summary>
/// Resolves standard SDK extern names to real native function pointers
/// (TR-015). The catalogue is the standard Windows kernel32 set available to
/// generated code; hosts may register additional externs. Resolutions are
/// cached per binder, so repeated references to one extern return the same
/// pointer (TR-015-C). Unknown names and unresolvable exports fail with
/// <see cref="SdkExternException"/> naming the symbol (TR-015-B). Invocation
/// through bound pointers is TR-016.
/// </summary>
public sealed class SdkExternBinder
{
    private readonly Dictionary<string, (string DllName, string ExportName)> _catalogue = new(StringComparer.Ordinal)
    {
        ["ExitProcess"] = ("kernel32.dll", "ExitProcess"),
        ["Sleep"] = ("kernel32.dll", "Sleep"),
        ["GetCurrentProcessId"] = ("kernel32.dll", "GetCurrentProcessId"),
        // Signal prims (TR-063): console control handler + cross-process kill.
        ["SetConsoleCtrlHandler"] = ("kernel32.dll", "SetConsoleCtrlHandler"),
        ["OpenProcess"] = ("kernel32.dll", "OpenProcess"),
        ["TerminateProcess"] = ("kernel32.dll", "TerminateProcess"),
        // child_process prims (TR-062): process creation + anonymous pipes.
        ["CreateProcessW"] = ("kernel32.dll", "CreateProcessW"),
        ["CreatePipe"] = ("kernel32.dll", "CreatePipe"),
        ["SetHandleInformation"] = ("kernel32.dll", "SetHandleInformation"),
        ["WaitForSingleObject"] = ("kernel32.dll", "WaitForSingleObject"),
        ["GetExitCodeProcess"] = ("kernel32.dll", "GetExitCodeProcess"),
        ["PeekNamedPipe"] = ("kernel32.dll", "PeekNamedPipe"),
        // dgram prims (TR-064): UDP sendto/recvfrom over Winsock.
        ["sendto"] = ("ws2_32.dll", "sendto"),
        ["recvfrom"] = ("ws2_32.dll", "recvfrom"),
        ["getnameinfo"] = ("ws2_32.dll", "getnameinfo"),
        ["GetCurrentThreadId"] = ("kernel32.dll", "GetCurrentThreadId"),
        ["GetTickCount64"] = ("kernel32.dll", "GetTickCount64"),
        // os prims (TR-066): system info memory/processors/version/hostname/cpu model.
        ["GetSystemInfo"] = ("kernel32.dll", "GetSystemInfo"),
        ["GlobalMemoryStatusEx"] = ("kernel32.dll", "GlobalMemoryStatusEx"),
        ["GetComputerNameW"] = ("kernel32.dll", "GetComputerNameW"),
        ["GetCurrentDirectoryW"] = ("kernel32.dll", "GetCurrentDirectoryW"),
        ["RtlGetVersion"] = ("ntdll.dll", "RtlGetVersion"),
        ["RegOpenKeyExW"] = ("advapi32.dll", "RegOpenKeyExW"),
        ["RegQueryValueExW"] = ("advapi32.dll", "RegQueryValueExW"),
        ["RegCloseKey"] = ("advapi32.dll", "RegCloseKey"),
        ["GetLastError"] = ("kernel32.dll", "GetLastError"),
        ["OutputDebugStringA"] = ("kernel32.dll", "OutputDebugStringA"),
        ["QueryPerformanceCounter"] = ("kernel32.dll", "QueryPerformanceCounter"),
        ["VirtualAlloc"] = ("kernel32.dll", "VirtualAlloc"),
        ["GetStdHandle"] = ("kernel32.dll", "GetStdHandle"),
        ["WriteConsoleW"] = ("kernel32.dll", "WriteConsoleW"),
        ["WideCharToMultiByte"] = ("kernel32.dll", "WideCharToMultiByte"),
        ["WriteFile"] = ("kernel32.dll", "WriteFile"),
        ["CreateFileW"] = ("kernel32.dll", "CreateFileW"),
        ["ReadFile"] = ("kernel32.dll", "ReadFile"),
        ["CloseHandle"] = ("kernel32.dll", "CloseHandle"),
        ["GetFileSizeEx"] = ("kernel32.dll", "GetFileSizeEx"),
        ["MultiByteToWideChar"] = ("kernel32.dll", "MultiByteToWideChar"),
        ["GetFileAttributesW"] = ("kernel32.dll", "GetFileAttributesW"),
        ["GetFileAttributesExW"] = ("kernel32.dll", "GetFileAttributesExW"),
        ["FindFirstFileW"] = ("kernel32.dll", "FindFirstFileW"),
        ["FindNextFileW"] = ("kernel32.dll", "FindNextFileW"),
        ["FindClose"] = ("kernel32.dll", "FindClose"),
        ["CreateDirectoryW"] = ("kernel32.dll", "CreateDirectoryW"),
        ["DeleteFileW"] = ("kernel32.dll", "DeleteFileW"),
        ["RemoveDirectoryW"] = ("kernel32.dll", "RemoveDirectoryW"),
        ["GetCommandLineW"] = ("kernel32.dll", "GetCommandLineW"),
        ["CommandLineToArgvW"] = ("shell32.dll", "CommandLineToArgvW"),
        ["GetEnvironmentVariableW"] = ("kernel32.dll", "GetEnvironmentVariableW"),
        ["snprintf"] = ("msvcrt.dll", "_snprintf"), // ucrtbase has no plain snprintf export
        ["strtod"] = ("ucrtbase.dll", "strtod"),
        // Winsock (TR-054): http server/client socket layer.
        ["WSAStartup"] = ("ws2_32.dll", "WSAStartup"),
        ["WSACleanup"] = ("ws2_32.dll", "WSACleanup"),
        ["socket"] = ("ws2_32.dll", "socket"),
        ["bind"] = ("ws2_32.dll", "bind"),
        ["listen"] = ("ws2_32.dll", "listen"),
        ["accept"] = ("ws2_32.dll", "accept"),
        ["closesocket"] = ("ws2_32.dll", "closesocket"),
        ["shutdown"] = ("ws2_32.dll", "shutdown"),
        ["setsockopt"] = ("ws2_32.dll", "setsockopt"),
        ["getsockname"] = ("ws2_32.dll", "getsockname"),
        ["select"] = ("ws2_32.dll", "select"),
        ["recv"] = ("ws2_32.dll", "recv"),
        ["send"] = ("ws2_32.dll", "send"),
        ["connect"] = ("ws2_32.dll", "connect"),
        ["WSAGetLastError"] = ("ws2_32.dll", "WSAGetLastError"),
        ["getaddrinfo"] = ("ws2_32.dll", "getaddrinfo"),
        ["freeaddrinfo"] = ("ws2_32.dll", "freeaddrinfo"),
        ["inet_addr"] = ("ws2_32.dll", "inet_addr"),
        ["inet_ntop"] = ("ws2_32.dll", "inet_ntop"),
        // WinHTTP (TR-056): https client transport.
        ["WinHttpOpen"] = ("winhttp.dll", "WinHttpOpen"),
        ["WinHttpConnect"] = ("winhttp.dll", "WinHttpConnect"),
        ["WinHttpOpenRequest"] = ("winhttp.dll", "WinHttpOpenRequest"),
        ["WinHttpSendRequest"] = ("winhttp.dll", "WinHttpSendRequest"),
        ["WinHttpReceiveResponse"] = ("winhttp.dll", "WinHttpReceiveResponse"),
        ["WinHttpReadData"] = ("winhttp.dll", "WinHttpReadData"),
        ["WinHttpWriteData"] = ("winhttp.dll", "WinHttpWriteData"),
        ["WinHttpCloseHandle"] = ("winhttp.dll", "WinHttpCloseHandle"),
        ["WinHttpQueryHeaders"] = ("winhttp.dll", "WinHttpQueryHeaders"),
        ["WinHttpCrackUrl"] = ("winhttp.dll", "WinHttpCrackUrl"),
        ["WinHttpSetTimeouts"] = ("winhttp.dll", "WinHttpSetTimeouts"),
        ["WinHttpQueryDataAvailable"] = ("winhttp.dll", "WinHttpQueryDataAvailable"),
        ["WinHttpSetOption"] = ("winhttp.dll", "WinHttpSetOption"),
        ["GetLastError"] = ("kernel32.dll", "GetLastError"),
        // Schannel (TR-057): TLS server termination (credentials, handshake,
        // record encrypt/decrypt) behind the tls provider.
        ["AcquireCredentialsHandleW"] = ("secur32.dll", "AcquireCredentialsHandleW"),
        ["FreeCredentialsHandle"] = ("secur32.dll", "FreeCredentialsHandle"),
        ["AcceptSecurityContext"] = ("secur32.dll", "AcceptSecurityContext"),
        ["DeleteSecurityContext"] = ("secur32.dll", "DeleteSecurityContext"),
        ["EncryptMessage"] = ("secur32.dll", "EncryptMessage"),
        ["DecryptMessage"] = ("secur32.dll", "DecryptMessage"),
        ["QueryContextAttributesW"] = ("secur32.dll", "QueryContextAttributesW"),
        ["ioctlsocket"] = ("ws2_32.dll", "ioctlsocket"),
        // CryptoAPI certificate handling for PFX credentials (TR-057-B).
        ["PFXImportCertStore"] = ("crypt32.dll", "PFXImportCertStore"),
        ["CertEnumCertificatesInStore"] = ("crypt32.dll", "CertEnumCertificatesInStore"),
        ["CertDuplicateCertificateContext"] = ("crypt32.dll", "CertDuplicateCertificateContext"),
        ["CertFreeCertificateContext"] = ("crypt32.dll", "CertFreeCertificateContext"),
        ["CertCloseStore"] = ("crypt32.dll", "CertCloseStore"),
        ["CryptStringToBinaryW"] = ("crypt32.dll", "CryptStringToBinaryW"),
        ["CryptStringToBinaryA"] = ("crypt32.dll", "CryptStringToBinaryA"),
        // Random bytes (TR-061): system RNG behind crypto.randomBytes.
        ["BCryptGenRandom"] = ("bcrypt.dll", "BCryptGenRandom"),
        ["BCryptOpenAlgorithmProvider"] = ("bcrypt.dll", "BCryptOpenAlgorithmProvider"),
    };
    private readonly Dictionary<string, IntPtr> _cache = new(StringComparer.Ordinal);
    private readonly Func<string, string, IntPtr> _exportResolver;

    /// <summary>Creates a binder over the standard catalogue (or a custom export resolver for tests/hosts).</summary>
    /// <param name="exportResolver">Optional (dll, export) → pointer override; defaults to NativeLibrary loading.</param>
    public SdkExternBinder(Func<string, string, IntPtr>? exportResolver = null)
    {
        _exportResolver = exportResolver ?? ResolveViaNativeLibrary;
    }

    /// <summary>Names of all externs this binder knows (standard catalogue + registrations).</summary>
    public IEnumerable<string> KnownExterns => _catalogue.Keys;

    /// <summary>Catalogue entry (DLL/export) for a known extern.</summary>
    /// <exception cref="SdkExternException">Unknown extern.</exception>
    public SdkExternInfo GetExternInfo(string externName)
    {
        ArgumentException.ThrowIfNullOrEmpty(externName);
        return _catalogue.TryGetValue(externName, out var entry)
            ? new SdkExternInfo(externName, entry.DllName, entry.ExportName)
            : throw new SdkExternException(externName,
                $"Unknown SDK extern '{externName}': no such standard SDK extern is registered in this binder.");
    }

    /// <summary>Register (or replace) an extern mapping, e.g. a host-provided SDK function.</summary>
    public void RegisterExtern(string name, string dllName, string exportName)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        ArgumentException.ThrowIfNullOrEmpty(dllName);
        ArgumentException.ThrowIfNullOrEmpty(exportName);
        _catalogue[name] = (dllName, exportName);
        _cache.Remove(name);
    }

    /// <summary>
    /// Resolve <paramref name="externName"/> to its native function pointer,
    /// returning the cached pointer on repeat references.
    /// </summary>
    /// <exception cref="SdkExternException">Unknown extern, or export could not be resolved.</exception>
    public IntPtr Resolve(string externName)
    {
        ArgumentException.ThrowIfNullOrEmpty(externName);
        if (_cache.TryGetValue(externName, out IntPtr cached)) return cached;
        if (!_catalogue.TryGetValue(externName, out var entry))
            throw new SdkExternException(externName,
                $"Unknown SDK extern '{externName}': no such standard SDK extern is registered in this binder.");

        IntPtr address;
        try
        {
            address = _exportResolver(entry.DllName, entry.ExportName);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            throw new SdkExternException(externName,
                $"SDK extern '{externName}' ({entry.DllName}!{entry.ExportName}) could not be resolved: {ex.Message}", ex);
        }
        if (address == IntPtr.Zero)
            throw new SdkExternException(externName,
                $"SDK extern '{externName}' ({entry.DllName}!{entry.ExportName}) resolved to a null address.");

        _cache[externName] = address;
        return address;
    }

    private static IntPtr ResolveViaNativeLibrary(string dllName, string exportName)
    {
        IntPtr handle = NativeLibrary.Load(dllName);
        return NativeLibrary.TryGetExport(handle, exportName, out IntPtr address) ? address : IntPtr.Zero;
    }
}
