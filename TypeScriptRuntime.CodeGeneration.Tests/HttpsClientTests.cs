using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Specman.Testing;
using TypeScriptRuntime.CodeGeneration;
using TypeScriptRuntime.IntermediateRepresentation;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>Node https client (TR-056): https.get/https.request over the
/// WinHTTP transport against a local SslStream TLS server (self-signed
/// CN=localhost cert with SAN). Covers default certificate validation
/// (cert installed in the CurrentUser root store), SNI/servername +
/// rejectUnauthorized:false tolerance for self-signed certs, the Linux
/// unsupported-target diagnostic, and loud failure on unsupported TLS
/// options. Client programs are compiled PEs sharing the fixed exe path +
/// serial collection with the http suites (one firewall identity).</summary>
[Collection("HttpServerSerial")]
public class HttpsClientTests
{
    private static readonly string ExePath =
        Path.Combine(Path.GetTempPath(), "tsrt-http-server.exe");

    private static byte[] EmitPe(string source) =>
        new CompilerDriver().EmitExecutable(
            new CompilerDriver().CompileModuleFromText(source),
            "windows");

    private static IrModule Lower(string source) =>
        new CompilerDriver().CompileModuleFromText(source);

    // One fixed test certificate for every run (created once, persisted
    // to a fixed temp path, reused) — no per-run generation or root-store
    // churn beyond installing/removing this one cert.
    private static readonly string TestPfxPath =
        Path.Combine(Path.GetTempPath(), "tsrt-https-test.pfx");
    private const string TestPfxPassword = "testpw";

    /// <summary>The shared self-signed CN=localhost server cert (SAN
    /// dns:localhost, CA:TRUE), loaded from the fixed persisted PFX
    /// (created on first use, regenerated only near expiry), re-imported
    /// so the key is persisted — SslStream rejects ephemeral CNG keys
    /// from CreateSelfSigned.</summary>
    private static X509Certificate2 CreateServerCert()
    {
        if (File.Exists(TestPfxPath))
        {
            var existing = new X509Certificate2(TestPfxPath, TestPfxPassword, X509KeyStorageFlags.Exportable);
            if (existing.NotAfter > DateTime.UtcNow.AddDays(30)) return existing;
            existing.Dispose();
        }
        using var rsa = RSA.Create(2048);
        var creq = new CertificateRequest(
            new X500DistinguishedName("CN=localhost"), rsa,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        creq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        creq.CertificateExtensions.Add(san.Build());
        using var tmp = creq.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(365));
        byte[] pfx = tmp.Export(X509ContentType.Pfx, TestPfxPassword);
        File.WriteAllBytes(TestPfxPath, pfx);
        return new X509Certificate2(pfx, TestPfxPassword, X509KeyStorageFlags.Exportable);
    }

    private static void InstallRootCert(X509Certificate2 cert)
    {
        using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        try
        {
            foreach (var existing in store.Certificates)
                if (existing.Thumbprint == cert.Thumbprint) store.Remove(existing);
            store.Add(cert);
        }
        finally { store.Close(); }
    }

    private static void RemoveRootCert(X509Certificate2 cert)
    {
        using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        try
        {
            foreach (var existing in store.Certificates)
                if (existing.Thumbprint == cert.Thumbprint) store.Remove(existing);
        }
        finally { store.Close(); }
    }

    private sealed class TlsServer : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly Task _task;
        public int Port { get; }
        public string? CapturedRequest { get; private set; }
        public string? CapturedSni { get; private set; }
        public string? ServerError { get; private set; }

        private TlsServer(TcpListener listener, Task task, int port)
        {
            _listener = listener;
            _task = task;
            Port = port;
        }

        public static TlsServer Start(X509Certificate2 cert, string response)
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            TlsServer? self = null;
            var task = Task.Run(() =>
            {
                try
                {
                    using var client = listener.AcceptTcpClient();
                    using var ssl = new SslStream(client.GetStream(), false);
                    var options = new SslServerAuthenticationOptions
                    {
                        ServerCertificateSelectionCallback = (_, host) =>
                        {
                            if (self is not null) self.CapturedSni = host;
                            return cert;
                        },
                        ClientCertificateRequired = false,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    };
                    ssl.AuthenticateAsServer(options);
                    ssl.ReadTimeout = 10000;
                    var ms = new MemoryStream();
                    byte[] buf = new byte[4096];
                    int n;
                    while (ms.Length < 65536 && (n = ssl.Read(buf, 0, buf.Length)) > 0)
                    {
                        ms.Write(buf, 0, n);
                        if (Encoding.ASCII.GetString(ms.ToArray()).Contains("\r\n\r\n")) break;
                    }
                    if (self is not null)
                        self.CapturedRequest = Encoding.UTF8.GetString(ms.ToArray());
                    byte[] resp = Encoding.ASCII.GetBytes(response);
                    ssl.Write(resp, 0, resp.Length);
                    ssl.Flush();
                }
                catch (Exception ex)
                {
                    if (self is not null) self.ServerError = $"{ex.GetType().Name}: {ex.Message}";
                }
            });
            self = new TlsServer(listener, task, port);
            return self;
        }

        public void Dispose()
        {
            try { _listener.Stop(); } catch { }
            try { _task.Wait(2000); } catch { }
        }
    }

    private sealed class ClientRun : IDisposable
    {
        public required Process Process { get; init; }
        public required string Dir { get; init; }

        public string OutText(string name)
        {
            string path = Path.Combine(Dir, name);
            return File.Exists(path) ? File.ReadAllText(path) : "(missing)";
        }

        public void Dispose()
        {
            try { if (!Process.HasExited) Process.Kill(entireProcessTree: true); } catch { }
            try { Directory.Delete(Dir, recursive: true); } catch { }
            Process.Dispose();
        }
    }

    private static ClientRun RunClient(string sourceTemplate, int port = 0)
    {
        Assert.True(OperatingSystem.IsWindows());
        string dir = Path.Combine(Path.GetTempPath(), $"tsrt-httpsc-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        string outFile = Path.Combine(dir, "out.txt").Replace('\\', '/');
        string source = sourceTemplate
            .Replace("OUTFILE", outFile)
            .Replace("PORTNUM", port.ToString(System.Globalization.CultureInfo.InvariantCulture));
        byte[] pe = EmitPe(source);
        for (int attempt = 0; ; attempt++)
        {
            try { File.WriteAllBytes(ExePath, pe); break; }
            catch (IOException) when (attempt < 25) { Thread.Sleep(200); }
        }
        var process = Process.Start(new ProcessStartInfo(ExePath)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
        });
        Assert.NotNull(process);
        return new ClientRun { Process = process, Dir = dir };
    }

    private static void AssertExitedCleanly(ClientRun run, int timeoutMs = 15000)
    {
        Assert.True(run.Process.WaitForExit(timeoutMs), "client process did not exit");
        Assert.Equal(0, run.Process.ExitCode);
    }

    [Fact]
    [SpecificationTest("TR-056-A")]
    public void HttpsGetReturnsStatusAndBodyWithDefaultValidation()
    {
        // Default validation (no rejectUnauthorized:false): the self-signed
        // cert must be installed in the user root store to validate.
        using var cert = CreateServerCert();
        InstallRootCert(cert);
        try
        {
            using var server = TlsServer.Start(cert,
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello");
            using var client = RunClient("""
                import * as https from 'https';
                import * as fs from 'fs';
                https.get('https://localhost:PORTNUM/hello', (res) => {
                  let body = '';
                  res.on('data', (chunk) => { body = body + chunk.toString(); });
                  res.on('end', () => { fs.writeFileSync('OUTFILE', '' + res.statusCode + '|' + res.headers['content-type'] + '|' + body); });
                });
                """, server.Port);
            AssertExitedCleanly(client);
            Assert.Equal("200|text/plain|hello", client.OutText("out.txt"));
            Assert.Null(server.ServerError);
            Assert.NotNull(server.CapturedRequest);
            Assert.StartsWith("GET /hello HTTP/1.1", server.CapturedRequest);
        }
        finally { RemoveRootCert(cert); }
    }

    [Fact]
    [SpecificationTest("TR-056-B")]
    public void HttpsRequestHonoursServernameAndToleratesSelfSigned()
    {
        // Cert NOT in any root store: only rejectUnauthorized:false (the
        // WinHTTP ignore-certificate security flags) lets this through, and
        // servername:'localhost' must arrive as the TLS SNI even though the
        // TCP hostname is 127.0.0.1.
        using var cert = CreateServerCert();
        RemoveRootCert(cert);
        using var server = TlsServer.Start(cert,
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello");
        using var client = RunClient("""
            import * as https from 'https';
            import * as fs from 'fs';
            const req = https.request({ hostname: '127.0.0.1', servername: 'localhost', port: PORTNUM, path: '/hello', rejectUnauthorized: false }, (res) => {
              let body = '';
              res.on('data', (chunk) => { body = body + chunk.toString(); });
              res.on('end', () => { fs.writeFileSync('OUTFILE', '' + res.statusCode + '|' + body); });
            });
            req.on('error', (err) => { fs.writeFileSync('OUTFILE', 'ERR|' + err.code); });
            req.end();
            """, server.Port);
        AssertExitedCleanly(client);
        Assert.Equal("200|hello", client.OutText("out.txt"));
        Assert.Null(server.ServerError);
        Assert.Equal("localhost", server.CapturedSni);
    }

    [Fact]
    [SpecificationTest("TR-056-B")]
    public void HttpsDefaultValidationRejectsUntrustedSelfSigned()
    {
        // Control for the tolerance test: same untrusted cert, default
        // validation (no rejectUnauthorized:false) must fail via the error
        // event instead of delivering a response.
        using var cert = CreateServerCert();
        RemoveRootCert(cert);
        using var server = TlsServer.Start(cert,
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello");
        using var client = RunClient("""
            import * as https from 'https';
            import * as fs from 'fs';
            const req = https.get('https://localhost:PORTNUM/hello', (res) => {
              fs.writeFileSync('OUTFILE', 'should-not-happen');
            });
            req.on('error', (err) => { fs.writeFileSync('OUTFILE', 'ERR|' + err.code); });
            """, server.Port);
        AssertExitedCleanly(client);
        Assert.StartsWith("ERR|", client.OutText("out.txt"));
    }

    [Fact]
    [SpecificationTest("TR-056-C")]
    public void LinuxHttpsClientFailsWithUnsupportedDiagnostic()
    {
        // No PT_DYNAMIC/libssl path yet: compiling an https client for
        // Linux must fail with the clear unsupported-target diagnostic
        // (structural check in the Windows-hosted loop).
        const string source = """
            import * as https from 'https';
            https.get('https://localhost:8443/hello', (res) => { res.on('data', (c) => {}); });
            """;
        var ex = Assert.Throws<MachineCodeException>(() => new LinuxX64Backend().Compile(Lower(source)));
        Assert.Contains("tls.connect", ex.Message);
        Assert.Contains("Linux", ex.Message);
    }

    [Fact]
    [SpecificationTest("TR-056-D")]
    public void UnsupportedHttpsOptionFailsNamingTheOption()
    {
        // `ca` is not honoured by the WinHTTP transport: request() must
        // throw synchronously naming the option instead of silently
        // degrading to default validation.
        using var client = RunClient("""
            import * as https from 'https';
            import * as fs from 'fs';
            try {
              https.request({ hostname: '127.0.0.1', port: 8443, ca: 'x' }, (res) => {});
              fs.writeFileSync('OUTFILE', 'no-throw');
            } catch (e) {
              fs.writeFileSync('OUTFILE', '' + e.message);
            }
            """);
        AssertExitedCleanly(client);
        Assert.Equal("Unsupported https option 'ca'", client.OutText("out.txt"));
    }
}
