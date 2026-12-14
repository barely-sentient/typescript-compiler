using System.Diagnostics;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Specman.Testing;
using TypeScriptRuntime.CodeGeneration;
using TypeScriptRuntime.IntermediateRepresentation;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>Node https server (TR-057): https.createServer over the
/// Schannel transport — embedded development certificate, user-supplied
/// PFX honoured (presented-cert thumbprint), missing-credential
/// diagnostic, plain-http semantics over the encrypted channel, and
/// the Linux unsupported-target diagnostic. Server PEs share the fixed
/// exe path + serial collection with the http suites. TLS clients are
/// .NET SslStream with an accept-all validation callback capturing the
/// presented certificate.</summary>
[Collection("HttpServerSerial")]
public class HttpsServerTests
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
    // to a fixed temp path, reused — shared with HttpsClientTests via the
    // same path/password; the serial collection prevents races).
    private static readonly string TestPfxPath =
        Path.Combine(Path.GetTempPath(), "tsrt-https-test.pfx");
    private const string TestPfxPassword = "testpw";

    /// <summary>The shared self-signed CN=localhost cert (SAN
    /// dns:localhost, CA:TRUE) plus its PFX bytes (passphrase "testpw"):
    /// loaded from the fixed persisted PFX (created on first use),
    /// re-imported so the key is persisted.</summary>
    private static (X509Certificate2 Cert, byte[] Pfx) CreateServerCertPfx()
    {
        if (!File.Exists(TestPfxPath) || new X509Certificate2(TestPfxPath, TestPfxPassword).NotAfter <= DateTime.UtcNow.AddDays(30))
        {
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
            File.WriteAllBytes(TestPfxPath, tmp.Export(X509ContentType.Pfx, TestPfxPassword));
        }
        byte[] pfx = File.ReadAllBytes(TestPfxPath);
        var cert = new X509Certificate2(pfx, TestPfxPassword, X509KeyStorageFlags.Exportable);
        return (cert, pfx);
    }

    private sealed class RunningServer : IDisposable
    {
        public required Process Process { get; init; }
        public required int Port { get; init; }
        public required string Dir { get; init; }

        public void Dispose()
        {
            try
            {
                if (!Process.HasExited)
                {
                    try { Process.Kill(entireProcessTree: true); } catch { }
                    Process.WaitForExit(5000);
                }
            }
            catch { }
            try { Directory.Delete(Dir, recursive: true); } catch { }
            Process.Dispose();
        }
    }

    // The source templates use PORTFILE / OUTFILE tokens, replaced with
    // absolute temp paths before compilation.
    private static RunningServer StartServer(string sourceTemplate)
    {
        Assert.True(OperatingSystem.IsWindows());
        string dir = Path.Combine(Path.GetTempPath(), $"tsrt-https-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        string portFile = Path.Combine(dir, "port.txt").Replace('\\', '/');
        string outFile = Path.Combine(dir, "b-out.txt").Replace('\\', '/');
        string source = sourceTemplate
            .Replace("PORTFILE", portFile)
            .Replace("OUTFILE", outFile);
        byte[] pe = EmitPe(source);
        // Serialized collection: no other test server runs concurrently,
        // so overwriting the shared exe path is safe. Retry briefly in
        // case a previous run's orphan still holds the file.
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
        try
        {
            var deadline = DateTime.UtcNow.AddSeconds(20);
            while (!File.Exists(portFile))
            {
                Assert.True(DateTime.UtcNow < deadline, "server did not write its port file within 20s");
                if (process.HasExited)
                    Assert.Fail($"server exited early with code {process.ExitCode}");
                Thread.Sleep(50);
            }
            int port = int.Parse(File.ReadAllText(portFile).Trim());
            return new RunningServer { Process = process, Port = port, Dir = dir };
        }
        catch
        {
            // Never leak the child: an orphaned server holding inherited
            // handles stalls the whole test run.
            try { if (!process.HasExited) process.Kill(entireProcessTree: true); } catch { }
            process.Dispose();
            throw;
        }
    }

    private static (string Response, string? Thumbprint) HttpsRoundTrip(int port, string request)
    {
        // Fully synchronous: blocking on async APIs under xUnit's
        // synchronization context deadlocks (continuation never pumps).
        using var client = new TcpClient();
        client.Connect("127.0.0.1", port);
        string? thumbprint = null;
        using var ssl = new SslStream(client.GetStream(), false,
            (sender, cert, chain, errors) =>
            {
                thumbprint = (cert as X509Certificate2)?.Thumbprint;
                return true; // accept-all: the dev/user certs are self-signed
            });
        ssl.AuthenticateAsClient(new SslClientAuthenticationOptions
        {
            TargetHost = "localhost",
            EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12
                                  | System.Security.Authentication.SslProtocols.Tls13,
        });
        ssl.ReadTimeout = 15000;
        byte[] reqBytes = Encoding.ASCII.GetBytes(request);
        ssl.Write(reqBytes, 0, reqBytes.Length);
        ssl.Flush();
        var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = ssl.Read(buf, 0, buf.Length)) > 0) ms.Write(buf, 0, n);
        return (Encoding.UTF8.GetString(ms.ToArray()), thumbprint);
    }

    private static string WaitForFile(string path, int timeoutMs = 10000)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (!File.Exists(path))
        {
            Assert.True(DateTime.UtcNow < deadline, $"expected file {path} was not written");
            Thread.Sleep(50);
        }
        // The writer may still be flushing; retry reads briefly.
        for (int i = 0; i < 40; i++)
        {
            try { return File.ReadAllText(path); }
            catch (IOException) { Thread.Sleep(50); }
        }
        return File.ReadAllText(path);
    }

    [Fact]
    [SpecificationTest("TR-057-A")]
    public void CreateServerWithDevCertificateServesHttpsResponse()
    {
        // No credential options: the codegen provider's embedded
        // development certificate terminates TLS; a .NET SslStream
        // client completes the handshake and receives the plain-http
        // response over the encrypted channel.
        using var server = StartServer("""
            import * as https from 'https';
            import * as fs from 'fs';
            const server = https.createServer((req, res) => {
              res.writeHead(200, { 'Content-Type': 'text/plain' });
              res.end('secure-ok');
            });
            server.listen(0, () => {
              fs.writeFileSync('PORTFILE', '' + server.address().port);
            });
            """);
        Assert.True(server.Port > 0, $"expected ephemeral bound port > 0, got {server.Port}");
        var (resp, thumbprint) = HttpsRoundTrip(server.Port, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 200", resp);
        Assert.Contains("secure-ok", resp);
        Assert.False(string.IsNullOrEmpty(thumbprint), "no certificate was presented by the server");
    }

    [Fact]
    [SpecificationTest("TR-057-B")]
    public void UserSuppliedPfxIsHonoured()
    {
        // The Schannel inbound credential must come from the user's PFX
        // file: the certificate presented to the client is the one from
        // the supplied PFX (thumbprint match), not the embedded dev cert.
        string dir = Path.Combine(Path.GetTempPath(), $"tsrt-httpspfx-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var (cert, pfx) = CreateServerCertPfx();
            using var certScope = cert;
            string pfxPath = Path.Combine(dir, "server.pfx");
            File.WriteAllBytes(pfxPath, pfx);
            string pfxToken = pfxPath.Replace('\\', '/');
            using var server = StartServer($$"""
                import * as https from 'https';
                import * as fs from 'fs';
                const server = https.createServer({ pfx: '{{pfxToken}}', passphrase: 'testpw' }, (req, res) => {
                  res.end('pfx-ok');
                });
                server.listen(0, () => {
                  fs.writeFileSync('PORTFILE', '' + server.address().port);
                });
                """);
            var (resp, thumbprint) = HttpsRoundTrip(server.Port, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
            Assert.Contains("pfx-ok", resp);
            Assert.Equal(cert.Thumbprint, thumbprint);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    [SpecificationTest("TR-057-B")]
    public void MissingPfxFileProducesClearDiagnostic()
    {
        // A pfx path that does not exist must fail loudly and catchably
        // at createServer time, naming the credential problem — never a
        // silent fallback to the development certificate.
        Assert.True(OperatingSystem.IsWindows());
        string dir = Path.Combine(Path.GetTempPath(), $"tsrt-httpsmiss-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            string outFile = Path.Combine(dir, "out.txt").Replace('\\', '/');
            string missing = Path.Combine(dir, "no-such.pfx").Replace('\\', '/');
            string source = $$"""
                import * as https from 'https';
                import * as fs from 'fs';
                try {
                  https.createServer({ pfx: '{{missing}}' }, (req, res) => {});
                  fs.writeFileSync('{{outFile}}', 'no-throw');
                } catch (e) {
                  fs.writeFileSync('{{outFile}}', '' + e.code + '|' + e.message);
                }
                """;
            byte[] pe = EmitPe(source);
            for (int attempt = 0; ; attempt++)
            {
                try { File.WriteAllBytes(ExePath, pe); break; }
                catch (IOException) when (attempt < 25) { Thread.Sleep(200); }
            }
            using var process = Process.Start(new ProcessStartInfo(ExePath)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
            });
            Assert.NotNull(process);
            Assert.True(process.WaitForExit(15000), "program did not exit");
            Assert.Equal(0, process.ExitCode);
            string recorded = WaitForFile(Path.Combine(dir, "out.txt"));
            Assert.Equal("ENOENT|tls.createServer: cannot read pfx file", recorded);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    [SpecificationTest("TR-057-C")]
    public void HttpSemanticsPreservedOverTls()
    {
        // The decrypted stream presents the same surface as plain http:
        // request method/url/headers/body reach the handler, and
        // writeHead/setHeader/write/end compose the response head/body.
        using var server = StartServer("""
            import * as https from 'https';
            import * as fs from 'fs';
            const server = https.createServer((req, res) => {
              let body = '';
              req.on('data', (chunk) => { body = chunk.toString(); });
              req.on('end', () => {
                fs.writeFileSync('OUTFILE', req.method + '|' + req.url + '|' + req.headers['x-custom'] + '|' + body);
              });
              res.writeHead(201, { 'Content-Type': 'text/plain' });
              res.setHeader('X-Test', 'yes');
              res.write('ab');
              res.end('c');
            });
            server.listen(0, () => {
              fs.writeFileSync('PORTFILE', '' + server.address().port);
            });
            """);
        var (resp, _) = HttpsRoundTrip(server.Port,
            "POST /submit HTTP/1.1\r\nHost: localhost\r\nX-Custom: Val9\r\nContent-Length: 10\r\n\r\nhello-body");
        Assert.StartsWith("HTTP/1.1 201 Created", resp);
        Assert.Contains("Content-Type: text/plain", resp);
        Assert.Contains("X-Test: yes", resp);
        Assert.EndsWith("abc", resp);
        string recorded = WaitForFile(Path.Combine(server.Dir, "b-out.txt"));
        Assert.Equal("POST|/submit|Val9|hello-body", recorded);
    }

    [Fact]
    [SpecificationTest("TR-057-D")]
    public void LinuxHttpsServerFailsWithUnsupportedDiagnostic()
    {
        // No PT_DYNAMIC/libssl path yet: compiling an https server for
        // Linux must fail with the clear unsupported-target diagnostic
        // (structural check in the Windows-hosted loop). The https
        // program compiles the whole stdlib module, whose client half
        // hits the tls.connect gate first; the direct tls.createServer
        // program isolates the server gate itself.
        const string httpsSource = """
            import * as https from 'https';
            const server = https.createServer((req, res) => { res.end('ok'); });
            server.listen(0, () => { server.close(); });
            """;
        var ex = Assert.Throws<MachineCodeException>(() => new LinuxX64Backend().Compile(Lower(httpsSource)));
        Assert.Contains("tls.", ex.Message);
        Assert.Contains("Linux", ex.Message);
        Assert.Contains("libssl", ex.Message);

        const string tlsSource = """
            import * as tls from 'tls';
            const server = tls.createServer(null, null, (socket) => {});
            server.listen(0, () => { server.close(); });
            """;
        var ex2 = Assert.Throws<MachineCodeException>(() => new LinuxX64Backend().Compile(Lower(tlsSource)));
        Assert.Contains("tls.createServer", ex2.Message);
        Assert.Contains("Linux", ex2.Message);
    }
}
