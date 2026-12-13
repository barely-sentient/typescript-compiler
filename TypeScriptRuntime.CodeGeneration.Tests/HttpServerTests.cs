using System.Diagnostics;
using System.Net.Sockets;
using System.Text;
using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>Node http server (TR-054): createServer/listen/address over
/// Winsock on Windows (executed PE loopback) and socket-syscall thunks on
/// Linux (structural). Servers write their bound port to a file from the
/// listen callback (ephemeral port 0) and exit via a /shutdown request
/// that closes the server. All tests share ONE fixed exe path (stable
/// Windows Firewall identity — a unique temp exe per test prompts on
/// every run) and run serialized.</summary>
[Collection("HttpServerSerial")]
public class HttpServerTests
{
    // One stable exe path for every server test: Windows Firewall keys
    // its prompt/rule on the application path, so a fixed path prompts
    // at most once instead of on every test run.
    private static readonly string ExePath =
        Path.Combine(Path.GetTempPath(), "tsrt-http-server.exe");

    // http is a bundled SDK module (layered SDK, TR-058): programs go
    // through the module linker so the http TypeScript source is composed
    // over the net primitives at compile time.
    private static byte[] EmitPe(string source) =>
        new CompilerDriver().EmitExecutable(
            new CompilerDriver().CompileModuleFromText(source),
            "windows");

    private static IrModule Lower(string source) =>
        new CompilerDriver().CompileModuleFromText(source);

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
                    try { _ = RoundTrip(Port, "GET /shutdown HTTP/1.1\r\nHost: x\r\n\r\n"); } catch { }
                    if (!Process.WaitForExit(5000))
                    {
                        try { Process.Kill(entireProcessTree: true); } catch { }
                        Process.WaitForExit(5000);
                    }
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
        string dir = Path.Combine(Path.GetTempPath(), $"tsrt-http-{Guid.NewGuid():N}");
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

    private static string RoundTrip(int port, string request)
    {
        // Fully synchronous: blocking on ConnectAsync under xUnit's
        // synchronization context deadlocks (continuation never pumps).
        using var client = new TcpClient();
        client.Connect("127.0.0.1", port);
        var stream = client.GetStream();
        stream.ReadTimeout = 10000;
        byte[] reqBytes = Encoding.ASCII.GetBytes(request);
        stream.Write(reqBytes, 0, reqBytes.Length);
        var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = stream.Read(buf, 0, buf.Length)) > 0) ms.Write(buf, 0, n);
        return Encoding.UTF8.GetString(ms.ToArray());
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
    [SpecificationTest("TR-054-A")]
    public void CreateServerListenCallbackFiresAndAddressReportsEphemeralPort()
    {
        using var server = StartServer("""
            import { createServer } from 'http';
            import * as fs from 'fs';
            const server = createServer((req, res) => {
              if (req.url === '/shutdown') { res.end('bye'); server.close(); return; }
              res.end('ok');
            });
            server.listen(0, () => {
              const a = server.address();
              fs.writeFileSync('PORTFILE', '' + a.port);
            });
            """);
        // StartServer already waited for the port file written by the
        // listen callback; a nonzero bound port proves ephemeral bind +
        // address() reporting when executed.
        Assert.True(server.Port > 0, $"expected ephemeral bound port > 0, got {server.Port}");
        string resp = RoundTrip(server.Port, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        Assert.Contains("ok", resp);
    }

    [Fact]
    [SpecificationTest("TR-054-B")]
    public void IncomingMessageExposesMethodUrlVersionHeadersAndBody()
    {
        using var server = StartServer("""
            import { createServer } from 'http';
            import * as fs from 'fs';
            const server = createServer((req, res) => {
              if (req.url === '/shutdown') { res.end('bye'); server.close(); return; }
              let body = '';
              let len = -1;
              req.on('data', (chunk) => { len = chunk.length; body = chunk.toString(); });
              req.on('end', () => {
                fs.writeFileSync('OUTFILE', req.method + '|' + req.url + '|' + req.httpVersion + '|' + req.headers['x-custom'] + '|' + req.headers['host'] + '|' + len + '|' + body);
              });
              res.end('ok');
            });
            server.listen(0, () => {
              fs.writeFileSync('PORTFILE', '' + server.address().port);
            });
            """);
        string resp = RoundTrip(server.Port,
            "POST /submit HTTP/1.1\r\nHost: example.test\r\nX-Custom: Val9\r\nContent-Length: 10\r\n\r\nhello-body");
        Assert.Contains("ok", resp);
        string recorded = WaitForFile(Path.Combine(server.Dir, "b-out.txt"));
        Assert.Equal("POST|/submit|HTTP/1.1|Val9|example.test|10|hello-body", recorded);
    }

    [Fact]
    [SpecificationTest("TR-054-C")]
    public void WriteHeadSetHeaderWriteAndEndProduceWellFormedResponse()
    {
        using var server = StartServer("""
            import { createServer } from 'http';
            import * as fs from 'fs';
            const server = createServer((req, res) => {
              if (req.url === '/shutdown') { res.end('bye'); server.close(); return; }
              res.writeHead(201, { 'Content-Type': 'text/plain' });
              res.setHeader('X-Test', 'yes');
              res.write('ab');
              res.end('c');
            });
            server.listen(0, () => {
              fs.writeFileSync('PORTFILE', '' + server.address().port);
            });
            """);
        string resp = RoundTrip(server.Port, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 201 Created", resp);
        Assert.Contains("Content-Type: text/plain", resp);
        Assert.Contains("X-Test: yes", resp);
        Assert.EndsWith("abc", resp);
    }

    [Fact]
    [SpecificationTest("TR-054-D")]
    public void ServerStaysAliveHandlesSequentialConnectionsAndExitsAfterClose()
    {
        using var server = StartServer("""
            import { createServer } from 'http';
            import * as fs from 'fs';
            const server = createServer((req, res) => {
              if (req.url === '/shutdown') { res.end('bye'); server.close(); return; }
              res.end('ok-' + req.url);
            });
            server.listen(0, () => {
              fs.writeFileSync('PORTFILE', '' + server.address().port);
            });
            """);
        string r1 = RoundTrip(server.Port, "GET /one HTTP/1.1\r\nHost: x\r\n\r\n");
        Assert.Contains("ok-/one", r1);
        Thread.Sleep(300);
        Assert.False(server.Process.HasExited, "server exited while still listening");
        string r2 = RoundTrip(server.Port, "GET /two HTTP/1.1\r\nHost: x\r\n\r\n");
        Assert.Contains("ok-/two", r2);
        string r3 = RoundTrip(server.Port, "GET /shutdown HTTP/1.1\r\nHost: x\r\n\r\n");
        Assert.Contains("bye", r3);
        Assert.True(server.Process.WaitForExit(10000), "server did not exit after close()");
        Assert.Equal(0, server.Process.ExitCode);
    }

    [Fact]
    [SpecificationTest("TR-054-E")]
    public void LinuxServerEmitsSocketSyscallThunks()
    {
        const string source = """
            import { createServer } from 'http';
            const server = createServer((req, res) => { res.end('ok'); });
            server.listen(0, () => { const a = server.address(); server.close(); });
            """;
        var image = new LinuxX64Backend().Compile(Lower(source));

        byte[] Thunk(string name)
        {
            Assert.Contains(name, image.FunctionOffsets.Keys);
            int off = image.GetFunctionOffset(name);
            int next = image.FunctionOffsets.Values.Where(o => o > off).DefaultIfEmpty(image.Bytes.Length).Min();
            return image.Bytes.AsSpan(off, next - off).ToArray();
        }

        byte[] MovEax(int nr) => new byte[] { 0xB8, (byte)nr, (byte)(nr >> 8), (byte)(nr >> 16), (byte)(nr >> 24) };
        byte[] syscall = { 0x0F, 0x05 };

        // socket(41) bind(49) listen(50) accept4(288) recvfrom(45) sendto(44)
        // closesocket->close(3) setsockopt(54) getsockname(51): plain syscalls.
        Assert.Contains(MovEax(41), Thunk("$thunk$socket"));
        Assert.Contains(MovEax(49), Thunk("$thunk$bind"));
        Assert.Contains(MovEax(50), Thunk("$thunk$listen"));
        Assert.Contains(MovEax(288), Thunk("$thunk$accept"));
        Assert.Contains(MovEax(45), Thunk("$thunk$recv"));
        Assert.Contains(MovEax(44), Thunk("$thunk$send"));
        Assert.Contains(MovEax(3), Thunk("$thunk$closesocket"));
        Assert.Contains(MovEax(54), Thunk("$thunk$setsockopt"));
        Assert.Contains(MovEax(51), Thunk("$thunk$getsockname"));
        foreach (string name in new[] { "$thunk$socket", "$thunk$bind", "$thunk$listen", "$thunk$accept", "$thunk$recv", "$thunk$send" })
            Assert.Contains(syscall, Thunk(name));
        // select bridges to poll(2) (nr 7); WSAStartup/WSACleanup are no-ops.
        Assert.Contains(MovEax(7), Thunk("$thunk$select"));
        Assert.Contains(syscall, Thunk("$thunk$select"));
        Assert.Contains("$thunk$WSAStartup", image.FunctionOffsets.Keys);
        Assert.Contains("$thunk$inet_addr", image.FunctionOffsets.Keys);
        Assert.Contains("$thunk$inet_ntop", image.FunctionOffsets.Keys);

        // End-to-end: the Linux backend wraps the same image as ELF.
        byte[] elf = new CompilerDriver().EmitExecutable(Lower(source), "linux");
        Assert.Equal(0x7F, elf[0]);
        Assert.Equal((byte)'E', elf[1]);
        Assert.Equal((byte)'L', elf[2]);
        Assert.Equal((byte)'F', elf[3]);
    }
}
