using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>Node http client (TR-055): http.get/http.request connect to a
/// raw loopback server (test-owned TcpListener) speaking exact HTTP/1.1,
/// with streamed response bodies (content-length and chunked), error
/// events on connection failure, and Linux socket thunks checked
/// structurally. Client programs are compiled PE executables sharing the
/// fixed exe path + serial collection with HttpServerTests (one stable
/// Windows Firewall identity).</summary>
[Collection("HttpServerSerial")]
public class HttpClientTests
{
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

    private sealed class RawServer : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly Task _task;
        public int Port { get; }
        public string? CapturedRequest { get; private set; }

        private RawServer(TcpListener listener, Task task, int port)
        {
            _listener = listener;
            _task = task;
            Port = port;
        }

        public static RawServer Start(string response)
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            RawServer? self = null;
            var task = Task.Run(() =>
            {
                using var client = listener.AcceptTcpClient();
                var stream = client.GetStream();
                stream.ReadTimeout = 10000;
                var ms = new MemoryStream();
                byte[] buf = new byte[4096];
                int n;
                while (ms.Length < 65536 && (n = stream.Read(buf, 0, buf.Length)) > 0)
                {
                    ms.Write(buf, 0, n);
                    string soFar = Encoding.ASCII.GetString(ms.ToArray());
                    int headEnd = soFar.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                    if (headEnd < 0) continue;
                    int cl = 0;
                    int clIdx = soFar.IndexOf("Content-Length:", StringComparison.OrdinalIgnoreCase);
                    if (clIdx >= 0)
                    {
                        int lineEnd = soFar.IndexOf("\r\n", clIdx, StringComparison.Ordinal);
                        cl = int.Parse(soFar.AsSpan(clIdx + 15, lineEnd - clIdx - 15).Trim());
                    }
                    if (ms.Length - (headEnd + 4) >= cl) break;
                }
                if (self is not null)
                    self.CapturedRequest = Encoding.ASCII.GetString(ms.ToArray());
                byte[] resp = Encoding.ASCII.GetBytes(response);
                stream.Write(resp, 0, resp.Length);
                stream.Flush();
            });
            self = new RawServer(listener, task, port);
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
        string dir = Path.Combine(Path.GetTempPath(), $"tsrt-httpc-{Guid.NewGuid():N}");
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
    [SpecificationTest("TR-055-A")]
    public void HttpGetDeliversStatusCodeAndHeaders()
    {
        using var server = RawServer.Start(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello");
        using var client = RunClient("""
            import * as http from 'http';
            import * as fs from 'fs';
            http.get('http://127.0.0.1:PORTNUM/hello', (res) => {
              fs.writeFileSync('OUTFILE', '' + res.statusCode + '|' + res.headers['content-type']);
            });
            """, server.Port);
        AssertExitedCleanly(client);
        Assert.Equal("200|text/plain", client.OutText("out.txt"));
        Assert.NotNull(server.CapturedRequest);
        Assert.StartsWith("GET /hello HTTP/1.1", server.CapturedRequest);
        Assert.Contains("Host:", server.CapturedRequest);
    }

    [Fact]
    [SpecificationTest("TR-055-B")]
    public void HttpRequestOptionsSendsPostBodyWrittenViaWriteAndEnd()
    {
        using var server = RawServer.Start(
            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
        using var client = RunClient("""
            import * as http from 'http';
            import * as fs from 'fs';
            const req = http.request({ hostname: '127.0.0.1', port: PORTNUM, path: '/submit', method: 'POST', headers: { 'X-B': '2' } }, (res) => {
              fs.writeFileSync('OUTFILE', '' + res.statusCode);
            });
            req.write('pay');
            req.end('load');
            """, server.Port);
        AssertExitedCleanly(client);
        Assert.Equal("204", client.OutText("out.txt"));
        Assert.NotNull(server.CapturedRequest);
        Assert.StartsWith("POST /submit HTTP/1.1", server.CapturedRequest);
        Assert.Contains("X-B: 2", server.CapturedRequest);
        Assert.EndsWith("payload", server.CapturedRequest);
    }

    [Fact]
    [SpecificationTest("TR-055-C")]
    public void ContentLengthBodyArrivesViaDataAndEndEvents()
    {
        using var server = RawServer.Start(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\r\nhello-body");
        using var client = RunClient("""
            import * as http from 'http';
            import * as fs from 'fs';
            http.get('http://127.0.0.1:PORTNUM/cl', (res) => {
              let body = '';
              res.on('data', (chunk) => { body = body + chunk.toString(); });
              res.on('end', () => { fs.writeFileSync('OUTFILE', body); });
            });
            """, server.Port);
        AssertExitedCleanly(client);
        Assert.Equal("hello-body", client.OutText("out.txt"));
    }

    [Fact]
    [SpecificationTest("TR-055-C")]
    public void ChunkedBodyArrivesViaDataAndEndEvents()
    {
        using var server = RawServer.Start(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n5\r\n worl\r\n1\r\nd\r\n0\r\n\r\n");
        using var client = RunClient("""
            import * as http from 'http';
            import * as fs from 'fs';
            http.get('http://127.0.0.1:PORTNUM/chunked', (res) => {
              let body = '';
              res.on('data', (chunk) => { body = body + chunk.toString(); });
              res.on('end', () => { fs.writeFileSync('OUTFILE', body); });
            });
            """, server.Port);
        AssertExitedCleanly(client);
        Assert.Equal("hello world", client.OutText("out.txt"));
    }

    [Fact]
    [SpecificationTest("TR-055-D")]
    public void ConnectionFailureSurfacesThroughErrorEvent()
    {
        // Reserve then release a loopback port so connects are refused.
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        int closedPort = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();

        using var client = RunClient("""
            import * as http from 'http';
            import * as fs from 'fs';
            const req = http.get('http://127.0.0.1:PORTNUM/x', (res) => {
              fs.writeFileSync('OUTFILE', 'should-not-happen');
            });
            req.on('error', (err) => { fs.writeFileSync('OUTFILE', '' + err.code); });
            """, closedPort);
        AssertExitedCleanly(client);
        Assert.Equal("ECONNREFUSED", client.OutText("out.txt"));
    }

    [Fact]
    [SpecificationTest("TR-055-E")]
    public void LinuxClientEmitsSocketSyscallThunks()
    {
        const string source = """
            import * as http from 'http';
            const req = http.request({ hostname: '127.0.0.1', port: 8080, path: '/', method: 'POST' }, (res) => { res.on('data', (c) => {}); });
            req.write('x');
            req.end();
            req.on('error', (err) => {});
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

        // socket(41) connect(42) sendto(44) recvfrom(45) close(3): plain syscalls.
        Assert.Contains(MovEax(41), Thunk("$thunk$socket"));
        Assert.Contains(MovEax(42), Thunk("$thunk$connect"));
        Assert.Contains(MovEax(44), Thunk("$thunk$send"));
        Assert.Contains(MovEax(45), Thunk("$thunk$recv"));
        Assert.Contains(MovEax(3), Thunk("$thunk$closesocket"));
        foreach (string name in new[] { "$thunk$socket", "$thunk$connect", "$thunk$send", "$thunk$recv" })
            Assert.Contains(syscall, Thunk(name));
        // select bridges to poll(2) (nr 7); getaddrinfo resolves via mmap storage.
        Assert.Contains(MovEax(7), Thunk("$thunk$select"));
        Assert.Contains(syscall, Thunk("$thunk$select"));
        Assert.Contains(MovEax(9), Thunk("$thunk$getaddrinfo"));   // mmap
        Assert.Contains(syscall, Thunk("$thunk$getaddrinfo"));
        Assert.Contains("$thunk$freeaddrinfo", image.FunctionOffsets.Keys);

        byte[] elf = new CompilerDriver().EmitExecutable(Lower(source), "linux");
        Assert.Equal(0x7F, elf[0]);
        Assert.Equal((byte)'E', elf[1]);
        Assert.Equal((byte)'L', elf[2]);
        Assert.Equal((byte)'F', elf[3]);
    }
}
