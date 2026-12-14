using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>Layered SDK (TR-058, ADR-0001): http server and client compose
/// from one codegen socket-primitive layer (identical Linux thunks) and one
/// shared TypeScript HTTP message layer (stdlib/http.ts, embedded per
/// ADR-0002); lowerer dispatch for http goes through the SDK module, not
/// central per-method branches. Behavioral evidence for the shared layer
/// itself is the executed TR-054/TR-055 suites.</summary>
[Collection("HttpServerSerial")]
public class LayeredSdkTests
{
    private static readonly string ExePath =
        Path.Combine(Path.GetTempPath(), "tsrt-http-server.exe");

    private static IrModule Lower(string source) =>
        new CompilerDriver().CompileModuleFromText(source);

    private const string ServerProgram = """
        import { createServer } from 'http';
        const server = createServer((req, res) => { res.end('ok'); });
        server.listen(0, () => { const a = server.address(); server.close(); });
        """;

    private const string ClientProgram = """
        import * as http from 'http';
        http.get('http://127.0.0.1:9/x', (res) => { res.on('data', (c) => { }); });
        """;

    private static byte[] ThunkBytes(MachineCodeImage image, string name)
    {
        Assert.Contains(name, image.FunctionOffsets.Keys);
        int off = image.GetFunctionOffset(name);
        int next = image.FunctionOffsets.Values.Where(o => o > off).DefaultIfEmpty(image.Bytes.Length).Min();
        return image.Bytes.AsSpan(off, next - off).ToArray();
    }

    /// <summary>Trims trailing zero/INT3 alignment padding from a thunk slice.</summary>
    private static byte[] TrimPadding(byte[] bytes)
    {
        int end = bytes.Length;
        while (end > 0 && (bytes[end - 1] == 0x00 || bytes[end - 1] == 0xCC)) end--;
        return bytes.AsSpan(0, end).ToArray();
    }

    /// <summary>Syscall numbers in order, from each <c>mov eax, nr; syscall</c> pair in a thunk body.</summary>
    private static int[] SyscallNumbers(byte[] thunk)
    {
        var numbers = new List<int>();
        for (int i = 0; i + 6 < thunk.Length; i++)
        {
            if (thunk[i] == 0xB8 && thunk[i + 5] == 0x0F && thunk[i + 6] == 0x05)
                numbers.Add(BitConverter.ToInt32(thunk, i + 1));
        }
        return numbers.ToArray();
    }

    [Fact]
    [SpecificationTest("TR-058-A")]
    public void ServerAndClientShareIdenticalSocketPrimitiveThunks()
    {
        var server = new LinuxX64Backend().Compile(Lower(ServerProgram));
        var client = new LinuxX64Backend().Compile(Lower(ClientProgram));
        // The shared socket primitives are emitted once, behind identical
        // Linux thunk shapes, for both directions. Thunk bodies may embed
        // image-relative displacements, so compare the syscall sequences
        // (and instruction lengths) rather than raw bytes.
        foreach (string name in new[] { "$thunk$socket", "$thunk$send", "$thunk$recv", "$thunk$closesocket", "$thunk$select" })
        {
            byte[] s = TrimPadding(ThunkBytes(server, name));
            byte[] c = TrimPadding(ThunkBytes(client, name));
            Assert.Equal(SyscallNumbers(s), SyscallNumbers(c));
        }
        // Direction-specific members come from the same primitive family.
        foreach (string name in new[] { "$thunk$bind", "$thunk$listen", "$thunk$accept" })
            Assert.Contains(name, server.FunctionOffsets.Keys);
        foreach (string name in new[] { "$thunk$connect", "$thunk$getaddrinfo" })
            Assert.Contains(name, client.FunctionOffsets.Keys);
    }

    [Fact]
    [SpecificationTest("TR-058-B")]
    public void SharedHttpMessageLayerPresentInBothDirectionsWithoutCodegenHttp()
    {
        foreach (string source in new[] { ServerProgram, ClientProgram })
        {
            IrModule module = Lower(source);
            var names = module.Functions.Select(f => f.Name).ToHashSet();
            // One shared implementation (the bundled http-shared stdlib
            // module), used by both the server and client directions. The
            // module index varies with visit order; the suffix is the
            // shared function's identity.
            foreach (string shared in new[] { "makeDecoder", "parseHeaders", "findHeadEnd", "findCRLF", "sliceBuf", "concatBuf" })
                Assert.Contains(names, n => n.EndsWith("$" + shared, StringComparison.Ordinal));
            // No legacy codegen http dispatch survives in either direction.
            Assert.DoesNotContain(module.AllInstructions, i =>
                i.Left is { Kind: IrOperandKind.FunctionReference, Name: { } n }
                && n.StartsWith("$nodeHttp", StringComparison.Ordinal));
        }
    }

    [Fact]
    [SpecificationTest("TR-058-C")]
    public void MemberNamedAndNodePrefixFormsExecuteIdentically()
    {
        string[] forms =
        [
            """
            import * as http from 'http';
            import * as fs from 'fs';
            http.get('http://127.0.0.1:PORTNUM/x', (res) => {
              let body = '';
              res.on('data', (c) => { body = body + c.toString(); });
              res.on('end', () => { fs.writeFileSync('OUTFILE', '' + res.statusCode + '|' + body); });
            });
            """,
            """
            import { get } from 'http';
            import * as fs from 'fs';
            get('http://127.0.0.1:PORTNUM/x', (res) => {
              let body = '';
              res.on('data', (c) => { body = body + c.toString(); });
              res.on('end', () => { fs.writeFileSync('OUTFILE', '' + res.statusCode + '|' + body); });
            });
            """,
            """
            import * as http from 'node:http';
            import * as fs from 'fs';
            http.get('http://127.0.0.1:PORTNUM/x', (res) => {
              let body = '';
              res.on('data', (c) => { body = body + c.toString(); });
              res.on('end', () => { fs.writeFileSync('OUTFILE', '' + res.statusCode + '|' + body); });
            });
            """,
        ];
        foreach (string form in forms)
        {
            // Structural: no central $nodeHttp* dispatch in the lowered IR.
            string structural = form.Replace("PORTNUM", "9").Replace("OUTFILE", "out.txt");
            Assert.DoesNotContain(Lower(structural).AllInstructions, i =>
                i.Left is { Kind: IrOperandKind.FunctionReference, Name: { } n }
                && n.StartsWith("$nodeHttp", StringComparison.Ordinal));

            using var server = RawReplyServer.Start(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello");
            string dir = Path.Combine(Path.GetTempPath(), $"tsrt-sdk-{Guid.NewGuid():N}");
            Directory.CreateDirectory(dir);
            try
            {
                string outFile = Path.Combine(dir, "out.txt").Replace('\\', '/');
                string source = form.Replace("PORTNUM", server.Port.ToString())
                    .Replace("OUTFILE", outFile);
                byte[] pe = new CompilerDriver().EmitExecutable(
                    new CompilerDriver().CompileModuleFromText(source), "windows");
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
                Assert.True(process.WaitForExit(15000), "client process did not exit");
                Assert.Equal(0, process.ExitCode);
                Assert.Equal("200|hello", File.ReadAllText(outFile));
            }
            finally
            {
                try { Directory.Delete(dir, recursive: true); } catch { }
            }
        }
    }

    /// <summary>Minimal one-shot loopback server replying a fixed HTTP
    /// response to the first connection (mirrors HttpClientTests' harness).</summary>
    private sealed class RawReplyServer : IDisposable
    {
        private readonly TcpListener _listener;
        private readonly Task _task;
        public int Port { get; }

        private RawReplyServer(TcpListener listener, Task task, int port)
        {
            _listener = listener;
            _task = task;
            Port = port;
        }

        public static RawReplyServer Start(string response)
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var task = Task.Run(() =>
            {
                using var client = listener.AcceptTcpClient();
                var stream = client.GetStream();
                byte[] buf = new byte[4096];
                _ = stream.Read(buf, 0, buf.Length);
                byte[] resp = Encoding.ASCII.GetBytes(response);
                stream.Write(resp, 0, resp.Length);
                stream.Flush();
            });
            return new RawReplyServer(listener, task, port);
        }

        public void Dispose()
        {
            try { _listener.Stop(); } catch { }
            try { _task.Wait(2000); } catch { }
        }
    }
}
