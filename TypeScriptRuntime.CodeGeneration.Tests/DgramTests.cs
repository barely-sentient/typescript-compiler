using Specman.Testing;
using TypeScriptRuntime.CodeGeneration;
using TypeScriptRuntime.IntermediateRepresentation;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>dgram UDP (TR-064): stdlib/dgram.ts over Winsock sendto/recvfrom
/// primitives, non-blocking receives driven by the drain-loop dgram step.
/// Programs execute via $main with results written to files.</summary>
public class DgramTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new CompilerDriver().CompileModuleFromText(source));

    private static string TempDir(string label) =>
        Path.Combine(Path.GetTempPath(), $"tsrt-{label}-{Guid.NewGuid():N}").Replace('\\', '/');

    private static string RunMain(string label, string programBody)
    {
        // Big-stack thread: compiling+executing linked stdlib images can
        // overflow the default xUnit thread stack.
        string? result = null;
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            string dir = TempDir(label);
            Directory.CreateDirectory(dir);
            try
            {
                string outFile = dir + "/out.txt";
                var image = Compile(
                    "import * as fs from 'fs';\n" +
                    programBody.Replace("OUTFILE", outFile));
                NativeExecution.Execute<Int64Func, long>(image, "$main", f => f());
                result = File.ReadAllText(outFile);
            }
            catch (Exception e) { failure = e; }
            finally
            {
                try { Directory.Delete(dir, recursive: true); } catch { }
            }
        }, 16_000_000);
        thread.Start();
        thread.Join();
        if (failure is not null) throw failure;
        return result!;
    }

    [Fact]
    [SpecificationTest("TR-064-A")]
    public void UdpDatagramRoundTripsBetweenSockets()
    {
        string text = RunMain("roundtrip",
            "import * as dgram from 'dgram';\n" +
            "const recv = dgram.createSocket('udp4');\n" +
            "recv.on('message', (msg, rinfo) => {\n" +
            "  fs.appendFileSync('OUTFILE', 'msg:' + msg.toString() + ':' + rinfo.address + ':' + rinfo.size + '|');\n" +
            "  const back = dgram.createSocket('udp4');\n" +
            "  back.send('pong', rinfo.port, rinfo.address, () => { back.close(); });\n" +
            "});\n" +
            "recv.bind(0, '127.0.0.1', () => {\n" +
            "  const port = recv.address().port;\n" +
            "  const sender = dgram.createSocket('udp4');\n" +
            "  sender.on('message', (m2) => {\n" +
            "    fs.appendFileSync('OUTFILE', 'reply:' + m2.toString());\n" +
            "    sender.close();\n" +
            "    recv.close(() => { fs.appendFileSync('OUTFILE', '|closed'); });\n" +
            "  });\n" +
            "  sender.send('hello-udp', port, '127.0.0.1');\n" +
            "});\n");
        Assert.Contains("msg:hello-udp:127.0.0.1:9", text);
        Assert.Contains("reply:pong", text);
        Assert.Contains("|closed", text);
    }

    [Fact]
    [SpecificationTest("TR-064-B")]
    public void AddressReportsBoundPortAndCloseStopsDelivery()
    {
        string text = RunMain("close",
            "import * as dgram from 'dgram';\n" +
            "const a = dgram.createSocket('udp4');\n" +
            "let delivered = false;\n" +
            "a.on('message', () => { delivered = true; });\n" +
            "a.bind(0, '127.0.0.1', () => {\n" +
            "  const port = a.address().port;\n" +
            "  fs.writeFileSync('OUTFILE', port > 0 ? 'bound-ok|' : 'bound-bad|');\n" +
            "  a.close(() => {\n" +
            "    const s = dgram.createSocket('udp4');\n" +
            "    s.send('late', port, '127.0.0.1');\n" +
            "    setTimeout(() => {\n" +
            "      s.close();\n" +
            "      fs.appendFileSync('OUTFILE', delivered ? 'delivered' : 'no-delivery');\n" +
            "    }, 200);\n" +
            "  });\n" +
            "});\n");
        Assert.Equal("bound-ok|no-delivery", text);
    }

    [Fact]
    [SpecificationTest("TR-064-A")]
    public void LinuxDgramThunksEmitted()
    {
        var module = new CompilerDriver().CompileModuleFromText(
            "import * as dgram from 'dgram';\n" +
            "const s = dgram.createSocket('udp4');\n" +
            "s.bind(0);\n");
        var image = new LinuxX64Backend().Compile(module);
        Assert.Contains("$thunk$sendto", image.FunctionOffsets.Keys);
        Assert.Contains("$thunk$recvfrom", image.FunctionOffsets.Keys);
        Assert.Contains("$thunk$ioctlsocket", image.FunctionOffsets.Keys);
        int offset = image.FunctionOffsets["$thunk$sendto"];
        ReadOnlySpan<byte> thunk = image.Bytes.AsSpan(offset, 64);
        // sendto syscall number 44 = mov eax, 44 (B8 2C 00 00 00).
        Assert.True(thunk.IndexOf(new byte[] { 0xB8, 0x2C, 0x00, 0x00, 0x00 }) >= 0,
            "sendto nr");
    }
}
