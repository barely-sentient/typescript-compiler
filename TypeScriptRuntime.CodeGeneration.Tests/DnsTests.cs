using Specman.Testing;
using TypeScriptRuntime.CodeGeneration;
using TypeScriptRuntime.IntermediateRepresentation;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>dns module (TR-065): stdlib/dns.ts over getaddrinfo/getnameinfo
/// primitives. Programs execute via $main with results written to files.</summary>
public class DnsTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new CompilerDriver().CompileModuleFromText(source));

    private static string TempDir(string label) =>
        Path.Combine(Path.GetTempPath(), $"tsrt-{label}-{Guid.NewGuid():N}").Replace('\\', '/');

    private static string RunMain(string label, string programBody)
    {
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
    [SpecificationTest("TR-065-A")]
    public void LookupLocalhostResolvesLoopbackWithFamily()
    {
        string text = RunMain("lookup",
            "import * as dns from 'dns';\n" +
            "dns.lookup('localhost', (e, address, family) => {\n" +
            "  const famOk = address === '::1' ? family === 6 : family === 4;\n" +
            "  const loop = address === '::1' || address === '127.0.0.1';\n" +
            "  fs.writeFileSync('OUTFILE', (e === null ? 'null' : e.code) + '|' + (loop && famOk ? 'loopback' : 'other') + '|' + address + '|' + family);\n" +
            "});\n" +
            "dns.lookup('127.0.0.1', (e2, address2, family2) => {\n" +
            "  fs.appendFileSync('OUTFILE', '|ip:' + address2 + ':' + family2);\n" +
            "});\n");
        Assert.Contains("|loopback|", text);
        Assert.Contains("|ip:127.0.0.1:4", text);
    }

    [Fact]
    [SpecificationTest("TR-065-B")]
    public void Resolve4Resolve6AndIpClassification()
    {
        string text = RunMain("resolve",
            "import * as dns from 'dns';\n" +
            "function has(arr, v) { for (let i = 0; i < arr.length; i++) { if (arr[i] === v) return true; } return false; }\n" +
            "function dumpList(addrs) { let out = ''; for (let i = 0; i < addrs.length; i++) { if (i > 0) out = out + ','; out = out + addrs[i]; } return out; }\n" +
            "dns.resolve4('localhost', (e, addrs) => {\n" +
            "  fs.writeFileSync('OUTFILE', 'v4:' + (e === null ? 'null' : e.code) + ':' + (has(addrs, '127.0.0.1') ? 'yes' : 'no') + '=[' + dumpList(addrs) + ']|');\n" +
            "});\n" +
            "dns.resolve6('localhost', (e2, addrs2) => {\n" +
            "  fs.appendFileSync('OUTFILE', 'v6:' + (e2 === null ? 'null' : e2.code) + ':' + (has(addrs2, '::1') ? 'yes' : 'no') + '=[' + dumpList(addrs2) + ']|');\n" +
            "});\n" +
            "fs.appendFileSync('OUTFILE',\n" +
            "  'cls:' + dns.isIPv4('192.168.1.1') + ',' + dns.isIP('192.168.1.1') + ',' +\n" +
            "  dns.isIPv6('::1') + ',' + dns.isIPv6('2001:db8::1') + ',' + dns.isIPv6('::ffff:192.168.0.1') + ',' + dns.isIP('fe80::1') + ',' +\n" +
            "  dns.isIPv4('999.1.1.1') + ',' + dns.isIPv4('01.2.3.4') + ',' + dns.isIPv6('12345::') + ',' + dns.isIPv6('1::2::3') + ',' + dns.isIP('example.com'));\n");
        Assert.Contains("127.0.0.1", text);
        Assert.Contains("::1", text);
        Assert.Contains("cls:1,4,1,1,1,6,0,0,0,0,0", text);
    }

    [Fact]
    [SpecificationTest("TR-065-A")]
    public void LinuxDnsThunksEmitted()
    {
        var module = new CompilerDriver().CompileModuleFromText(
            "import * as dns from 'dns';\n" +
            "dns.reverse('127.0.0.1', () => {});\n");
        var image = new LinuxX64Backend().Compile(module);
        Assert.Contains("$thunk$getaddrinfo", image.FunctionOffsets.Keys);
        Assert.Contains("$thunk$getnameinfo", image.FunctionOffsets.Keys);
        Assert.Contains("$thunk$freeaddrinfo", image.FunctionOffsets.Keys);
    }
}
