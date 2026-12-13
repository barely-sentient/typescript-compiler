using System.Buffers.Binary;
using System.Diagnostics;
using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

public class ExecutableEmissionTests
{
    private static IrModule Lower(string source) =>
        new IrLoweringPipeline().Lower(AstParser.Parse(source));

    private static byte[] Emit(string source) =>
        new CompilerDriver().EmitExecutable(Lower(source), "windows");

    private static int RunExecutable(byte[] bytes)
    {
        Assert.True(OperatingSystem.IsWindows());
        string path = Path.Combine(Path.GetTempPath(), $"tsrt-{Guid.NewGuid():N}.exe");
        File.WriteAllBytes(path, bytes);
        try
        {
            var startInfo = new ProcessStartInfo(path) { UseShellExecute = false, CreateNoWindow = true };
            using var process = Process.Start(startInfo);
            Assert.NotNull(process);
            Assert.True(process.WaitForExit(10000), "executable did not exit within 10 seconds");
            return process.ExitCode;
        }
        finally
        {
            try { File.Delete(path); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }

    [Fact]
    [SpecificationTest("TR-014-D")]
    public void PeEmissionCataloguesFallbackExternCallSites()
    {
        // Method calls on unknown receivers emit runtime-dispatch fallback
        // blocks (stream-magic checks) whose binder calls have no
        // feature-flag trigger in the pre-scan; PE emission must catalogue
        // them instead of throwing "no catalogue info".
        byte[] pe = Emit("""
            function run(make: any) {
                const server = make((req: any, res: any) => { res.writeHead(200, {}); res.end("hi"); });
                server.listen(3000, () => { console.log("up"); });
                return 0;
            }
            """);

        Assert.Equal((ushort)0x5A4D, BinaryPrimitives.ReadUInt16LittleEndian(pe)); // MZ
    }

    [Fact]
    [SpecificationTest("TR-014-A")]
    public void SuccessfulCompilationProducesPeFileWithValidHeader()
    {
        byte[] pe = Emit("""
            function getCode() { return 42; }
            return getCode();
            """);

        Assert.Equal((ushort)0x5A4D, BinaryPrimitives.ReadUInt16LittleEndian(pe)); // MZ
        int peOffset = BinaryPrimitives.ReadInt32LittleEndian(pe.AsSpan(0x3C, 4));
        Assert.Equal("PE\0\0", System.Text.Encoding.ASCII.GetString(pe, peOffset, 4));

        int coff = peOffset + 4;
        Assert.Equal((ushort)0x8664, BinaryPrimitives.ReadUInt16LittleEndian(pe.AsSpan(coff))); // AMD64
        Assert.Equal((ushort)2, BinaryPrimitives.ReadUInt16LittleEndian(pe.AsSpan(coff + 2)));  // sections

        int opt = coff + 20;
        Assert.Equal((ushort)0x20B, BinaryPrimitives.ReadUInt16LittleEndian(pe.AsSpan(opt)));   // PE32+
        Assert.Equal(0x1000u, BinaryPrimitives.ReadUInt32LittleEndian(pe.AsSpan(opt + 16)));    // AddressOfEntryPoint = .text RVA
        Assert.Equal((ushort)3, BinaryPrimitives.ReadUInt16LittleEndian(pe.AsSpan(opt + 68)));  // Subsystem: console
        Assert.True(BinaryPrimitives.ReadUInt32LittleEndian(pe.AsSpan(opt + 56)) > 0x2000);     // SizeOfImage

        int sections = opt + 240;
        Assert.Equal(".text", System.Text.Encoding.ASCII.GetString(pe, sections, 5).TrimEnd('\0'));
        Assert.Equal(".rdata", System.Text.Encoding.ASCII.GetString(pe, sections + 40, 6).TrimEnd('\0'));
        uint textCharacteristics = BinaryPrimitives.ReadUInt32LittleEndian(pe.AsSpan(sections + 36));
        Assert.True((textCharacteristics & 0x20000000) != 0, ".text must be executable");

        // The entry thunk starts at the .text raw offset (512): and rsp,-16; sub rsp,32; call rel32.
        Assert.Equal([0x48, 0x83, 0xE4, 0xF0, 0x48, 0x83, 0xEC, 0x20, 0xE8], pe.AsSpan(512, 9).ToArray());

        // A backend without executable support fails loudly through the driver.
        var driver = new CompilerDriver();
        driver.RegisterBackend(new PlainBackend());
        var module = Lower("const x = 1;");
        var ex = Assert.Throws<InvalidOperationException>(() => driver.EmitExecutable(module, "plain"));
        Assert.Contains("plain", ex.Message);
        Assert.Contains("executable", ex.Message);
    }

    private sealed class PlainBackend : ICompilationTargetBackend
    {
        public string TargetName => "plain";
        public MachineCodeImage Compile(IrModule module) =>
            new([0xC3], new Dictionary<string, int> { ["$main"] = 0 });
    }

    [Fact]
    [SpecificationTest("TR-014-B")]
    public void EmittedExecutableRunsOnWindowsWithoutJavaScriptRuntime()
    {
        byte[] pe = Emit("""
            function getCode() { return 42; }
            return getCode();
            """);

        // A standalone native PE: it starts and terminates by itself with no runtime host.
        int exitCode = RunExecutable(pe);
        Assert.Equal(42, exitCode);
    }

    [Fact]
    [SpecificationTest("TR-014-C")]
    public void EmittedExecutableExitsWithExpectedResultCode()
    {
        byte[] pe = Emit("""
            function sum(n) {
              let t = 0;
              let i = 1;
              while (i <= n) { t += i; i += 1; }
              return t;
            }
            return sum(10);
            """);

        int exitCode = RunExecutable(pe);
        Assert.Equal(55, exitCode);
    }
}
