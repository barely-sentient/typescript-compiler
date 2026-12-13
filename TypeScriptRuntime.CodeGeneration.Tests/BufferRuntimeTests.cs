using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>Buffer and binary data interop (TR-043): Buffer.from round-trips
/// through toString for utf8/hex/base64, byte length and indexing, and
/// encoding-less fs reads return Buffers, executed in-process.</summary>
public class BufferRuntimeTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new IrLoweringPipeline().Lower(AstParser.Parse(source)));

    [Fact]
    [SpecificationTest("TR-043-A")]
    public void BufferFromUtf8RoundTripsWithByteLength()
    {
        var image = Compile("""
            function run() {
                const b = Buffer.from('héllo');
                const s = b.toString('utf8');
                return b.length * 1000 + Buffer.byteLength('héllo') * 100
                    + (s === 'héllo' ? 10 : 0) + s.length;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // 6 utf8 bytes (é = 2), byteLength 6, round-trip equal, 5 chars
        Assert.Equal(6615, result);
    }

    [Fact]
    [SpecificationTest("TR-043-A")]
    public void BufferHexAndBase64RoundTrip()
    {
        var image = Compile("""
            function run() {
                const hex = Buffer.from('hi').toString('hex');
                const back = Buffer.from('6869', 'hex').toString();
                const b64 = Buffer.from('hello').toString('base64');
                const back64 = Buffer.from('aGVsbG8=', 'base64').toString('utf8');
                return hex.length * 100000 + (hex === '6869' ? 10000 : 0)
                    + (back === 'hi' ? 1000 : 0) + (Buffer.isBuffer(Buffer.from('6869', 'hex')) ? 100 : 0)
                    + b64.length * 10 + (back64 === 'hello' ? 1 : 0);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // hex='6869' (4), back='hi', isBuffer=1, b64='aGVsbG8=' (8), back64='hello'
        Assert.Equal(411100 + 81, result);
    }

    [Fact]
    [SpecificationTest("TR-043-A")]
    public void BufferAllocAndByteIndexing()
    {
        var image = Compile("""
            function run() {
                const a = Buffer.alloc(4);
                const b = Buffer.from('AB');
                return a.length * 1000 + a.toString().length * 100
                    + (Buffer.isBuffer(a) ? 10 : 0) + b[0] * 10000 + b[1];
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // alloc(4): 4 zero bytes -> length 4, toString 4 NUL chars; 'A'=65, 'B'=66
        Assert.Equal(4000 + 400 + 10 + 650066, result);
    }

    [Fact]
    [SpecificationTest("TR-043-A")]
    public void BufferFromArrayCopiesElementBytes()
    {
        var image = Compile("""
            function run() {
                const b = Buffer.from([104, 105]);
                const s = Buffer.from('AB');
                s[0] = 67;
                s[9] = 65;
                return b[0] * 100000 + b[1] * 1000 + b.length * 100 + (s.toString() === 'CB' ? 1 : 0);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // bytes [104,105]; s[0] store writes 'C', out-of-range store ignored
        Assert.Equal(10505201, result);
    }

    [Fact]
    [SpecificationTest("TR-043-B")]
    public void ReadFileSyncWithoutEncodingReturnsBuffer()
    {
        string path = Path.Combine(Path.GetTempPath(), $"tsrt-buf-{Guid.NewGuid():N}.txt").Replace('\\', '/');
        try
        {
            File.WriteAllText(path, "file-bytes!");
            var image = Compile(
                "function run() {\n" +
                $"    const b = fs.readFileSync(\"{path}\");\n" +
                "    const s = b.toString('utf8');\n" +
                "    return b.length * 100000 + (s === 'file-bytes!' ? 1000 : 0) + b[0] * 10 + b[10] + (Buffer.isBuffer(b) ? 1 : 0);\n" +
                "}\n");

            long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1102054, result);
        }
        finally
        {
            try { File.Delete(path); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }
}
