using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

public class CodeGenerationTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new IrLoweringPipeline().Lower(AstParser.Parse(source)));

    [Fact]
    [SpecificationTest("TR-012-A")]
    public void IntegerFunctionExecutesWithExpectedResult()
    {
        var image = Compile("function add(a, b) { return a + b; }");

        long result = NativeExecution.Execute<Int64Binary, long>(image, "add", f => f(20, 22));
        Assert.Equal(42, result);
    }

    [Fact]
    [SpecificationTest("TR-012-A")]
    public void FloatFunctionExecutesWithExpectedResult()
    {
        var image = Compile("function add(a: number, b: number): number { return a + b; }");

        double result = NativeExecution.Execute<FloatBinary, double>(image, "add", f => f(1.5, 2.25));
        Assert.Equal(3.75, result);
    }

    [Fact]
    [SpecificationTest("TR-012-A")]
    public void FloatDivisionExecutesWithExpectedResult()
    {
        var image = Compile("function div(a: number, b: number): number { return a / b; }");

        double result = NativeExecution.Execute<FloatBinary, double>(image, "div", f => f(7.0, 2.0));
        Assert.Equal(3.5, result);
    }

    [Fact]
    [SpecificationTest("TR-012-A")]
    public void AnnotatedNumberLoopVariableUsedAsIndexExecutes()
    {
        var image = Compile("""
            function run(): number {
                const a = [10, 20, 30, 40];
                let s = 0;
                for (let i: number = 0; i < 4; i++) { s += a[i]; }
                let t = 0;
                for (let i: number = 0; i < 3; i++) {
                    for (let j: number = 0; j < 3; j++) { t += i * 10 + j; }
                }
                return s + t;
            }
            """);

        double result = NativeExecution.Execute<FloatFunc, double>(image, "run", f => f());
        Assert.Equal(199.0, result);
    }

    [Fact]
    [SpecificationTest("TR-012-A")]
    public void DirectCallBetweenFunctionsExecutes()
    {
        var image = Compile("""
            function inc(x: number): number { return x + 1; }
            function main2(): number { return inc(41); }
            """);

        double result = NativeExecution.Execute<FloatFunc, double>(image, "main2", f => f());
        Assert.Equal(42.0, result);
    }

    [Fact]
    [SpecificationTest("TR-012-A")]
    public void LoopFunctionExecutesWithExpectedResult()
    {
        var image = Compile("""
            function sum(n: number): number {
              let t = 0;
              let i = 1;
              while (i <= n) { t += i; i += 1; }
              return t;
            }
            """);

        double result = NativeExecution.Execute<FloatUnary, double>(image, "sum", f => f(10));
        Assert.Equal(55.0, result);
    }

    [Fact]
    [SpecificationTest("TR-012-B")]
    public void UnsupportedOperationFailsWithDiagnosticNamingTheOperation()
    {
        // (AllocateObject is supported since TR-017, string constants since
        // TR-019, and dynamic members since TR-037; named members on strings
        // other than length remain diagnosed by name.)
        var methodCall = Assert.Throws<MachineCodeException>(
            () => Compile("function f(): any { const s = \"abc\"; return s.foo; }"));
        Assert.Contains("LoadMember", methodCall.Message);
        Assert.Contains("foo", methodCall.Message);
    }

    [Fact]
    [SpecificationTest("TR-012-C")]
    public void GeneratedBytesDecodeAsValidSubsetInstructions()
    {
        var image = Compile("""
            function inc(x: number): number { return x + 1; }
            function sum(n: number): number {
              let t = 0;
              let i = 1;
              while (i <= n) { t += inc(i); i += 1; }
              return t;
            }
            """);

        // Decode only the code region (the trailing handler blob is data, TR-021/TR-033).
        byte[] codeBytes = image.HasHandlerBlob ? image.Bytes[..^WindowsX64CodeGenerator.HandlerBlobSize] : image.Bytes;
        var decoded = X64SubsetDecoder.Decode(codeBytes);
        Assert.NotEmpty(decoded);
        Assert.True(decoded.All(d => d.Length > 0));
        Assert.Equal(codeBytes.Length, decoded.Sum(d => d.Length));
        Assert.Contains(decoded, d => d.Mnemonic == "call");
        Assert.Contains(decoded, d => d.Mnemonic == "ret");

        // Function offsets are in-bounds and strictly increasing in emission order.
        int[] offsets = image.FunctionOffsets.Values.OrderBy(v => v).ToArray();
        Assert.All(offsets, o => Assert.True(o >= 0 && o < image.Bytes.Length));
        Assert.Equal(offsets.Length, offsets.Distinct().Count());
        Assert.Equal(0, image.GetFunctionOffset("$main"));
    }
}
