using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

public class StringIntrinsicTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new IrLoweringPipeline().Lower(AstParser.Parse(source)));

    [Fact]
    [SpecificationTest("TR-038-A")]
    public void CoreStringMethodsReturnNodeResults()
    {
        var image = Compile("""
            function run() {
                const s = "Hello, World";
                return (s.slice(7) === "World" ? 1000 : 0)
                     + (s.indexOf("o") === 4 ? 100 : 0)
                     + (s.split(", ")[0] === "Hello" ? 10 : 0)
                     + ("  pad  ".trim() === "pad" ? 1 : 0);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(1111, result);
    }

    [Fact]
    [SpecificationTest("TR-038-A")]
    public void TransformStringMethodsReturnNodeResults()
    {
        var image = Compile("""
            function run() {
                const s = "abcabc";
                const parts = "a,b,c".split(",");
                return (s.replace("b", "X") === "aXcabc" ? 1000 : 0)
                     + (s.replaceAll("ab", "y") === "ycyc" ? 100 : 0)
                     + (s.repeat(2) === "abcabcabcabc" ? 10 : 0)
                     + (s.padStart(8, "*") === "**abcabc" ? 1 : 0)
                     + ("AbC".toLowerCase() === "abc" ? 10000 : 0)
                     + (parts[1] === "b" ? 100000 : 0)
                     + (s.charAt(1) === "b" ? 1000000 : 0)
                     + (s.startsWith("ab") ? 10000000 : 0)
                     + (s.endsWith("bc") ? 100000000 : 0)
                     + (s.includes("ca") ? 1000000000 : 0);
            }
            """);

        // 1000+100+10+1+10000+100000+1000000+10000000+100000000+1000000000 overflows int32 math in the test sum expression itself if accumulated in doubles is fine; expected:
        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(1111111111, result);
    }

    [Fact]
    [SpecificationTest("TR-038-A")]
    public void UnannotatedStringParameterSupportsMethods()
    {
        var image = Compile("""
            function probe(s) {
                return s.length * 10000 + s.charCodeAt(1) * 100
                     + (s.toUpperCase() === "ABC" ? 10 : 0) + s[0]
                     + (s === "abc" ? 100000 : 0) + (s === "abd" ? 1000000 : 0);
            }
            function run() { return probe("abc"); }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // length 3, 'b'=98, upper matches, s[0]='a'=97, s==="abc" true, s==="abd" false
        Assert.Equal(139907, result);
    }

    [Fact]
    [SpecificationTest("TR-038-B")]
    public void NumberFormattingMatchesNodeShortestRoundTrip()
    {
        var image = Compile("""
            function run() {
                const a = `${3.14159}`;
                const b = `${0.1 + 0.2}`;
                const c = `${1 / 3}`;
                const d = `${2 / 3}`;
                const e = `${3.141592653589793}`;
                return (a === "3.14159" ? 10000 : 0)
                     + (b === "0.30000000000000004" ? 1000 : 0)
                     + (c === "0.3333333333333333" ? 100 : 0)
                     + (d === "0.6666666666666666" ? 10 : 0)
                     + (e === "3.141592653589793" ? 1 : 0);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(11111, result);
    }

    [Fact]
    [SpecificationTest("TR-038-B")]
    public void ExtremeMagnitudeFormattingMatchesNode()
    {
        var image = Compile("""
            function run() {
                const a = `${1e21}`;
                const b = `${1.5e-7}`;
                const c = `${1e19}`;
                const d = `${-1e21}`;
                const e = `${0.0000012}`;
                return (a === "1e+21" ? 10000 : 0)
                     + (b === "1.5e-7" ? 1000 : 0)
                     + (c === "10000000000000000000" ? 100 : 0)
                     + (d === "-1e+21" ? 10 : 0)
                     + (e === "0.0000012" ? 1 : 0);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(11111, result);
    }

    [Fact]
    [SpecificationTest("TR-038-B")]
    public void BinaryPlusConcatenatesCallResultsReturningStrings()
    {
        var image = Compile("""
            function run() {
                function gu() { return "ab"; }
                function ga(): string { return "cd"; }
                const a = (gu() + gu()).length;
                const b = (ga() + ga()).length;
                const c = (ga() + 5).length;
                const d = (5 + gu()).length;
                return a * 1000 + b * 100 + c * 10 + d;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // "abab"=4, "cdcd"=4, "cd5"=3, "5ab"=3
        Assert.Equal(4433, result);
    }

    [Fact]
    [SpecificationTest("TR-038-B")]
    public void TopLevelAnnotatedFloatVariableFormats()
    {
        string output = Path.Combine(Path.GetTempPath(), $"tsrt-toplevel-float-{Guid.NewGuid():N}.txt").Replace('\\', '/');
        try
        {
            var image = Compile(
                "let n: number = 1.5;\n" +
                $"fs.writeFileSync(\"{output}\", `${{n}}`);\n");

            NativeExecution.Execute<Int64Func, long>(image, "$main", f => f());
            Assert.Equal("1.5", File.ReadAllText(output));
        }
        finally
        {
            try { File.Delete(output); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }

    [Fact]
    [SpecificationTest("TR-038-B")]
    public void ExtremeMagnitudesFormatExactShortestRoundTrip()
    {
        string output = Path.Combine(Path.GetTempPath(), $"tsrt-num-extreme-{Guid.NewGuid():N}.txt").Replace('\\', '/');
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    fs.writeFileSync(\"{output}\", `${{5e-324}}|${{1.7976931348623157e308}}|${{2.2250738585072014e-308}}|${{0.1}}|${{1e21}}|${{123456789012345680000}}|${{0.000001}}|${{0.0000001}}`);\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("5e-324|1.7976931348623157e+308|2.2250738585072014e-308|0.1|1e+21|123456789012345680000|0.000001|1e-7",
                File.ReadAllText(output));
        }
        finally
        {
            try { File.Delete(output); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }

    [Fact]
    [SpecificationTest("TR-038-B")]
    public void TemplateLiteralsInterpolateNumbersAndBooleans()
    {
        var image = Compile("""
            function run() {
                const a = `${42}-${true}-${1.5}-${"x"}`;
                const b = `${2 + 3}`;
                const c = `${2.5}`;
                return (a === "42-true-1.5-x" ? 100 : 0) + (b === "5" ? 10 : 0) + (c === "2.5" ? 1 : 0);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(111, result);
    }
}
