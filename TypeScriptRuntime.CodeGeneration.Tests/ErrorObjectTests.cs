using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>Error objects and throw semantics (TR-042): Error/TypeError/
/// RangeError construction with name/message, and thrown errors caught by
/// the caller with identity preserved, executed in-process.</summary>
public class ErrorObjectTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new IrLoweringPipeline().Lower(AstParser.Parse(source)));

    [Fact]
    [SpecificationTest("TR-042-A")]
    public void ErrorConstructorsExposeNameAndMessage()
    {
        var image = Compile("""
            function run() {
                const e = new Error('x');
                const te = new TypeError('bad');
                const re = new RangeError();
                return (e.name === 'Error' ? 1000 : 0)
                    + (e.message === 'x' ? 100 : 0)
                    + (te.name === 'TypeError' ? 10 : 0)
                    + te.message.length
                    + re.name.length
                    + re.message.length;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // name/message match (1110), te.message='bad' (3), re.name='RangeError' (10), re.message='' (0)
        Assert.Equal(1123, result);
    }

    [Fact]
    [SpecificationTest("TR-042-A")]
    public void ErrorCallWithoutNewAndNumericMessageConvert()
    {
        var image = Compile("""
            function run() {
                const a = Error('y');
                const b = new Error(42);
                return a.message.length * 100 + a.name.length * 10 + b.message.length;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(152, result);
    }

    [Fact]
    [SpecificationTest("TR-042-B")]
    public void ThrownErrorCaughtByCallerWithIdentityPreserved()
    {
        var image = Compile("""
            function boom(err) { throw err; }
            function run() {
                const err = new Error('kaboom');
                try { boom(err); } catch (c) {
                    return (c === err ? 1000 : 0) + (c.message === 'kaboom' ? 100 : 0) + c.name.length;
                }
                return 0;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(1105, result);
    }

    [Fact]
    [SpecificationTest("TR-042-B")]
    public void ThrownValuesBindInCatch()
    {
        var image = Compile("""
            function run() {
                let out = 0;
                try { throw new TypeError('typed'); } catch (c) { out = c.name.length * 10 + c.message.length; }
                try { throw 'plain'; } catch (c) { out += c.length; }
                return out;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // 'TypeError'=9*10 + 'typed'=5 + 'plain'=5 -> 100
        Assert.Equal(100, result);
    }
}
