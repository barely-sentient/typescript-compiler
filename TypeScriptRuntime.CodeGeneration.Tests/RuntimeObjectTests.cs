using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

public class RuntimeObjectTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new IrLoweringPipeline().Lower(AstParser.Parse(source)));

    [Fact]
    [SpecificationTest("TR-017-A")]
    public void ObjectLiteralMembersStoreAndLoadInGeneratedCode()
    {
        var image = Compile("""
            function f() { const o = { a: 1, b: 2 }; o.a = 5; return o.a + o.b; }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
        Assert.Equal(7, result);
    }

    [Fact]
    [SpecificationTest("TR-017-B")]
    public void ArrayLiteralElementsStoreAndLoadInGeneratedCode()
    {
        var image = Compile("""
            function f() { const a = [10, 20, 30]; a[1] = 99; return a[0] + a[1] + a[2]; }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
        Assert.Equal(139, result); // 10 + 99 (overwritten) + 30
    }

    [Fact]
    [SpecificationTest("TR-017-B")]
    public void ArrayDynamicIndexLoadsInGeneratedCode()
    {
        var image = Compile("""
            function f(i) { const a = [10, 20, 30]; return a[i]; }
            """);

        long result = NativeExecution.Execute<Int64Unary, long>(image, "f", f => f(2));
        Assert.Equal(30, result);
    }

    [Fact]
    [SpecificationTest("TR-017-C")]
    public void MemberOutsideAllocatedLayoutFailsNamingTheOperation()
    {
        // Object fields outside the layout became dynamic in TR-037; named
        // members on arrays remain diagnosed by name.
        var ex = Assert.Throws<MachineCodeException>(() => Compile("""
            function f() { const a = [1, 2]; return a.foo; }
            """));

        Assert.Contains("LoadMember", ex.Message);
        Assert.Contains("'foo'", ex.Message);
    }
}
