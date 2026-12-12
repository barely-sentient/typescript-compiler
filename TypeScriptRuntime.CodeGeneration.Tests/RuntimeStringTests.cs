using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

public class RuntimeStringTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new IrLoweringPipeline().Lower(AstParser.Parse(source)));

    [Fact]
    [SpecificationTest("TR-019-A")]
    public void StringLengthIsReadableAtRuntime()
    {
        var image = Compile("""
            function f() { const s = "hello"; return s.length; }
            function g() { return "abc".length; }
            function h() { const s = "a\nb"; return s.length; }
            """);

        Assert.Equal(5, NativeExecution.Execute<Int64Func, long>(image, "f", f => f()));
        Assert.Equal(3, NativeExecution.Execute<Int64Func, long>(image, "g", f => f()));
        Assert.Equal(3, NativeExecution.Execute<Int64Func, long>(image, "h", f => f())); // \n decoded to one char
    }

    [Fact]
    [SpecificationTest("TR-019-B")]
    public void StringConcatenationProducesCombinedString()
    {
        var image = Compile("""
            function f() { const s = "ab" + "cd"; return s.length; }
            function g() { return ("ab" + "cd") === "abcd"; }
            function h() { const s = "ab" + "cd"; return s[2]; }
            """);

        Assert.Equal(4, NativeExecution.Execute<Int64Func, long>(image, "f", f => f()));
        Assert.Equal(1, NativeExecution.Execute<Int64Func, long>(image, "g", f => f()));
        Assert.Equal('c', NativeExecution.Execute<Int64Func, long>(image, "h", f => f()));
    }

    [Fact]
    [SpecificationTest("TR-019-C")]
    public void StringEqualityYieldsExpectedBoolean()
    {
        var image = Compile("""
            function eq() { return "abc" === "abc"; }
            function ne() { return "abc" !== "abd"; }
            function notEq() { return "abc" === "abd"; }
            function lenDiff() { return "abc" === "abcd"; }
            """);

        Assert.Equal(1, NativeExecution.Execute<Int64Func, long>(image, "eq", f => f()));
        Assert.Equal(1, NativeExecution.Execute<Int64Func, long>(image, "ne", f => f()));
        Assert.Equal(0, NativeExecution.Execute<Int64Func, long>(image, "notEq", f => f()));
        Assert.Equal(0, NativeExecution.Execute<Int64Func, long>(image, "lenDiff", f => f()));
    }
}
