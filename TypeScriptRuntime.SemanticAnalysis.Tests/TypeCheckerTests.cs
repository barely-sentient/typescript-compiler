using Specman.Testing;
using TypeScriptRuntime.Parsing;
using TypeScriptRuntime.SemanticAnalysis;

namespace TypeScriptRuntime.SemanticAnalysis.Tests;

public class TypeCheckerTests
{
    private static TypeCheckResult Check(string source) =>
        TypeChecker.Check(AstParser.Parse(source));

    [Fact]
    [SpecificationTest("TR-008-A")]
    public void AssigningDifferentTypeThanDeclaredProducesDiagnostic()
    {
        var result = Check("""
            let count: number = 1;
            count = "oops";
            let label: string = "ok";
            label = 42;
            let flag: boolean = 1;
            """);

        Assert.Equal(3, result.Diagnostics.Count);
        Assert.Contains("string", result.Diagnostics[0].Message);
        Assert.Contains("number", result.Diagnostics[0].Message);
        Assert.Contains("no coercion", result.Diagnostics[0].Message);
        Assert.Equal("\"oops\"", result.Diagnostics[0].Node.Token.Text);
        Assert.Equal("42", result.Diagnostics[1].Node.Token.Text);
    }

    [Fact]
    [SpecificationTest("TR-008-A")]
    public void PropertyAssignmentMismatchProducesDiagnostic()
    {
        var result = Check("""
            const o: { n: number } = { n: 1 };
            o.n = "x";
            """);

        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Contains("number", diagnostic.Message);
        Assert.Contains("string", diagnostic.Message);
    }

    [Fact]
    [SpecificationTest("TR-008-A")]
    public void LiteralTypeMismatchProducesDiagnostic()
    {
        var result = Check("""let answer: "yes" = "no";""");

        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Contains("\"yes\"", diagnostic.Message);
        Assert.Contains("\"no\"", diagnostic.Message);
    }

    [Fact]
    [SpecificationTest("TR-008-B")]
    public void ReturningDifferentTypeThanDeclaredProducesDiagnostic()
    {
        var result = Check("""
            function f(): number { return "nope"; }
            function g(): string { return 5; }
            const h = (): boolean => 1;
            """);

        Assert.Equal(3, result.Diagnostics.Count);
        Assert.All(result.Diagnostics, d => Assert.Contains("return", d.Message));
        Assert.Contains("number", result.Diagnostics[0].Message);
        Assert.Contains("string", result.Diagnostics[0].Message);
        Assert.Equal("\"nope\"", result.Diagnostics[0].Node.Token.Text);
        Assert.Equal("5", result.Diagnostics[1].Node.Token.Text);
    }

    [Fact]
    [SpecificationTest("TR-008-B")]
    public void MethodReturnMismatchProducesDiagnostic()
    {
        var result = Check("""
            class Service {
              status(): number { return "down"; }
            }
            """);

        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Contains("return", diagnostic.Message);
        Assert.Contains("number", diagnostic.Message);
    }

    [Fact]
    [SpecificationTest("TR-008-C")]
    public void MatchingAssignmentsAndReturnsProduceNoDiagnostics()
    {
        var result = Check("""
            let count: number = 1;
            count = 2;
            count += 3;
            let label: string = "x";
            label = `y${count}`;
            function f(): number { return count; }
            const shrink = (): boolean => count > 0;
            const o: { n: number } = { n: 1 };
            o.n = 2;
            const arr: number[] = [1, 2];
            const maybe: number | null = null;
            const lit: "yes" = "yes";
            interface Shape { area(): number }
            const use = (): number => count;
            """);

        Assert.Empty(result.Diagnostics);
        Assert.Empty(result.Scopes.Diagnostics);
    }

    [Fact]
    [SpecificationTest("TR-008-C")]
    public void ShorthandObjectLiteralFieldsMatchDeclaredType()
    {
        var result = Check("""
            const b = 1;
            const o: { b: number } = { b };
            """);

        Assert.Empty(result.Diagnostics);
    }

    [Fact]
    [SpecificationTest("TR-008-C")]
    public void StructurallyMatchingObjectAssignmentProducesNoDiagnostic()
    {
        var result = Check("""
            interface Point { x: number; y: number }
            const p: Point = { x: 1, y: 2 };
            function area(): number { return p.x; }
            """);

        Assert.Empty(result.Diagnostics);
    }

    [Fact]
    [SpecificationTest("TR-028-C")]
    public void TypeofQueryTypeCheckingUsesReferencedValueType()
    {
        var matching = Check("""
            const answer: number = 42;
            type Answer = typeof answer;
            const copy: Answer = 7;
            """);
        Assert.Empty(matching.Diagnostics);

        var mismatched = Check("""
            const answer: number = 42;
            type Answer = typeof answer;
            const copy: Answer = "text";
            """);
        var diagnostic = Assert.Single(mismatched.Diagnostics);
        Assert.Contains("number", diagnostic.Message);
        Assert.Contains("string", diagnostic.Message);
    }
}
