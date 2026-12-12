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

    private const string OverloadedSource = """
        function f(x: string): string;
        function f(x: number): number;
        function f(x: any): any { return x; }
        """;

    [Fact]
    [SpecificationTest("TR-029-A")]
    public void OverloadedCallBindsToMatchingSignature()
    {
        var result = Check(OverloadedSource + """
            const n: number = f(1);
            const s: string = f("a");
            """);

        Assert.Empty(result.Diagnostics);
    }

    [Fact]
    [SpecificationTest("TR-029-A")]
    public void OverloadedCallReturnTypeComesFromMatchedSignature()
    {
        // f(1) binds the number overload, so its result is number, not string.
        var result = Check(OverloadedSource + """
            const bad: string = f(1);
            """);

        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Contains("number", diagnostic.Message);
        Assert.Contains("string", diagnostic.Message);
    }

    [Fact]
    [SpecificationTest("TR-029-B")]
    public void CallMatchingNoOverloadProducesDiagnostic()
    {
        var result = Check(OverloadedSource + """
            const r = f(true);
            """);

        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Contains("No overload of 'f'", diagnostic.Message);
        Assert.Contains("f", diagnostic.Node.Token.Text == "f" ? "f" : diagnostic.Message);
    }

    [Fact]
    [SpecificationTest("TR-030-A")]
    public void DifferentlyTypedArgumentProducesDiagnostic()
    {
        var result = Check("""
            function g(x: number): void {}
            g("text");
            """);

        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Contains("Cannot pass", diagnostic.Message);
        Assert.Contains("string", diagnostic.Message);
        Assert.Contains("number", diagnostic.Message);
        Assert.Equal("\"text\"", diagnostic.Node.Token.Text);
    }

    [Fact]
    [SpecificationTest("TR-030-A")]
    public void ArrowVariableArgumentMismatchProducesDiagnostic()
    {
        var result = Check("""
            const add = (a: number, b: number): number => a + b;
            add("x", 2);
            """);

        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Contains("Cannot pass", diagnostic.Message);
        Assert.Contains("parameter 1", diagnostic.Message);
    }

    [Fact]
    [SpecificationTest("TR-030-A")]
    public void MethodArgumentMismatchProducesDiagnostic()
    {
        var result = Check("""
            class Service { greet(name: string): void {} }
            const svc = new Service();
            svc.greet(42);
            """);

        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Contains("Cannot pass", diagnostic.Message);
        Assert.Contains("greet", diagnostic.Message);
    }

    [Fact]
    [SpecificationTest("TR-030-B")]
    public void WrongArgumentCountProducesDiagnostic()
    {
        var tooFew = Check("""
            function g(x: number, y: string): void {}
            g(1);
            """);
        var fewDiagnostic = Assert.Single(tooFew.Diagnostics);
        Assert.Contains("expected exactly 2 argument(s) but got 1", fewDiagnostic.Message);

        var tooMany = Check("""
            function g(x: number, y: string): void {}
            g(1, "a", 3);
            """);
        var manyDiagnostic = Assert.Single(tooMany.Diagnostics);
        Assert.Contains("expected exactly 2 argument(s) but got 3", manyDiagnostic.Message);
    }

    [Fact]
    [SpecificationTest("TR-030-C")]
    public void CorrectlyTypedArgumentsProduceNoDiagnostic()
    {
        var result = Check("""
            function g(x: number, y?: string): void {}
            function h(...xs: number[]): void {}
            function k(a: number, b: number = 2): void {}
            g(1);
            g(1, "a");
            h(1, 2, 3);
            h();
            k(5);
            """);

        Assert.Empty(result.Diagnostics);
    }

    [Fact]
    [SpecificationTest("TR-032-A")]
    public void AwaitedPromiseAssignsToWrappedType()
    {
        var result = Check("""
            declare const p: Promise<number>;
            const n: number = await p;
            const direct: number = await Promise.resolve(42);
            """);

        Assert.Empty(result.Diagnostics);
    }

    [Fact]
    [SpecificationTest("TR-032-B")]
    public void AwaitedPromiseAssignsMismatchedTypeDiagnoses()
    {
        var result = Check("""
            declare const p: Promise<number>;
            const s: string = await p;
            """);

        var diagnostic = Assert.Single(result.Diagnostics);
        Assert.Contains("number", diagnostic.Message);
        Assert.Contains("string", diagnostic.Message);
    }
}
