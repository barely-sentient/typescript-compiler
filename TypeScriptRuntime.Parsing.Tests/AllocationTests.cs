using Specman.Testing;
using TypeScriptRuntime.Parsing;
using TypeScriptRuntime.Tokenisation;

namespace TypeScriptRuntime.Parsing.Tests;

public class AllocationTests
{
    private const string BenchmarkSource = """
        import { helper } from "./helper";
        interface Shape { area(): number; label?: string; }
        type Pair<T> = [T, T];
        type EventName = `user:${string}`;
        enum Colour { Red, Green = 2 }
        class Point extends Base implements Shape {
          constructor(private x: number, private y: number) { this.x = x; this.y = y; }
          area(): number { return helper(this.x * this.y); }
          label?: string;
          describe(): string { return `point ${this.x},${this.y}`; }
        }
        function total(items: number[]): number {
          let sum = 0;
          for (const item of items) { sum += item * 2; }
          for (let i = 0; i < items.length; i++) { sum += items[i] ?? 0; }
          if (sum > 10) { return sum; } else { return 0; }
        }
        async function render(name: string): Promise<JsxElement> {
          const items = await load<Todo>(name);
          return <div className="list">{items.map((item) => <span key={item.id}>{item.title}</span>)}</div>;
        }
        const config = { retries: 3, tags: ["a", "b"], nested: { enabled: true } };
        const { retries, ...rest } = config;
        export const answer: number = total([1, 2, 3]);
        export default render;
        """;

    // Recorded baseline: TR-005 reuse (pooled parser/registry/interner/token
    // buffer, span interning) measured 33,901 bytes/parse on this corpus;
    // baseline is that mean with ~33% headroom for runtime variance.
    private const double BaselineBytesPerParse = 45000;

    [Fact]
    [SpecificationTest("TR-005-A")]
    public void BenchmarkAllocationsAtOrBelowBaseline()
    {
        for (int i = 0; i < 100; i++) AstParser.Parse(BenchmarkSource);

        GC.Collect();
        GC.Collect();
        long before = GC.GetAllocatedBytesForCurrentThread();
        const int iterations = 300;
        for (int i = 0; i < iterations; i++) AstParser.Parse(BenchmarkSource);
        long after = GC.GetAllocatedBytesForCurrentThread();

        double bytesPerParse = (after - before) / (double)iterations;
        Assert.True(
            bytesPerParse <= BaselineBytesPerParse,
            $"benchmark parse allocated {bytesPerParse:F0} bytes/parse, above baseline {BaselineBytesPerParse:F0} bytes/parse");
    }

    [Fact]
    [SpecificationTest("TR-005-B")]
    public void SuccessiveTokenisationsReuseSuppliedBuffer()
    {
        var interner = new TokenInterner();
        var buffer = new List<Token>();

        var first = Tokeniser.Tokenise("let a = 1;", interner, buffer);
        var second = Tokeniser.Tokenise("const longer = 42;", interner, buffer);

        Assert.Same(buffer, first);
        Assert.Same(buffer, second);
        Assert.Equal(
            [TokenKind.KeywordConst, TokenKind.Identifier, TokenKind.Assign, TokenKind.NumericLiteral, TokenKind.Semicolon, TokenKind.EndOfFile],
            second.Select(t => t.Kind).ToArray());
    }

    [Fact]
    [SpecificationTest("TR-005-B")]
    public void ParserDoesNotCopyTokenArrayOnSuccessiveParses()
    {
        var tokens = Tokeniser.Tokenise("const x = 1;").ToList();

        var first = new Parser(tokens);
        var firstProgram = first.ParseProgram();
        var second = new Parser(tokens);

        Assert.Same(tokens, first.Tokens);
        Assert.Same(tokens, second.Tokens);
        Assert.Single(firstProgram.Statements);
        Assert.Single(second.ParseProgram().Statements);
    }

    [Fact]
    [SpecificationTest("TR-005-B")]
    public void ParserResetReusesInstanceAcrossParses()
    {
        var parser = new Parser(Tokeniser.Tokenise("const a = 1;"));
        var first = parser.ParseProgram();

        parser.Reset(Tokeniser.Tokenise("let b = 2; let c = 3;"));
        var second = parser.ParseProgram();

        Assert.Single(first.Statements);
        Assert.Equal(2, second.Statements.Count);
        Assert.Equal(TokenKind.KeywordLet, Assert.IsType<VariableDeclarationNode>(second.Statements[0]).DeclarationKind);
    }

    [Fact]
    [SpecificationTest("TR-005-C")]
    public void RepeatedTokenTextsShareCanonicalStringInstance()
    {
        var interner = new TokenInterner();
        var tokens = Tokeniser.Tokenise("let caf\u00E9 = caf\u00E9 + caf\u00E9;", interner);

        var cafeTokens = tokens.Where(t => t.Text == "caf\u00E9").ToArray();
        Assert.True(cafeTokens.Length == 3, $"expected 3 café tokens, got {cafeTokens.Length}");
        Assert.Same(cafeTokens[0].Text, cafeTokens[1].Text);
        Assert.Same(cafeTokens[1].Text, cafeTokens[2].Text);
        foreach (var token in tokens)
            Assert.Same(token.Text, interner.GetText(token.InternedId));
    }

    [Fact]
    [SpecificationTest("TR-005-C")]
    public void ParserNamesReuseTokenStringInstances()
    {
        var program = AstParser.Parse("const caf\u00E9 = caf\u00E9;");
        var declaration = Assert.IsType<VariableDeclarationNode>(Assert.Single(program.Statements));
        var declarator = Assert.Single(declaration.Declarations);
        var declaredName = Assert.IsType<IdentifierNode>(declarator.Name);
        var initializerName = Assert.IsType<IdentifierNode>(declarator.Initializer);

        Assert.Same(declaredName.Name, initializerName.Name);
        Assert.Same(declaredName.Name, declaredName.Token.Text);
    }
}
