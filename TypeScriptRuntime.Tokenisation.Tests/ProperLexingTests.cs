using Specman.Testing;
using TypeScriptRuntime.Tokenisation;

namespace TypeScriptRuntime.Tokenisation.Tests;

/// <summary>TR-001 hardened corpus: every keyword (incl. contextual) is a
/// Keyword{NamePascal} token, numbers/strings are validated, identifiers are
/// Unicode-correct, JSX strings have no escapes, and context-sensitive
/// lexemes use two-token heuristics.</summary>
public class ProperLexingTests
{
    private static TokenKind[] Kinds(string source) =>
        Tokeniser.Tokenise(source).Select(t => t.Kind).ToArray();

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void ContextualKeywordsAreKeywordTokensNotIdentifiers()
    {
        var tokens = Tokeniser.Tokenise(
            "async of get set constructor override out accessor assert intrinsic " +
            "any unknown never string number boolean object symbol bigint undefined unique global module require");

        Assert.Equal(
            [TokenKind.KeywordAsync, TokenKind.KeywordOf, TokenKind.KeywordGet, TokenKind.KeywordSet,
             TokenKind.KeywordConstructor, TokenKind.KeywordOverride, TokenKind.KeywordOut, TokenKind.KeywordAccessor,
             TokenKind.KeywordAssert, TokenKind.KeywordIntrinsic,
             TokenKind.KeywordAny, TokenKind.KeywordUnknown, TokenKind.KeywordNever, TokenKind.KeywordString,
             TokenKind.KeywordNumber, TokenKind.KeywordBoolean, TokenKind.KeywordObject, TokenKind.KeywordSymbol,
             TokenKind.KeywordBigInt, TokenKind.KeywordUndefined, TokenKind.KeywordUnique, TokenKind.KeywordGlobal,
             TokenKind.KeywordModule, TokenKind.KeywordRequire, TokenKind.EndOfFile],
            tokens.Select(t => t.Kind).ToArray());
        Assert.DoesNotContain(tokens, t => t.Kind == TokenKind.Identifier);
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void ContextualKeywordsAfterDotAreKeywordTokens()
    {
        var kinds = Kinds("value.async = value.get(value.set);");

        Assert.Equal(
            [TokenKind.Identifier, TokenKind.Dot, TokenKind.KeywordAsync, TokenKind.Assign,
             TokenKind.Identifier, TokenKind.Dot, TokenKind.KeywordGet,
             TokenKind.LeftParen, TokenKind.Identifier, TokenKind.Dot, TokenKind.KeywordSet,
             TokenKind.RightParen, TokenKind.Semicolon, TokenKind.EndOfFile],
            kinds);
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void ContextualKeywordDeclaredNameIsKeywordToken()
    {
        var kinds = Kinds("const get = async () => await x.of;");

        Assert.Equal(
            [TokenKind.KeywordConst, TokenKind.KeywordGet, TokenKind.Assign, TokenKind.KeywordAsync,
             TokenKind.LeftParen, TokenKind.RightParen, TokenKind.Arrow, TokenKind.KeywordAwait,
             TokenKind.Identifier, TokenKind.Dot, TokenKind.KeywordOf, TokenKind.Semicolon, TokenKind.EndOfFile],
            kinds);
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void NumericTrailingDotBeforeMemberAccess()
    {
        var tokens = Tokeniser.Tokenise("const s = 1..toString();");

        Assert.Equal(
            [TokenKind.KeywordConst, TokenKind.Identifier, TokenKind.Assign, TokenKind.NumericLiteral,
             TokenKind.Dot, TokenKind.Identifier, TokenKind.LeftParen, TokenKind.RightParen,
             TokenKind.Semicolon, TokenKind.EndOfFile],
            tokens.Select(t => t.Kind).ToArray());
        Assert.Equal("1.", tokens[3].Text);
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void UnicodeIdentifiersBomAndEscapedIdentifierStart()
    {
        var tokens = Tokeniser.Tokenise("\uFEFFconst caf\u00E9 = 1; const \\u0061syncValue = 2;");

        Assert.Equal(
            [TokenKind.KeywordConst, TokenKind.Identifier, TokenKind.Assign, TokenKind.NumericLiteral, TokenKind.Semicolon,
             TokenKind.KeywordConst, TokenKind.Identifier, TokenKind.Assign, TokenKind.NumericLiteral, TokenKind.Semicolon,
             TokenKind.EndOfFile],
            tokens.Select(t => t.Kind).ToArray());
        Assert.Equal("caf\u00E9", tokens[1].Text);
        Assert.Equal("\\u0061syncValue", tokens[6].Text);
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void SupplementaryPlaneIdentifier()
    {
        var tokens = Tokeniser.Tokenise("let \U00010400 = 1;");

        Assert.Equal(TokenKind.Identifier, tokens[1].Kind);
        Assert.Equal("\U00010400", tokens[1].Text);
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void LineSeparatorCountsAsLineBreakForPositions()
    {
        var tokens = Tokeniser.Tokenise("let a = 1;\u2028let b = 2;");
        var b = tokens.Single(t => t.Text == "b");

        Assert.Equal(2, b.Line);
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void PostfixPrefixAndRegexHeuristics()
    {
        var kinds = Kinds("let q = a++ / b; let r = a! < b; function f() { return /x/; }");

        Assert.Equal(
            [TokenKind.KeywordLet, TokenKind.Identifier, TokenKind.Assign, TokenKind.Identifier, TokenKind.PlusPlus,
             TokenKind.Slash, TokenKind.Identifier, TokenKind.Semicolon,
             TokenKind.KeywordLet, TokenKind.Identifier, TokenKind.Assign, TokenKind.Identifier, TokenKind.Not,
             TokenKind.LessThan, TokenKind.Identifier, TokenKind.Semicolon,
             TokenKind.KeywordFunction, TokenKind.Identifier, TokenKind.LeftParen, TokenKind.RightParen,
             TokenKind.LeftBrace, TokenKind.KeywordReturn, TokenKind.RegularExpressionLiteral, TokenKind.Semicolon,
             TokenKind.RightBrace, TokenKind.EndOfFile],
            kinds);
    }

    [Fact]
    [SpecificationTest("TR-001-B")]
    public void AsyncArrowReturningJsx()
    {
        var kinds = Kinds("const render = async () => <span>hi</span>;");

        Assert.Equal(
            [TokenKind.KeywordConst, TokenKind.Identifier, TokenKind.Assign, TokenKind.KeywordAsync,
             TokenKind.LeftParen, TokenKind.RightParen, TokenKind.Arrow,
             TokenKind.LessThan, TokenKind.Identifier, TokenKind.GreaterThan, TokenKind.JsxText,
             TokenKind.LessThan, TokenKind.Slash, TokenKind.Identifier, TokenKind.GreaterThan,
             TokenKind.Semicolon, TokenKind.EndOfFile],
            kinds);
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void DecoratorAtAndQuestionDotDigitLookahead()
    {
        Assert.Equal(
            [TokenKind.At, TokenKind.Identifier, TokenKind.LeftParen, TokenKind.RightParen, TokenKind.EndOfFile],
            Kinds("@Component()"));
        // '?.' followed by a digit is conditional '?' + '.5', not optional chaining.
        Assert.Equal(
            [TokenKind.KeywordConst, TokenKind.Identifier, TokenKind.Assign, TokenKind.Identifier,
             TokenKind.Question, TokenKind.NumericLiteral, TokenKind.Colon, TokenKind.Identifier,
             TokenKind.Semicolon, TokenKind.EndOfFile],
            Kinds("const v = a?.5 : b;"));
    }

    [Fact]
    [SpecificationTest("TR-001-B")]
    public void JsxBooleanAttributeAndSpreadAttribute()
    {
        var kinds = Kinds("const el = <Comp disabled {...props} />;");

        Assert.Equal(
            [TokenKind.KeywordConst, TokenKind.Identifier, TokenKind.Assign,
             TokenKind.LessThan, TokenKind.Identifier, TokenKind.Identifier,
             TokenKind.LeftBrace, TokenKind.Ellipsis, TokenKind.Identifier, TokenKind.RightBrace,
             TokenKind.Slash, TokenKind.GreaterThan, TokenKind.Semicolon, TokenKind.EndOfFile],
            kinds);
    }

    [Fact]
    [SpecificationTest("TR-001-B")]
    public void JsxAttributeStringBackslashDoesNotEscapeQuote()
    {
        // Runtime source: const e = <a title="a\"b">x</a>;
        // In JSX the backslash is literal, so the string ends at the quote after
        // it and the next attribute string (starting at offset 24) is unterminated.
        var ex = Assert.Throws<TokenisationException>(
            () => Tokeniser.Tokenise("const e = <a title=\"a\\\"b\">x</a>;"));

        Assert.Equal(24, ex.Offset);
        Assert.Contains("unterminated JSX attribute string", ex.Message);
    }

    [Fact]
    [SpecificationTest("TR-001-C")]
    public void InvalidNumericLiteralsAreTokenisationErrors()
    {
        string[] invalid = ["let x = 1__000;", "let x = 1e;", "let x = 0x;", "let x = 0x_FF;", "let x = 1.5n;", "let x = 12abc;"];
        foreach (string source in invalid)
        {
            var ex = Assert.Throws<TokenisationException>(() => Tokeniser.Tokenise(source));
            Assert.Contains("line 1", ex.Message);
        }
    }

    [Fact]
    [SpecificationTest("TR-001-C")]
    public void InvalidStringEscapeIsTokenisationErrorAtEscapePosition()
    {
        var ex = Assert.Throws<TokenisationException>(() => Tokeniser.Tokenise("const s = \"\\xZZ\";"));

        Assert.Equal(11, ex.Offset);
        Assert.Contains("invalid escape", ex.Message);
    }
}
