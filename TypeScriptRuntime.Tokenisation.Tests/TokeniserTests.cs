using Specman.Testing;
using TypeScriptRuntime.Tokenisation;

namespace TypeScriptRuntime.Tokenisation.Tests;

public class TokeniserTypeScriptCorpusTests
{
    private static TokenKind[] Kinds(string source) =>
        Tokeniser.Tokenise(source).Select(t => t.Kind).ToArray();

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void KeywordsIdentifiersAndTypes()
    {
        var kinds = Kinds("let total: number = 42;");

        Assert.Equal(
            [TokenKind.KeywordLet, TokenKind.Identifier, TokenKind.Colon, TokenKind.KeywordNumber,
             TokenKind.Assign, TokenKind.NumericLiteral, TokenKind.Semicolon, TokenKind.EndOfFile],
            kinds);
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void OperatorsUseLongestMatch()
    {
        var kinds = Kinds("a === b !== c && d ?? e?.f >>>= 2;");

        Assert.Equal(
            [TokenKind.Identifier, TokenKind.StrictEquals, TokenKind.Identifier, TokenKind.StrictNotEquals,
             TokenKind.Identifier, TokenKind.LogicAnd, TokenKind.Identifier, TokenKind.NullCoalescing,
             TokenKind.Identifier, TokenKind.QuestionDot, TokenKind.Identifier,
             TokenKind.ShiftRightUnsignedAssign, TokenKind.NumericLiteral, TokenKind.Semicolon, TokenKind.EndOfFile],
            kinds);
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void NumericLiteralFormsHaveExactText()
    {
        var tokens = Tokeniser.Tokenise("0xFF 0b101 0o17 1_000 3.14 1e-3 10n .5");

        Assert.All(tokens.Take(8), t => Assert.Equal(TokenKind.NumericLiteral, t.Kind));
        Assert.Equal(
            ["0xFF", "0b101", "0o17", "1_000", "3.14", "1e-3", "10n", ".5"],
            tokens.Take(8).Select(t => t.Text).ToArray());
        Assert.Equal(TokenKind.EndOfFile, tokens[8].Kind);
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void StringsEscapesAndComments()
    {
        var tokens = Tokeniser.Tokenise("const s = \"a\\\"b\"; // note\n/* block */ let t = 'x';");

        Assert.Equal(
            [TokenKind.KeywordConst, TokenKind.Identifier, TokenKind.Assign, TokenKind.StringLiteral, TokenKind.Semicolon,
             TokenKind.KeywordLet, TokenKind.Identifier, TokenKind.Assign, TokenKind.StringLiteral, TokenKind.Semicolon,
             TokenKind.EndOfFile],
            tokens.Select(t => t.Kind).ToArray());
        Assert.Equal("\"a\\\"b\"", tokens[3].Text);
        Assert.Equal("'x'", tokens[8].Text);
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void TemplateLiteralWithNestedInterpolation()
    {
        var tokens = Tokeniser.Tokenise("const m = `hi ${name} and ${`nested ${x}`} done`;");

        Assert.Equal(
            [TokenKind.KeywordConst, TokenKind.Identifier, TokenKind.Assign,
             TokenKind.TemplateHead, TokenKind.Identifier, TokenKind.RightBrace, TokenKind.TemplateMiddle,
             TokenKind.TemplateHead, TokenKind.Identifier, TokenKind.RightBrace, TokenKind.TemplateTail,
             TokenKind.RightBrace, TokenKind.TemplateTail, TokenKind.Semicolon, TokenKind.EndOfFile],
            tokens.Select(t => t.Kind).ToArray());
        Assert.Equal("`hi ${", tokens[3].Text);
        Assert.Equal(" and ${", tokens[6].Text);
        Assert.Equal("`nested ${", tokens[7].Text);
        Assert.Equal("`", tokens[10].Text);
        Assert.Equal(" done`", tokens[12].Text);
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void TemplateLiteralWithoutInterpolationIsSingleTail()
    {
        var kinds = Kinds("`plain`;");

        Assert.Equal([TokenKind.TemplateTail, TokenKind.Semicolon, TokenKind.EndOfFile], kinds);
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void RegexLiteralVersusDivide()
    {
        var tokens = Tokeniser.Tokenise("let r = /ab\\/c/gi; let q = a / b / c;");

        Assert.Equal(
            [TokenKind.KeywordLet, TokenKind.Identifier, TokenKind.Assign, TokenKind.RegularExpressionLiteral, TokenKind.Semicolon,
             TokenKind.KeywordLet, TokenKind.Identifier, TokenKind.Assign, TokenKind.Identifier, TokenKind.Slash,
             TokenKind.Identifier, TokenKind.Slash, TokenKind.Identifier, TokenKind.Semicolon, TokenKind.EndOfFile],
            tokens.Select(t => t.Kind).ToArray());
        Assert.Equal("/ab\\/c/gi", tokens[3].Text);
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void TypeScriptTypeSyntaxAndGenericsAreNotJsx()
    {
        var kinds = Kinds("interface Point { x: number; y?: string } type Pair<T> = [T, T]; function id<T>(v: T): T { return v; }");

        Assert.Equal(
            [TokenKind.KeywordInterface, TokenKind.Identifier, TokenKind.LeftBrace,
             TokenKind.Identifier, TokenKind.Colon, TokenKind.KeywordNumber, TokenKind.Semicolon,
             TokenKind.Identifier, TokenKind.Question, TokenKind.Colon, TokenKind.KeywordString, TokenKind.RightBrace,
             TokenKind.KeywordType, TokenKind.Identifier, TokenKind.LessThan, TokenKind.Identifier, TokenKind.GreaterThan,
             TokenKind.Assign, TokenKind.LeftBracket, TokenKind.Identifier, TokenKind.Comma,
             TokenKind.Identifier, TokenKind.RightBracket, TokenKind.Semicolon,
             TokenKind.KeywordFunction, TokenKind.Identifier, TokenKind.LessThan, TokenKind.Identifier, TokenKind.GreaterThan,
             TokenKind.LeftParen, TokenKind.Identifier, TokenKind.Colon, TokenKind.Identifier, TokenKind.RightParen,
             TokenKind.Colon, TokenKind.Identifier, TokenKind.LeftBrace,
             TokenKind.KeywordReturn, TokenKind.Identifier, TokenKind.Semicolon, TokenKind.RightBrace, TokenKind.EndOfFile],
            kinds);
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void PrivateNamesAndThisMemberAccess()
    {
        var tokens = Tokeniser.Tokenise("class C { #v = 1; private m(): number { return this.#v; } }");

        Assert.Equal(
            [TokenKind.KeywordClass, TokenKind.Identifier, TokenKind.LeftBrace,
             TokenKind.Identifier, TokenKind.Assign, TokenKind.NumericLiteral, TokenKind.Semicolon,
             TokenKind.KeywordPrivate, TokenKind.Identifier, TokenKind.LeftParen, TokenKind.RightParen,
             TokenKind.Colon, TokenKind.KeywordNumber, TokenKind.LeftBrace,
             TokenKind.KeywordReturn, TokenKind.KeywordThis, TokenKind.Dot, TokenKind.Identifier, TokenKind.Semicolon,
             TokenKind.RightBrace, TokenKind.RightBrace, TokenKind.EndOfFile],
            tokens.Select(t => t.Kind).ToArray());
        Assert.Equal("#v", tokens[3].Text);
        Assert.Equal("#v", tokens[17].Text);
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void GenericArrowTypeParametersAreNotJsx()
    {
        // TSX: <T,>(...) is a generic arrow, not a JSX element <T>.
        var kinds = Kinds("const id = <T,>(v: T) => v;");

        Assert.Equal(
            [TokenKind.KeywordConst, TokenKind.Identifier, TokenKind.Assign,
             TokenKind.LessThan, TokenKind.Identifier, TokenKind.Comma, TokenKind.GreaterThan,
             TokenKind.LeftParen, TokenKind.Identifier, TokenKind.Colon, TokenKind.Identifier, TokenKind.RightParen,
             TokenKind.Arrow, TokenKind.Identifier, TokenKind.Semicolon, TokenKind.EndOfFile],
            kinds);
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void TokenPositionsTrackLineColumnAndOffset()
    {
        var tokens = Tokeniser.Tokenise("let x = 1;\nlet y = 2;");
        var y = tokens.Single(t => t.Text == "y");

        Assert.Equal(2, y.Line);
        Assert.Equal(5, y.Column);
        Assert.Equal(15, y.Start);
    }
}

public class TokeniserJsxCorpusTests
{
    [Fact]
    [SpecificationTest("TR-001-B")]
    public void ElementWithAttributesTextAndExpressionChildren()
    {
        var tokens = Tokeniser.Tokenise("const el = <div className=\"box\" id={id}>Hello {name}!</div>;");

        Assert.Equal(
            [TokenKind.KeywordConst, TokenKind.Identifier, TokenKind.Assign,
             TokenKind.LessThan, TokenKind.Identifier, TokenKind.Identifier, TokenKind.Assign,
             TokenKind.StringLiteral, TokenKind.Identifier, TokenKind.Assign,
             TokenKind.LeftBrace, TokenKind.Identifier, TokenKind.RightBrace, TokenKind.GreaterThan,
             TokenKind.JsxText, TokenKind.LeftBrace, TokenKind.Identifier, TokenKind.RightBrace,
             TokenKind.JsxText, TokenKind.LessThan, TokenKind.Slash, TokenKind.Identifier,
             TokenKind.GreaterThan, TokenKind.Semicolon, TokenKind.EndOfFile],
            tokens.Select(t => t.Kind).ToArray());
        Assert.Equal("Hello ", tokens[14].Text);
        Assert.Equal("!", tokens[18].Text);
    }

    [Fact]
    [SpecificationTest("TR-001-B")]
    public void FragmentAndSelfClosingElement()
    {
        var kinds = Tokeniser.Tokenise("return <><br /></>;").Select(t => t.Kind).ToArray();

        Assert.Equal(
            [TokenKind.KeywordReturn, TokenKind.LessThan, TokenKind.GreaterThan,
             TokenKind.LessThan, TokenKind.Identifier, TokenKind.Slash, TokenKind.GreaterThan,
             TokenKind.LessThan, TokenKind.Slash, TokenKind.GreaterThan,
             TokenKind.Semicolon, TokenKind.EndOfFile],
            kinds);
    }

    [Fact]
    [SpecificationTest("TR-001-B")]
    public void NestedJsxInsideExpressionContainer()
    {
        var tokens = Tokeniser.Tokenise("const x = <my-list data-id={item.id}>{items.map((i) => <span>{i}</span>)}</my-list>;");

        Assert.Equal(
            [TokenKind.KeywordConst, TokenKind.Identifier, TokenKind.Assign,
             TokenKind.LessThan, TokenKind.Identifier, TokenKind.Identifier, TokenKind.Assign,
             TokenKind.LeftBrace, TokenKind.Identifier, TokenKind.Dot, TokenKind.Identifier,
             TokenKind.RightBrace, TokenKind.GreaterThan,
             TokenKind.LeftBrace, TokenKind.Identifier, TokenKind.Dot, TokenKind.Identifier,
             TokenKind.LeftParen, TokenKind.LeftParen, TokenKind.Identifier, TokenKind.RightParen,
             TokenKind.Arrow, TokenKind.LessThan, TokenKind.Identifier, TokenKind.GreaterThan,
             TokenKind.LeftBrace, TokenKind.Identifier, TokenKind.RightBrace,
             TokenKind.LessThan, TokenKind.Slash, TokenKind.Identifier, TokenKind.GreaterThan,
             TokenKind.RightParen, TokenKind.RightBrace,
             TokenKind.LessThan, TokenKind.Slash, TokenKind.Identifier, TokenKind.GreaterThan,
             TokenKind.Semicolon, TokenKind.EndOfFile],
            tokens.Select(t => t.Kind).ToArray());
        Assert.Equal("my-list", tokens[4].Text);
        Assert.Equal("data-id", tokens[5].Text);
    }

    [Fact]
    [SpecificationTest("TR-001-B")]
    public void ComparisonOperatorsAreNotJsxAfterOperands()
    {
        var kinds = Tokeniser.Tokenise("let ok = a < b && c > d;").Select(t => t.Kind).ToArray();

        Assert.Equal(
            [TokenKind.KeywordLet, TokenKind.Identifier, TokenKind.Assign, TokenKind.Identifier,
             TokenKind.LessThan, TokenKind.Identifier, TokenKind.LogicAnd,
             TokenKind.Identifier, TokenKind.GreaterThan, TokenKind.Identifier,
             TokenKind.Semicolon, TokenKind.EndOfFile],
            kinds);
    }
}

public class TokeniserErrorTests
{
    [Fact]
    [SpecificationTest("TR-001-C")]
    public void IllegalCharacterNamesItsSourcePosition()
    {
        var ex = Assert.Throws<TokenisationException>(() => Tokeniser.Tokenise("let x = 1;\nlet y = \\;"));

        Assert.Equal(19, ex.Offset);
        Assert.Equal(2, ex.Line);
        Assert.Equal(9, ex.Column);
        Assert.Contains("line 2", ex.Message);
        Assert.Contains("column 9", ex.Message);
        Assert.Contains("offset 19", ex.Message);
    }

    [Fact]
    [SpecificationTest("TR-001-C")]
    public void IllegalControlCharacterNamesItsSourcePosition()
    {
        var ex = Assert.Throws<TokenisationException>(() => Tokeniser.Tokenise("let a = \u0001;"));

        Assert.Equal(8, ex.Offset);
        Assert.Equal(1, ex.Line);
        Assert.Equal(9, ex.Column);
        Assert.Contains("illegal character", ex.Message);
    }

    [Fact]
    [SpecificationTest("TR-001-C")]
    public void UnterminatedStringNamesItsStartPosition()
    {
        var ex = Assert.Throws<TokenisationException>(() => Tokeniser.Tokenise("const s = \"abc"));

        Assert.Equal(10, ex.Offset);
        Assert.Equal(1, ex.Line);
        Assert.Equal(11, ex.Column);
        Assert.Contains("unterminated string", ex.Message);
    }
}
