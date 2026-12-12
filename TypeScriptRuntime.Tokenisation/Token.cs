namespace TypeScriptRuntime.Tokenisation;

/// <summary>One token: its kind, exact source text, the integer ID that text is
/// interned under (<see cref="InternedId"/>, TR-002), and 1-based line/column
/// plus 0-based offset of its first character.</summary>
public readonly record struct Token(TokenKind Kind, string Text, int InternedId, int Start, int Line, int Column)
{
    public int End => Start + Text.Length;
}
