namespace TypeScriptRuntime.Tokenisation;

/// <summary>One token: its kind, exact source text, the integer ID that text is
/// interned under (<see cref="InternedId"/>, TR-002), and 1-based line/column
/// plus 0-based offset of its first character.</summary>
/// <param name="Kind">The token's classification.</param>
/// <param name="Text">The exact source slice this token was scanned from.</param>
/// <param name="InternedId">Integer ID assigned by the interner for this text (TR-002).</param>
/// <param name="Start">0-based character offset of the first character.</param>
/// <param name="Line">1-based source line of the first character.</param>
/// <param name="Column">1-based column of the first character.</param>
public readonly record struct Token(TokenKind Kind, string Text, int InternedId, int Start, int Line, int Column)
{
    /// <summary>0-based offset one past the last character (<c>Start + Text.Length</c>).</summary>
    public int End => Start + Text.Length;
}
