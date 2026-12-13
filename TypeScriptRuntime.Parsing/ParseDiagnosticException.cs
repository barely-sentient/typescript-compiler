using TypeScriptRuntime.Tokenisation;

namespace TypeScriptRuntime.Parsing;

/// <summary>Parse failure naming the offending token's source position (TR-004-C).</summary>
public sealed class ParseDiagnosticException : Exception
{
    /// <summary>Creates the exception for a failure at <paramref name="token"/>.</summary>
    /// <param name="message">What the parser expected or rejected.</param>
    /// <param name="token">The offending token; its position formats the message.</param>
    public ParseDiagnosticException(string message, Token token)
        : base($"Parse error: {message} at line {token.Line}, column {token.Column} (offset {token.Start}).")
    {
        Token = token;
    }

    /// <summary>The offending token.</summary>
    public Token Token { get; }

    /// <summary>0-based offset of the offending token (mirrors <see cref="Token.Start"/>).</summary>
    public int Offset => Token.Start;
    /// <summary>1-based line of the offending token (mirrors <see cref="Token.Line"/>).</summary>
    public int Line => Token.Line;
    /// <summary>1-based column of the offending token (mirrors <see cref="Token.Column"/>).</summary>
    public int Column => Token.Column;
}
