using TypeScriptRuntime.Tokenisation;

namespace TypeScriptRuntime.Parsing;

/// <summary>Parse failure naming the offending token's source position (TR-004-C).</summary>
public sealed class ParseDiagnosticException : Exception
{
    public ParseDiagnosticException(string message, Token token)
        : base($"Parse error: {message} at line {token.Line}, column {token.Column} (offset {token.Start}).")
    {
        Token = token;
    }

    /// <summary>The offending token.</summary>
    public Token Token { get; }

    public int Offset => Token.Start;
    public int Line => Token.Line;
    public int Column => Token.Column;
}
