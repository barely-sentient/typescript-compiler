namespace TypeScriptRuntime.Tokenisation;

/// <summary>Tokenisation failure naming the offending source position.</summary>
public sealed class TokenisationException : Exception
{
    public TokenisationException(string message, int offset, int line, int column)
        : base(message)
    {
        Offset = offset;
        Line = line;
        Column = column;
    }

    /// <summary>0-based character offset of the offending position.</summary>
    public int Offset { get; }

    /// <summary>1-based line of the offending position.</summary>
    public int Line { get; }

    /// <summary>1-based column of the offending position.</summary>
    public int Column { get; }
}
