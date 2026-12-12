namespace TypeScriptRuntime.Tokenisation;

/// <summary>
/// Interns distinct token texts to integer IDs (TR-002). Each distinct text is
/// stored exactly once; IDs are assigned sequentially from 0 in first-seen
/// order and are stable for the life of the interner. Owns the table only —
/// not scanning (TR-001) or the declarative registry (TR-003).
/// </summary>
public sealed class TokenInterner
{
    private readonly Dictionary<string, int> _ids = new(StringComparer.Ordinal);
    private readonly List<string> _texts = [];

    /// <summary>Number of distinct texts interned so far (one entry each).</summary>
    public int Count => _texts.Count;

    /// <summary>The interned texts in ID order (<c>Entries[id]</c> is the text for that ID).</summary>
    public IReadOnlyList<string> Entries => _texts.AsReadOnly();

    /// <summary>Returns the existing ID for <paramref name="text"/>, or interns it and returns the new ID.</summary>
    public int Intern(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (_ids.TryGetValue(text, out int id)) return id;
        id = _texts.Count;
        _ids.Add(text, id);
        _texts.Add(text);
        return id;
    }

    /// <summary>Looks up the ID for a previously interned text without adding it.</summary>
    public bool TryGetId(string text, out int id)
    {
        ArgumentNullException.ThrowIfNull(text);
        return _ids.TryGetValue(text, out id);
    }

    /// <summary>Returns the text stored under <paramref name="id"/>.</summary>
    /// <exception cref="ArgumentOutOfRangeException">ID not in the table.</exception>
    public string GetText(int id)
    {
        if ((uint)id >= (uint)_texts.Count)
            throw new ArgumentOutOfRangeException(nameof(id), id, "No interned token text has this ID.");
        return _texts[id];
    }
}
