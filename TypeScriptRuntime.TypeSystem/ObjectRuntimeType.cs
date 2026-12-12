namespace TypeScriptRuntime.TypeSystem;

/// <summary>One laid-out object field: name, type, byte offset, and field size (TR-006-B).
/// Readonly/optional modifiers are retained from signatures and mapped types (TR-027-B).</summary>
public sealed record FieldLayout(string Name, RuntimeType Type, int Offset, bool IsReadonly = false, bool IsOptional = false)
{
    public int Size => Type.Size;
}

/// <summary>
/// An object type with defined field offsets (TR-006-B). Fields are laid out
/// sequentially with per-field alignment and tail padding
/// (e.g. {boolean, number, boolean} → offsets 0/8/16, size 24).
/// Duplicate field names are rejected so offsets stay unambiguous.
/// </summary>
public sealed class ObjectRuntimeType : RuntimeType
{
    private readonly Dictionary<string, FieldLayout> _byName;

    public ObjectRuntimeType(IReadOnlyList<(string Name, RuntimeType Type)> fields)
        : this(fields.Select(f => (f.Name, f.Type, false, false)).ToArray())
    {
    }

    public ObjectRuntimeType(IReadOnlyList<(string Name, RuntimeType Type, bool IsReadonly, bool IsOptional)> fields)
    {
        ArgumentNullException.ThrowIfNull(fields);
        var types = fields.Select(f => f.Type).ToArray();
        var (size, alignment, offsets) = LayoutCalculator.Compute(types);
        var layouts = new FieldLayout[fields.Count];
        _byName = new Dictionary<string, FieldLayout>(StringComparer.Ordinal);
        for (int i = 0; i < fields.Count; i++)
        {
            var layout = new FieldLayout(fields[i].Name, fields[i].Type, offsets[i], fields[i].IsReadonly, fields[i].IsOptional);
            if (!_byName.TryAdd(fields[i].Name, layout))
                throw new ArgumentException($"Duplicate field name '{fields[i].Name}' in object type.", nameof(fields));
            layouts[i] = layout;
        }
        Fields = layouts;
        Size = size;
        Alignment = alignment;
    }

    public IReadOnlyList<FieldLayout> Fields { get; }
    public override int Size { get; }
    public override int Alignment { get; }
    public override RuntimeTypeKind Kind => RuntimeTypeKind.Object;
    public override bool IsReferenceType => false; // inline layout value; boxing is a codegen decision (TR-012)

    public FieldLayout? GetField(string name) => _byName.GetValueOrDefault(name);

    /// <exception cref="ArgumentException">No field with that name.</exception>
    public int GetFieldOffset(string name) =>
        _byName.TryGetValue(name, out var field)
            ? field.Offset
            : throw new ArgumentException($"Object type has no field '{name}'.", nameof(name));
}
