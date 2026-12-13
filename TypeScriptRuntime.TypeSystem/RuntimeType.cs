namespace TypeScriptRuntime.TypeSystem;

/// <summary>Category of a runtime type representation (TR-006).</summary>
public enum RuntimeTypeKind
{
    /// <summary>A built-in scalar/reference primitive (number, string, boolean, …).</summary>
    Primitive,
    /// <summary>An object shape with named fields.</summary>
    Object,
    /// <summary>A homogeneous array of an element type.</summary>
    Array,
    /// <summary>A fixed-length heterogeneous tuple.</summary>
    Tuple,
    /// <summary>A callable function/method signature.</summary>
    Function,
    /// <summary>A union of member types (value may be any of them).</summary>
    Union,
    /// <summary>An intersection of member types (value satisfies all of them).</summary>
    Intersection,
    /// <summary>A single literal value used as a type (`"x"`, `42`, `true`).</summary>
    Literal,
    /// <summary>A Promise of a result type.</summary>
    Promise,
}

/// <summary>Base of the runtime-usable type system (TR-006). Every type has a
/// defined byte <see cref="Size"/> and <see cref="Alignment"/> so downstream
/// IR lowering (TR-009) and code generation (TR-012) never guess layout.
/// Semantic questions (assignability, scopes) are TR-007/TR-008, not here.</summary>
public abstract class RuntimeType
{
    /// <summary>Size in bytes of a value of this type.</summary>
    public abstract int Size { get; }

    /// <summary>Required alignment in bytes (power of two, >= 1).</summary>
    public abstract int Alignment { get; }

    /// <summary>Which category of type this is (see <see cref="RuntimeTypeKind"/>).</summary>
    public abstract RuntimeTypeKind Kind { get; }

    /// <summary>True for the built-in primitive types.</summary>
    public virtual bool IsPrimitive => false;
    /// <summary>True when values are heap references (objects, arrays, strings, …).</summary>
    public virtual bool IsReferenceType => false;

    internal static int AlignUp(int value, int alignment) =>
        alignment <= 1 ? value : (value + alignment - 1) / alignment * alignment;
}

/// <summary>Sequential struct layout: each field aligned to its type, tail padded
/// to the maximum field alignment. Shared by objects and tuples.</summary>
internal static class LayoutCalculator
{
    public static (int Size, int Alignment, int[] Offsets) Compute(IReadOnlyList<RuntimeType> fields)
    {
        var offsets = new int[fields.Count];
        int offset = 0;
        int maxAlignment = 1;
        for (int i = 0; i < fields.Count; i++)
        {
            RuntimeType field = fields[i];
            int alignment = Math.Max(1, field.Alignment);
            maxAlignment = Math.Max(maxAlignment, alignment);
            offset = RuntimeType.AlignUp(offset, alignment);
            offsets[i] = offset;
            offset += field.Size;
        }
        return (RuntimeType.AlignUp(offset, maxAlignment), maxAlignment, offsets);
    }
}

/// <summary>The primitive kinds of the runtime type system.</summary>
public enum PrimitiveKind
{
    /// <summary>IEEE f64 number.</summary>
    Number,
    /// <summary>String reference (pointer-sized).</summary>
    String,
    /// <summary>Boolean, stored in a single byte.</summary>
    Boolean,
    /// <summary>Arbitrary-precision integer (pointer-sized box).</summary>
    BigInt,
    /// <summary>Symbol value (pointer-sized).</summary>
    Symbol,
    /// <summary>TypeScript <c>any</c>: unchecked tagged value.</summary>
    Any,
    /// <summary>TypeScript <c>unknown</c>: top type requiring narrowing.</summary>
    Unknown,
    /// <summary>The generic <c>object</c> type (any non-primitive).</summary>
    Object,
    /// <summary>The <c>null</c> singleton type.</summary>
    Null,
    /// <summary>The <c>undefined</c> singleton type.</summary>
    Undefined,
    /// <summary>Function return with no value.</summary>
    Void,
    /// <summary>The uninhabited bottom type.</summary>
    Never,
}

/// <summary>A primitive runtime type with a defined size/alignment (TR-006-A).
/// Layout choices: number is f64 (8/8); string/bigint/symbol/object/null/
/// undefined are pointer-sized references (8/8); boolean is 1/1; any/unknown
/// are tagged values (8 payload + 8 tag = 16/8); void/never are uninhabited
/// or value-less (0/1).</summary>
public sealed class PrimitiveRuntimeType : RuntimeType
{
    /// <summary>Creates a primitive type with explicit layout.</summary>
    /// <param name="primitiveKind">Which primitive this describes.</param>
    /// <param name="size">Size in bytes (must be &gt;= 0).</param>
    /// <param name="alignment">Alignment in bytes (power of two, &gt;= 1).</param>
    public PrimitiveRuntimeType(PrimitiveKind primitiveKind, int size, int alignment)
    {
        if (size < 0) throw new ArgumentOutOfRangeException(nameof(size), "Primitive size cannot be negative.");
        if (alignment < 1 || (alignment & (alignment - 1)) != 0)
            throw new ArgumentOutOfRangeException(nameof(alignment), "Alignment must be a power of two >= 1.");
        PrimitiveKind = primitiveKind;
        Size = size;
        Alignment = alignment;
    }

    /// <summary>Which primitive this instance describes.</summary>
    public PrimitiveKind PrimitiveKind { get; }
    /// <inheritdoc />
    public override int Size { get; }
    /// <inheritdoc />
    public override int Alignment { get; }
    /// <inheritdoc />
    public override RuntimeTypeKind Kind => RuntimeTypeKind.Primitive;
    /// <inheritdoc />
    public override bool IsPrimitive => true;
    /// <inheritdoc />
    public override bool IsReferenceType =>
        PrimitiveKind is PrimitiveKind.String or PrimitiveKind.BigInt or PrimitiveKind.Symbol
            or PrimitiveKind.Object or PrimitiveKind.Null or PrimitiveKind.Undefined;

    /// <summary>The TypeScript keyword naming this primitive (e.g. "number").</summary>
    public string Name => PrimitiveKind.ToString().ToLowerInvariant();
}

/// <summary>Canonical primitive instances with their defined runtime sizes (TR-006-A).</summary>
public static class PrimitiveTypes
{
    /// <summary>The <c>number</c> primitive (f64, 8 bytes).</summary>
    public static PrimitiveRuntimeType Number { get; } = new(PrimitiveKind.Number, size: 8, alignment: 8);
    /// <summary>The <c>string</c> primitive (pointer, 8 bytes).</summary>
    public static PrimitiveRuntimeType String { get; } = new(PrimitiveKind.String, size: 8, alignment: 8);
    /// <summary>The <c>boolean</c> primitive (1 byte).</summary>
    public static PrimitiveRuntimeType Boolean { get; } = new(PrimitiveKind.Boolean, size: 1, alignment: 1);
    /// <summary>The <c>bigint</c> primitive (boxed pointer, 8 bytes).</summary>
    public static PrimitiveRuntimeType BigInt { get; } = new(PrimitiveKind.BigInt, size: 8, alignment: 8);
    /// <summary>The <c>symbol</c> primitive (pointer, 8 bytes).</summary>
    public static PrimitiveRuntimeType Symbol { get; } = new(PrimitiveKind.Symbol, size: 8, alignment: 8);
    /// <summary>The <c>any</c> primitive (tagged value, 16 bytes).</summary>
    public static PrimitiveRuntimeType Any { get; } = new(PrimitiveKind.Any, size: 16, alignment: 8);
    /// <summary>The <c>unknown</c> primitive (tagged value, 16 bytes).</summary>
    public static PrimitiveRuntimeType Unknown { get; } = new(PrimitiveKind.Unknown, size: 16, alignment: 8);
    /// <summary>The <c>object</c> primitive (pointer, 8 bytes).</summary>
    public static PrimitiveRuntimeType Object { get; } = new(PrimitiveKind.Object, size: 8, alignment: 8);
    /// <summary>The <c>null</c> primitive (pointer-sized singleton, 8 bytes).</summary>
    public static PrimitiveRuntimeType Null { get; } = new(PrimitiveKind.Null, size: 8, alignment: 8);
    /// <summary>The <c>undefined</c> primitive (pointer-sized singleton, 8 bytes).</summary>
    public static PrimitiveRuntimeType Undefined { get; } = new(PrimitiveKind.Undefined, size: 8, alignment: 8);
    /// <summary>The <c>void</c> primitive (no value, 0 bytes).</summary>
    public static PrimitiveRuntimeType Void { get; } = new(PrimitiveKind.Void, size: 0, alignment: 1);
    /// <summary>The <c>never</c> primitive (uninhabited, 0 bytes).</summary>
    public static PrimitiveRuntimeType Never { get; } = new(PrimitiveKind.Never, size: 0, alignment: 1);
}
