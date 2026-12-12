using TypeScriptRuntime.Tokenisation;
using TypeScriptRuntime.TypeSystem;

namespace TypeScriptRuntime.IntermediateRepresentation;

/// <summary>All IR instruction opcodes (TR-009). Terminators (Branch,
/// ConditionalBranch, Return, Throw) must end a basic block.</summary>
public enum IrOpcode
{
    Constant, DeclareVariable, LoadVariable, StoreVariable,
    Binary, Unary, Update,
    LoadMember, StoreMember, LoadIndex, StoreIndex,
    AllocateObject, AllocateArray, AssignSpread, DeleteMember,
    Call, Return, Branch, ConditionalBranch, Throw, Yield,
    PushExceptionHandler, PopExceptionHandler,
}

/// <summary>Kind of a literal constant held by an IR operand.</summary>
public enum IrConstantKind { Numeric, String, Boolean, Null, Undefined }

/// <summary>An IR literal constant. Numeric values are parsed where the text
/// allows (decimal/hex/binary/octal); string values keep their raw inner text
/// (escape decoding is a later-stage concern, TR-012).</summary>
public sealed record IrConstant(IrConstantKind Kind, string Text, double? Number = null, string? StringValue = null, bool? Bool = null)
{
    public static IrConstant Numeric(string text) => new(IrConstantKind.Numeric, text, ParseNumber(text));
    public static IrConstant String(string rawTokenText) =>
        new(IrConstantKind.String, rawTokenText, StringValue: Unquote(rawTokenText));
    public static IrConstant Boolean(bool value) => new(IrConstantKind.Boolean, value ? "true" : "false", Bool: value);
    public static IrConstant Null() => new(IrConstantKind.Null, "null");
    public static IrConstant Undefined() => new(IrConstantKind.Undefined, "undefined");

    private static string Unquote(string text) =>
        text.Length >= 2 && (text[0] is '"' or '\'') && text[^1] == text[0] ? text[1..^1] : text;

    private static double? ParseNumber(string text)
    {
        string cleaned = text.Replace("_", "", StringComparison.Ordinal);
        if (cleaned.EndsWith('n')) cleaned = cleaned[..^1]; // bigint suffix: magnitude retained as double
        if (cleaned.StartsWith("0x", StringComparison.OrdinalIgnoreCase) && long.TryParse(cleaned.AsSpan(2), System.Globalization.NumberStyles.HexNumber, null, out long hex))
            return hex;
        if (cleaned.StartsWith("0b", StringComparison.OrdinalIgnoreCase) && long.TryParse(cleaned.AsSpan(2), System.Globalization.NumberStyles.BinaryNumber, null, out long bin))
            return bin;
        if (cleaned.StartsWith("0o", StringComparison.OrdinalIgnoreCase))
        {
            try { return Convert.ToInt64(cleaned[2..], 8); } catch (FormatException) { return null; }
        }
        return double.TryParse(cleaned, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out double value)
            ? value : null;
    }
}

/// <summary>Kind of an IR operand.</summary>
public enum IrOperandKind { Register, Variable, Constant, FunctionReference }

/// <summary>An IR operand: a virtual register (%n), a named variable slot, a
/// literal constant, or a reference to a named IR function.</summary>
public readonly record struct IrOperand(IrOperandKind Kind, string? Name, IrConstant? Constant)
{
    public static IrOperand Register(string name) => new(IrOperandKind.Register, name, null);
    public static IrOperand Variable(string slot) => new(IrOperandKind.Variable, slot, null);
    public static IrOperand Function(string functionName) => new(IrOperandKind.FunctionReference, functionName, null);
    public static IrOperand Literal(IrConstant constant) => new(IrOperandKind.Constant, null, constant);

    public override string ToString() => Kind switch
    {
        IrOperandKind.Constant => Constant?.Text ?? "?",
        _ => Name ?? "?",
    };
}

/// <summary>One call argument, possibly a spread.</summary>
public sealed record IrArgument(IrOperand Operand, bool IsSpread = false);

/// <summary>One IR instruction. <see cref="Result"/> is the virtual register it
/// defines (null for stores/terminators). <see cref="Name"/> carries the slot
/// name (Load/StoreVariable), member name (Load/StoreMember), special-op name
/// ("length"/"await" for Unary), or spread offset label.</summary>
public sealed class IrInstruction
{
    public required IrOpcode Opcode { get; init; }
    public string? Result { get; init; }
    public IrOperand? Left { get; init; }
    public IrOperand? Right { get; init; }
    public TokenKind? Operator { get; init; }
    public string? Name { get; init; }
    public string? TargetBlock { get; init; }
    public string? ElseBlock { get; init; }
    public IReadOnlyList<IrArgument> Arguments { get; init; } = [];
    public string? MethodName { get; init; }
    public bool IsNew { get; init; }
    public bool IsOptional { get; init; }
    public RuntimeType? Type { get; init; }
    public IrConstant? Constant { get; init; }

    /// <summary>For AllocateObject: the static field names in layout order (TR-017).</summary>
    public IReadOnlyList<string> FieldNames { get; init; } = [];

    /// <summary>For AllocateArray: the literal element count (TR-017 capacity hint).</summary>
    public int ElementCount { get; init; }

    /// <summary>For AllocateObject from <c>new</c>: the constructing class name, if any (TR-018).</summary>
    public string? ObjectTypeName { get; init; }

    /// <summary>For indirect Call: the callee operand is a closure object
    /// {code, env} rather than a raw code pointer (TR-036).</summary>
    public bool CalleeIsClosure { get; init; }

    public bool IsTerminator => Opcode is IrOpcode.Return or IrOpcode.Branch
        or IrOpcode.ConditionalBranch or IrOpcode.Throw;
}

/// <summary>A labelled basic block ending in at most one terminator.
/// <see cref="ExceptionBlock"/> is the handler block entered when an implicit
/// exception (e.g. a throwing call) escapes this block (TR-009 try lowering).</summary>
public sealed class IrBasicBlock(string label, IReadOnlyList<IrInstruction> instructions)
{
    public string Label { get; } = label;
    public IReadOnlyList<IrInstruction> Instructions { get; } = instructions;
    public string? ExceptionBlock { get; init; }
    public bool IsTerminated => Instructions.Count > 0 && Instructions[^1].IsTerminator;
}

/// <summary>One IR function parameter (a variable slot).</summary>
public sealed record IrParameter(string Name, string Slot, RuntimeType? Type);

/// <summary>One IR function: entry block plus labelled successors.</summary>
public sealed class IrFunction(
    string name, IReadOnlyList<IrParameter> parameters, RuntimeType? returnType, IReadOnlyList<IrBasicBlock> blocks)
{
    public string Name { get; } = name;
    public IReadOnlyList<IrParameter> Parameters { get; } = parameters;
    public RuntimeType? ReturnType { get; } = returnType;
    public IReadOnlyList<IrBasicBlock> Blocks { get; } = blocks;
    public IrBasicBlock EntryBlock => Blocks[0];

    public IEnumerable<IrInstruction> AllInstructions => Blocks.SelectMany(b => b.Instructions);
}

/// <summary>A lowered module: the $main entry function plus every discovered function.</summary>
public sealed class IrModule(IReadOnlyList<IrFunction> functions)
{
    public IReadOnlyList<IrFunction> Functions { get; } = functions;
    public IrFunction? GetFunction(string name) => Functions.FirstOrDefault(f => f.Name == name);
    public IEnumerable<IrInstruction> AllInstructions => Functions.SelectMany(f => f.AllInstructions);
}
