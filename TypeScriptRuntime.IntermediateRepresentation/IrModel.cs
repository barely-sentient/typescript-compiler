using TypeScriptRuntime.Tokenisation;
using TypeScriptRuntime.TypeSystem;

namespace TypeScriptRuntime.IntermediateRepresentation;

/// <summary>All IR instruction opcodes (TR-009). Terminators (Branch,
/// ConditionalBranch, Return, Throw) must end a basic block.</summary>
public enum IrOpcode
{
    /// <summary>Materialize a literal constant into a register.</summary>
    Constant,
    /// <summary>Introduce a variable slot (with optional type annotation).</summary>
    DeclareVariable,
    /// <summary>Load a variable slot into a register.</summary>
    LoadVariable,
    /// <summary>Store a register into a variable slot.</summary>
    StoreVariable,
    /// <summary>Binary operation (arithmetic, comparison, logic).</summary>
    Binary,
    /// <summary>Unary operation (negation, typeof, length, await, …).</summary>
    Unary,
    /// <summary>Increment/decrement update operation.</summary>
    Update,
    /// <summary>Load a named member of an object.</summary>
    LoadMember,
    /// <summary>Store a named member of an object.</summary>
    StoreMember,
    /// <summary>Load an indexed element.</summary>
    LoadIndex,
    /// <summary>Store an indexed element.</summary>
    StoreIndex,
    /// <summary>Allocate an object with a static field layout.</summary>
    AllocateObject,
    /// <summary>Allocate an array.</summary>
    AllocateArray,
    /// <summary>Spread-assign own properties (object/array spread).</summary>
    AssignSpread,
    /// <summary>Delete a named member.</summary>
    DeleteMember,
    /// <summary>Call a function (direct, indirect, method, or new).</summary>
    Call,
    /// <summary>Return from the function. <i>Terminator.</i></summary>
    Return,
    /// <summary>Unconditional branch. <i>Terminator.</i></summary>
    Branch,
    /// <summary>Conditional branch. <i>Terminator.</i></summary>
    ConditionalBranch,
    /// <summary>Throw a value. <i>Terminator.</i></summary>
    Throw,
    /// <summary>Yield a value from a generator.</summary>
    Yield,
    /// <summary>Push an exception-handler record for the current block.</summary>
    PushExceptionHandler,
    /// <summary>Pop the current exception handler.</summary>
    PopExceptionHandler,
}

/// <summary>Kind of a literal constant held by an IR operand.</summary>
public enum IrConstantKind
{
    /// <summary>A numeric literal (parsed value in <see cref="IrConstant.Number"/>).</summary>
    Numeric,
    /// <summary>A string literal (raw token text; decoded value in <see cref="IrConstant.StringValue"/>).</summary>
    String,
    /// <summary><c>true</c> or <c>false</c>.</summary>
    Boolean,
    /// <summary>The <c>null</c> literal.</summary>
    Null,
    /// <summary>The <c>undefined</c> literal.</summary>
    Undefined,
}

/// <summary>An IR literal constant. Numeric values are parsed where the text
/// allows (decimal/hex/binary/octal); string values keep their raw inner text
/// (escape decoding is a later-stage concern, TR-012).</summary>
/// <param name="Kind">Which literal form this is.</param>
/// <param name="Text">The literal's source text.</param>
/// <param name="Number">Parsed numeric value (Numeric only).</param>
/// <param name="StringValue">Unquoted inner text (String only).</param>
/// <param name="Bool">Boolean value (Boolean only).</param>
public sealed record IrConstant(IrConstantKind Kind, string Text, double? Number = null, string? StringValue = null, bool? Bool = null)
{
    /// <summary>A numeric literal from its source text (parsed value retained).</summary>
    public static IrConstant Numeric(string text) => new(IrConstantKind.Numeric, text, ParseNumber(text));
    /// <summary>A string literal from its raw token text (quotes stripped).</summary>
    public static IrConstant String(string rawTokenText) =>
        new(IrConstantKind.String, rawTokenText, StringValue: Unquote(rawTokenText));
    /// <summary>A boolean literal.</summary>
    public static IrConstant Boolean(bool value) => new(IrConstantKind.Boolean, value ? "true" : "false", Bool: value);
    /// <summary>The <c>null</c> literal.</summary>
    public static IrConstant Null() => new(IrConstantKind.Null, "null");
    /// <summary>The <c>undefined</c> literal.</summary>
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
public enum IrOperandKind
{
    /// <summary>A virtual register (%n).</summary>
    Register,
    /// <summary>A named variable slot.</summary>
    Variable,
    /// <summary>A literal constant.</summary>
    Constant,
    /// <summary>A reference to a named IR function.</summary>
    FunctionReference,
}

/// <summary>An IR operand: a virtual register (%n), a named variable slot, a
/// literal constant, or a reference to a named IR function.</summary>
/// <param name="Kind">Which operand form this is.</param>
/// <param name="Name">Register/slot/function name (null for constants).</param>
/// <param name="Constant">The literal (Constant operands only).</param>
public readonly record struct IrOperand(IrOperandKind Kind, string? Name, IrConstant? Constant)
{
    /// <summary>A virtual-register operand.</summary>
    public static IrOperand Register(string name) => new(IrOperandKind.Register, name, null);
    /// <summary>A variable-slot operand.</summary>
    public static IrOperand Variable(string slot) => new(IrOperandKind.Variable, slot, null);
    /// <summary>A named-function reference operand.</summary>
    public static IrOperand Function(string functionName) => new(IrOperandKind.FunctionReference, functionName, null);
    /// <summary>A literal-constant operand.</summary>
    public static IrOperand Literal(IrConstant constant) => new(IrOperandKind.Constant, null, constant);

    /// <inheritdoc />
    public override string ToString() => Kind switch
    {
        IrOperandKind.Constant => Constant?.Text ?? "?",
        _ => Name ?? "?",
    };
}

/// <summary>One call argument, possibly a spread.</summary>
/// <param name="Operand">The argument value.</param>
/// <param name="IsSpread">True for <c>...arg</c> spread arguments.</param>
public sealed record IrArgument(IrOperand Operand, bool IsSpread = false);

/// <summary>One IR instruction. <see cref="Result"/> is the virtual register it
/// defines (null for stores/terminators). <see cref="Name"/> carries the slot
/// name (Load/StoreVariable), member name (Load/StoreMember), special-op name
/// ("length"/"await" for Unary), or spread offset label.</summary>
public sealed class IrInstruction
{
    /// <summary>What this instruction does.</summary>
    public required IrOpcode Opcode { get; init; }
    /// <summary>Virtual register defined by this instruction (null for stores/terminators).</summary>
    public string? Result { get; init; }
    /// <summary>Primary operand (object, callee, stored value, condition, …).</summary>
    public IrOperand? Left { get; init; }
    /// <summary>Secondary operand (index, member value, comparison RHS, …).</summary>
    public IrOperand? Right { get; init; }
    /// <summary>The source operator token for Binary/Unary/Update instructions.</summary>
    public TokenKind? Operator { get; init; }
    /// <summary>Slot name, member name, or special-op name, per opcode (see type summary).</summary>
    public string? Name { get; init; }
    /// <summary>Branch target block label (Branch/ConditionalBranch).</summary>
    public string? TargetBlock { get; init; }
    /// <summary>False-branch block label (ConditionalBranch else path).</summary>
    public string? ElseBlock { get; init; }
    /// <summary>Call arguments (Call opcode).</summary>
    public IReadOnlyList<IrArgument> Arguments { get; init; } = [];
    /// <summary>Method name for method calls (null for plain/direct calls).</summary>
    public string? MethodName { get; init; }
    /// <summary>True for <c>new</c> construction calls.</summary>
    public bool IsNew { get; init; }
    /// <summary>True for optional-chaining calls/accesses (<c>?.</c>).</summary>
    public bool IsOptional { get; init; }
    /// <summary>Retained annotation type, where the opcode carries one.</summary>
    public RuntimeType? Type { get; init; }
    /// <summary>The literal for Constant instructions.</summary>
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

    /// <summary>True when this instruction ends its basic block.</summary>
    public bool IsTerminator => Opcode is IrOpcode.Return or IrOpcode.Branch
        or IrOpcode.ConditionalBranch or IrOpcode.Throw;
}

/// <summary>A labelled basic block ending in at most one terminator.
/// <see cref="ExceptionBlock"/> is the handler block entered when an implicit
/// exception (e.g. a throwing call) escapes this block (TR-009 try lowering).</summary>
/// <param name="label">Unique block label within the function.</param>
/// <param name="instructions">Instructions in execution order.</param>
public sealed class IrBasicBlock(string label, IReadOnlyList<IrInstruction> instructions)
{
    /// <summary>Unique block label within the function.</summary>
    public string Label { get; } = label;
    /// <summary>Instructions in execution order.</summary>
    public IReadOnlyList<IrInstruction> Instructions { get; } = instructions;
    /// <summary>Handler block entered on implicit exception escape, if any.</summary>
    public string? ExceptionBlock { get; init; }
    /// <summary>True when the block ends with a terminator instruction.</summary>
    public bool IsTerminated => Instructions.Count > 0 && Instructions[^1].IsTerminator;
}

/// <summary>One IR function parameter (a variable slot).</summary>
/// <param name="Name">Source parameter name.</param>
/// <param name="Slot">Frame slot the argument is stored into.</param>
/// <param name="Type">Declared annotation type, when present.</param>
public sealed record IrParameter(string Name, string Slot, RuntimeType? Type);

/// <summary>One IR function: entry block plus labelled successors.</summary>
/// <param name="name">IR function name (module-prefixed after linking).</param>
/// <param name="parameters">Formal parameters in declaration order.</param>
/// <param name="returnType">Declared return annotation, when present.</param>
/// <param name="blocks">Basic blocks; the first is the entry block.</param>
public sealed class IrFunction(
    string name, IReadOnlyList<IrParameter> parameters, RuntimeType? returnType, IReadOnlyList<IrBasicBlock> blocks)
{
    /// <summary>IR function name (module-prefixed after linking).</summary>
    public string Name { get; } = name;
    /// <summary>Formal parameters in declaration order.</summary>
    public IReadOnlyList<IrParameter> Parameters { get; } = parameters;
    /// <summary>Declared return annotation, when present.</summary>
    public RuntimeType? ReturnType { get; } = returnType;
    /// <summary>Basic blocks; the first is the entry block.</summary>
    public IReadOnlyList<IrBasicBlock> Blocks { get; } = blocks;
    /// <summary>The entry block (first block).</summary>
    public IrBasicBlock EntryBlock => Blocks[0];

    /// <summary>Every instruction in the function, block order.</summary>
    public IEnumerable<IrInstruction> AllInstructions => Blocks.SelectMany(b => b.Instructions);
}

/// <summary>A lowered module: the $main entry function plus every discovered function.</summary>
/// <param name="functions">All functions in the module, entry points first.</param>
public sealed class IrModule(IReadOnlyList<IrFunction> functions)
{
    /// <summary>All functions in the module.</summary>
    public IReadOnlyList<IrFunction> Functions { get; } = functions;
    /// <summary>Finds a function by IR name, or null.</summary>
    public IrFunction? GetFunction(string name) => Functions.FirstOrDefault(f => f.Name == name);
    /// <summary>Every instruction in the module, function order.</summary>
    public IEnumerable<IrInstruction> AllInstructions => Functions.SelectMany(f => f.AllInstructions);
}
