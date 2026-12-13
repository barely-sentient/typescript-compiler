using System.Globalization;
using TypeScriptRuntime.Tokenisation;

namespace TypeScriptRuntime.IntermediateRepresentation;

/// <summary>
/// Constant-folding optimisation pass (TR-010), running after AST-to-IR
/// lowering in the pipeline. A Binary/Unary instruction whose operands are
///known constants — literal operands, or registers defined by Constant
/// instructions (so folds chain transitively within an expression) — is
/// replaced in place by a Constant instruction computing its value
/// (TR-010-A). Any operation with a non-constant operand is left completely
/// unchanged (TR-010-B); variable loads are never propagated, and division
/// or remainder by zero is not folded. Dead Constant instructions left behind
/// are removed by the dead-code pass (TR-011), not here.
/// </summary>
public sealed class ConstantFoldingPass : ILoweringPass
{
    /// <inheritdoc />
    public string Name => "constant-folding";

    /// <inheritdoc />
    public void Execute(IrLoweringContext context)
    {
        IrModule module = context.Module
            ?? throw new InvalidOperationException("Constant folding requires a lowered IR module (run ast-to-ir first).");
        context.Module = Fold(module);
    }

    /// <summary>Folds every function in a module (usable without the pipeline).</summary>
    /// <param name="module">The lowered module to fold.</param>
    /// <returns>A new module with constant operations replaced.</returns>
    public static IrModule Fold(IrModule module) =>
        new(module.Functions.Select(FoldFunction).ToArray());

    private static IrFunction FoldFunction(IrFunction function)
    {
        var constants = new Dictionary<string, IrConstant>(StringComparer.Ordinal);
        var blocks = function.Blocks.Select(block =>
        {
            var folded = new List<IrInstruction>(block.Instructions.Count);
            foreach (IrInstruction instruction in block.Instructions)
                folded.Add(FoldInstruction(instruction, constants));
            return new IrBasicBlock(block.Label, folded) { ExceptionBlock = block.ExceptionBlock };
        }).ToArray();
        return new IrFunction(function.Name, function.Parameters, function.ReturnType, blocks);
    }

    private static IrInstruction FoldInstruction(IrInstruction instruction, Dictionary<string, IrConstant> constants)
    {
        if (instruction.Opcode == IrOpcode.Constant && instruction.Result is not null && instruction.Constant is not null)
        {
            constants[instruction.Result] = instruction.Constant;
            return instruction;
        }

        if (instruction.Opcode == IrOpcode.Binary && instruction.Result is not null && instruction.Operator is not null
            && Resolve(instruction.Left, constants) is { } left
            && Resolve(instruction.Right, constants) is { } right
            && TryFoldBinary(instruction.Operator.Value, left, right, out IrConstant folded))
        {
            constants[instruction.Result] = folded;
            return new IrInstruction
            {
                Opcode = IrOpcode.Constant, Result = instruction.Result, Constant = folded, Type = instruction.Type,
            };
        }

        if (instruction.Opcode == IrOpcode.Unary && instruction.Result is not null && instruction.Operator is not null
            && Resolve(instruction.Left, constants) is { } operand
            && TryFoldUnary(instruction.Operator.Value, operand, out IrConstant foldedUnary))
        {
            constants[instruction.Result] = foldedUnary;
            return new IrInstruction
            {
                Opcode = IrOpcode.Constant, Result = instruction.Result, Constant = foldedUnary, Type = instruction.Type,
            };
        }

        return instruction; // non-constant operation: left unchanged (TR-010-B)
    }

    private static IrConstant? Resolve(IrOperand? operand, Dictionary<string, IrConstant> constants) => operand switch
    {
        { Kind: IrOperandKind.Constant, Constant: { } constant } => constant,
        { Kind: IrOperandKind.Register, Name: { } name } => constants.GetValueOrDefault(name),
        _ => null,
    };

    private static IrConstant NumericConstant(double value) =>
        new(IrConstantKind.Numeric, FormatNumber(value), Number: value);

    private static IrConstant BooleanConstant(bool value) => IrConstant.Boolean(value);

    private static string FormatNumber(double value)
    {
        if (value == Math.Truncate(value) && Math.Abs(value) < 1e15)
            return ((long)value).ToString(CultureInfo.InvariantCulture);
        return value.ToString("R", CultureInfo.InvariantCulture);
    }

    private static bool TryFoldBinary(TokenKind op, IrConstant left, IrConstant right, out IrConstant result)
    {
        result = null!;
        // String concatenation.
        if (op == TokenKind.Plus && left.Kind == IrConstantKind.String && right.Kind == IrConstantKind.String)
        {
            string combined = (left.StringValue ?? "") + (right.StringValue ?? "");
            result = new IrConstant(IrConstantKind.String, combined, StringValue: combined);
            return true;
        }
        // Boolean logic/equality.
        if (left.Kind == IrConstantKind.Boolean && right.Kind == IrConstantKind.Boolean
            && left.Bool is { } lb && right.Bool is { } rb)
        {
            result = op switch
            {
                TokenKind.LogicAnd => BooleanConstant(lb && rb),
                TokenKind.LogicOr => BooleanConstant(lb || rb),
                TokenKind.EqualsEquals or TokenKind.StrictEquals => BooleanConstant(lb == rb),
                TokenKind.NotEquals or TokenKind.StrictNotEquals => BooleanConstant(lb != rb),
                _ => null!,
            };
            return result is not null;
        }
        // Numeric operations.
        if (left.Kind != IrConstantKind.Numeric || right.Kind != IrConstantKind.Numeric
            || left.Number is not { } a || right.Number is not { } b)
            return false;

        switch (op)
        {
            case TokenKind.Plus: result = NumericConstant(a + b); return true;
            case TokenKind.Minus: result = NumericConstant(a - b); return true;
            case TokenKind.Star: result = NumericConstant(a * b); return true;
            case TokenKind.Slash:
                if (b == 0) return false;
                result = NumericConstant(a / b); return true;
            case TokenKind.Percent:
                if (b == 0) return false;
                result = NumericConstant(a % b); return true;
            case TokenKind.StarStar: result = NumericConstant(Math.Pow(a, b)); return true;
            case TokenKind.EqualsEquals or TokenKind.StrictEquals: result = BooleanConstant(a == b); return true;
            case TokenKind.NotEquals or TokenKind.StrictNotEquals: result = BooleanConstant(a != b); return true;
            case TokenKind.LessThan: result = BooleanConstant(a < b); return true;
            case TokenKind.GreaterThan: result = BooleanConstant(a > b); return true;
            case TokenKind.LessThanOrEqual: result = BooleanConstant(a <= b); return true;
            case TokenKind.GreaterThanOrEqual: result = BooleanConstant(a >= b); return true;
            case TokenKind.BitAnd: result = NumericConstant(unchecked((int)a & (int)b)); return true;
            case TokenKind.BitOr: result = NumericConstant(unchecked((int)a | (int)b)); return true;
            case TokenKind.BitXor: result = NumericConstant(unchecked((int)a ^ (int)b)); return true;
            case TokenKind.ShiftLeft: result = NumericConstant(unchecked((int)a << (int)b)); return true;
            case TokenKind.ShiftRight: result = NumericConstant((int)a >> (int)b); return true;
            case TokenKind.ShiftRightUnsigned: result = NumericConstant(unchecked((uint)a >> (int)b)); return true;
            default: return false;
        }
    }

    private static bool TryFoldUnary(TokenKind op, IrConstant operand, out IrConstant result)
    {
        result = null!;
        switch (op)
        {
            case TokenKind.Minus when operand.Number is { } n:
                result = NumericConstant(-n); return true;
            case TokenKind.Plus when operand.Number is { } n:
                result = NumericConstant(n); return true;
            case TokenKind.BitNot when operand.Number is { } n:
                result = NumericConstant(unchecked(~(int)n)); return true;
            case TokenKind.Not when operand.Bool is { } b:
                result = BooleanConstant(!b); return true;
            default:
                return false;
        }
    }
}
