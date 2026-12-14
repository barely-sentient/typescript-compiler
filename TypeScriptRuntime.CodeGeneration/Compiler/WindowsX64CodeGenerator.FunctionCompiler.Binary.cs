// <summary>
// WindowsX64CodeGenerator.FunctionCompiler.Binary.cs — operators & conversion dispatch
//
// Part of the FunctionCompiler partial class: string concatenation and
// equality, exception-handler push/pop, throw/conditional/instanceof,
// int64/float binary arithmetic, await-unwrapping, typeof, and unary ops.
// The Int-wins-over-Float typing rule (BinaryResultType) lives in the core
// file and governs which path each operator here takes.
// </summary>


using System.Buffers.Binary;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Tokenisation;
using TypeScriptRuntime.TypeSystem;

namespace TypeScriptRuntime.CodeGeneration;

public partial class WindowsX64CodeGenerator
{
    private sealed partial class FunctionCompiler
    {
        private void EmitStringConcat(IrInstruction instruction, IrOperand left, IrOperand right, int resultOffset)
        {
            int concatL = SlotOffset("$concatL");
            int concatR = SlotOffset("$concatR");
            LoadIntOperand(left, Rax, OperationName(instruction));
            EmitMovMemFromReg(concatL, Rax);
            LoadIntOperand(right, Rdx, OperationName(instruction));
            EmitMovMemFromReg(concatR, Rdx);

            EmitMovRegFromMemDisp(Rcx, Rax, 0);   // rcx = lenL
            EmitMovRegFromMemDisp(R8, Rdx, 0);    // r8 = lenR
            EmitRegReg(0x01, Rcx, R8);            // rcx = total chars
            EmitRegReg(0x89, Rdx, Rcx);           // rdx = total
            EmitRegReg(0x01, Rdx, Rcx);           // rdx = total*2
            Emit(0x48, 0x83, 0xC2, 0x12);         // add rdx, 18 (header + null terminator)
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();            // rax = new block
            EmitMovMemFromReg(resultOffset, Rax);

            // Header: count = capacity = total chars (recomputed from saved pointers).
            EmitMovRegFromMem(Rax, concatL);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovRegFromMem(Rdx, concatR);
            EmitMovRegFromMemDisp(R8, Rdx, 0);
            EmitRegReg(0x01, Rcx, R8);
            EmitMovRegFromMem(Rax, resultOffset);
            EmitMovMemDispFromReg(0, Rax, Rcx);          // [0] = char count
            EmitRegReg(0x89, Rdx, Rcx);                  // mov rdx, rcx
            EmitRegReg(0x01, Rdx, Rdx);                  // rdx = chars*2 (byte length)
            EmitMovMemDispFromReg(8, Rax, Rdx);

            // Copy left bytes: rsi = left+16, rdi = dst+16, rcx = lenL*2 (DF=0 by ABI).
            EmitMovRegFromMem(Rsi, concatL);
            Emit(0x48, 0x83, 0xC6, 0x10);         // add rsi, 16
            EmitMovRegFromMem(Rdi, resultOffset);
            Emit(0x48, 0x83, 0xC7, 0x10);         // add rdi, 16
            EmitMovRegFromMem(Rcx, concatL);
            EmitMovRegFromMemDisp(Rcx, Rcx, 0);
            EmitRegReg(0x01, Rcx, Rcx);           // rcx *= 2
            Emit(0xF3, 0xA4);                     // rep movsb

            // Copy right bytes (rdi already advanced past the left data).
            EmitMovRegFromMem(Rsi, concatR);
            Emit(0x48, 0x83, 0xC6, 0x10);
            EmitMovRegFromMem(Rcx, concatR);
            EmitMovRegFromMemDisp(Rcx, Rcx, 0);
            EmitRegReg(0x01, Rcx, Rcx);
            Emit(0xF3, 0xA4);                     // rep movsb
        }

        private void EmitStringEquality(IrInstruction instruction, IrOperand left, IrOperand right, int resultOffset, bool negate)
        {
            int concatL = SlotOffset("$concatL");
            int concatR = SlotOffset("$concatR");
            string notEqualLabel = NewLocalLabel("str-ne");
            string endLabel = NewLocalLabel("str-end");

            LoadIntOperand(left, Rax, OperationName(instruction));
            EmitMovMemFromReg(concatL, Rax);
            LoadIntOperand(right, Rdx, OperationName(instruction));
            EmitMovMemFromReg(concatR, Rdx);

            EmitMovRegFromMemDisp(Rcx, Rax, 0);   // lenL
            EmitMovRegFromMemDisp(R8, Rdx, 0);    // lenR
            EmitRegReg(0x39, Rcx, R8);            // cmp rcx, r8
            EmitJccNotEqual(notEqualLabel);       // lengths differ -> not equal

            EmitRegReg(0x01, Rcx, Rcx);           // rcx = byte count
            EmitMovRegFromMem(Rsi, concatL);
            Emit(0x48, 0x83, 0xC6, 0x10);         // add rsi, 16
            EmitMovRegFromMem(Rdi, concatR);
            Emit(0x48, 0x83, 0xC7, 0x10);         // add rdi, 16
            Emit(0xF3, 0xA6);                     // repe cmpsb (ZF=1 iff all bytes equal)
            EmitJccNotEqual(notEqualLabel);

            // Equal path.
            if (negate) EmitXor32(Rax);
            else { Emit(0xB8); EmitInt32(1); }    // mov eax, 1
            EmitJmp(endLabel);

            MarkLocalLabel(notEqualLabel);
            if (negate) { Emit(0xB8); EmitInt32(1); }
            else EmitXor32(Rax);
            MarkLocalLabel(endLabel);
            EmitMovMemFromReg(resultOffset, Rax);
        }

        /// <summary>Equality when at least one operand is statically a string but
        /// the other has no layout (unannotated params, catch bindings): both
        /// string-shaped â†’ content compare, otherwise integer identity compare.</summary>
        private void EmitBinaryEqualityRuntime(IrInstruction instruction, IrOperand left, IrOperand right, int resultOffset, bool negate)
        {
            string op = OperationName(instruction);
            string intPathLabel = NewLocalLabel("bin-eq-intpath");
            string notEqualLabel = NewLocalLabel("bin-eq-ne");
            string endLabel = NewLocalLabel("bin-eq-end");
            int concatL = SlotOffset("$concatL");
            int concatR = SlotOffset("$concatR");
            LoadIntOperand(left, Rax, op);
            EmitMovMemFromReg(concatL, Rax);
            LoadIntOperand(right, Rax, op);
            EmitMovMemFromReg(concatR, Rax);
            EmitMovRegFromMem(Rax, concatL);
            EmitJumpIfNotStringShaped(intPathLabel);
            EmitMovRegFromMem(Rax, concatR);
            EmitJumpIfNotStringShaped(intPathLabel);
            EmitMovRegFromMem(Rax, concatL);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);          // lenL
            EmitMovRegFromMem(Rdx, concatR);
            EmitMovRegFromMemDisp(R8, Rdx, 0);           // lenR
            EmitRegReg(0x39, Rcx, R8);                   // cmp rcx, r8
            EmitJccNotEqual(notEqualLabel);
            EmitRegReg(0x01, Rcx, Rcx);                  // byte count
            EmitMovRegFromMem(Rsi, concatL);
            Emit(0x48, 0x83, 0xC6, 0x10);                // add rsi, 16
            EmitMovRegFromMem(Rdi, concatR);
            Emit(0x48, 0x83, 0xC7, 0x10);                // add rdi, 16
            Emit(0xF3, 0xA6);                            // repe cmpsb
            EmitJccNotEqual(notEqualLabel);
            if (negate) EmitXor32(Rax);
            else { Emit(0xB8); EmitInt32(1); }           // mov eax, 1
            EmitJmp(endLabel);
            MarkLocalLabel(notEqualLabel);
            if (negate) { Emit(0xB8); EmitInt32(1); }
            else EmitXor32(Rax);
            EmitJmp(endLabel);
            MarkLocalLabel(intPathLabel);
            EmitMovRegFromMem(Rax, concatL);
            EmitMovRegFromMem(Rcx, concatR);
            EmitXor32(R10);
            EmitRegReg(0x39, Rax, Rcx);                  // cmp rax, rcx
            EmitSetcc(negate ? (byte)0x5 : (byte)0x4, R10);
            EmitRegReg(0x89, Rax, R10);                  // mov rax, r10
            MarkLocalLabel(endLabel);
            EmitMovMemFromReg(resultOffset, Rax);
        }

        // ---------- exception handling (TR-021) ----------
        // Handler record (5 qwords in frame slots): [0]=prev handler, [8]=handler
        // code address, [16]=owner rbp, [24]=owner rsp, [32]=address of the
        // owner's exception slot. The chain head + last thrown value live in
        // the reserved handler blob (blob 0: head qword, exception qword).

        private void EmitPushHandlerInstruction(IrInstruction instruction)
        {
            if (instruction.Name is null || instruction.TargetBlock is null || instruction.Left is null
                || instruction.Left.Value.Name is null)
                throw Unsupported(instruction);
            string prevSlot = instruction.Name;
            string excSlot = instruction.Left.Value.Name;

            EmitLeaString(Rax, 0);                                   // rax = &head
            EmitMovRegFromMemDisp(Rcx, Rax, 0);                      // rcx = previous head
            EmitMovMemFromReg(SlotOffset(prevSlot), Rcx);            // record.prev = previous
            EmitLeaBlock(Rax, instruction.TargetBlock);
            EmitMovMemFromReg(SlotOffset(prevSlot + "#addr"), Rax);  // record.handler = dispatch
            EmitMovMemFromReg(SlotOffset(prevSlot + "#rbp"), Rbp);
            EmitMovMemFromReg(SlotOffset(prevSlot + "#rsp"), Rsp);
            EmitLeaRegRspDisp(Rax, SlotOffset(excSlot));
            EmitLeaRegRspDisp(Rdx, SlotOffset(prevSlot));
            EmitMovMemDispFromReg(32, Rdx, Rax);                     // record.excSlotAddr = &excSlot
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 32);                     // rcx = blob.depth
            EmitLeaRegRspDisp(Rdx, SlotOffset(prevSlot));
            EmitMovMemDispFromReg(40, Rdx, Rcx);                     // record.depth = blob.depth
            EmitLeaString(Rax, 0);
            EmitMovMemDispFromReg(0, Rax, Rdx);                      // head = record
        }

        private void EmitPopHandlerInstruction(IrInstruction instruction)
        {
            // Unlink this specific record wherever it sits in the chain (not just
            // the head): async-function handlers pop on return while user try
            // handlers may still be active above them (TR-034).
            if (instruction.Name is null) throw Unsupported(instruction);
            int recordSlot = SlotOffset(instruction.Name);
            string loopLabel = NewLocalLabel("pop-loop");
            string unlinkLabel = NewLocalLabel("pop-unlink");
            string doneLabel = NewLocalLabel("pop-done");
            string setHeadLabel = NewLocalLabel("pop-set-head");
            EmitLeaRegRspDisp(Rdx, recordSlot);          // rdx = this record
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);          // rcx = head
            EmitXor32(R8);                               // r8 = previous record (null)
            MarkLocalLabel(loopLabel);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, doneLabel);                // je done (not found)
            EmitRegReg(0x39, Rcx, Rdx);                  // cmp rcx, rdx
            EmitJccLocal(0x4, unlinkLabel);              // je unlink
            EmitRegReg(0x89, R8, Rcx);                   // mov r8, rcx
            EmitMovRegFromMemDisp(Rcx, Rcx, 0);          // rcx = rcx.prev
            EmitJmp(loopLabel);
            MarkLocalLabel(unlinkLabel);
            EmitMovRegFromMemDisp(R9, Rcx, 0);           // r9 = record.prev
            EmitRegReg(0x85, R8, R8);
            EmitJccLocal(0x4, setHeadLabel);             // je setHead
            EmitMovMemDispFromReg(0, R8, R9);            // prevRecord.nextOwner.prev = record.prev
            EmitJmp(doneLabel);
            MarkLocalLabel(setHeadLabel);
            EmitLeaString(Rax, 0);
            EmitMovMemDispFromReg(0, Rax, R9);           // head = record.prev
            MarkLocalLabel(doneLabel);
        }

        private void EmitThrowUnwind(IrInstruction instruction)
        {
            if (instruction.Left is null) throw Unsupported(instruction);
            LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
            EmitLeaString(Rcx, 0);
            EmitMovMemDispFromReg(8, Rcx, Rax);        // excValue = thrown value
            EmitMovRegFromMemDisp(R10, Rcx, 0);        // r10 = head record

            string loopLabel = NewLocalLabel("unwind");
            string foundLabel = NewLocalLabel("unwind-found");
            string unhandledLabel = NewLocalLabel("unwind-unhandled");

            MarkLocalLabel(loopLabel);
            EmitRegReg(0x85, R10, R10);                // test r10, r10
            EmitJccEqualLocal(unhandledLabel);
            EmitMovRegFromMemDisp(Rcx, R10, 16);       // record.rbp
            EmitRegReg(0x39, Rbp, Rcx);                // cmp rbp, rcx
            EmitJccEqualLocal(foundLabel);
            EmitMovRegFromMemDisp(Rbp, R10, 16);       // rbp = record.rbp
            EmitMovRegFromMemDisp(Rsp, R10, 24);       // rsp = record.rsp
            // Do not pop the record: re-entering the loop now matches this
            // record (rbp restored) and jumps to its handler in `found`.
            EmitJmp(loopLabel);

            MarkLocalLabel(foundLabel);
            EmitMovRegFromMemDisp(Rcx, R10, 32);       // rcx = &ownerExceptionSlot
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rax, Rax, 8);        // rax = thrown value
            EmitMovMemDispFromReg(0, Rcx, Rax);        // ownerExceptionSlot = thrown value
            EmitMovRegFromMemDisp(Rcx, R10, 40);       // rcx = record.depth
            EmitLeaString(Rax, 0);
            EmitMovMemDispFromReg(32, Rax, Rcx);       // blob.depth = record.depth
            EmitMovRegFromMemDisp(Rcx, R10, 8);        // rcx = handler address
            Emit(0xFF, 0xE1);                          // jmp rcx

            MarkLocalLabel(unhandledLabel);
            Emit(0x0F, 0x0B);                          // ud2: unhandled throw terminates execution
        }

        private void EmitConditional(IrInstruction instruction)
        {
            if (instruction.Left is null || instruction.TargetBlock is null || instruction.ElseBlock is null)
                throw Unsupported(instruction);
            if (IsFloatOperand(instruction.Left))
            {
                LoadFloatOperand(instruction.Left.Value, 0, "ConditionalBranch");
                Emit(0x66, 0x0F, 0x57, 0xC9); // xorpd xmm1, xmm1
                Emit(0x66, 0x0F, 0x2F, 0xC1); // comisd xmm0, xmm1
            }
            else
            {
                LoadIntOperand(instruction.Left.Value, Rax, "ConditionalBranch");
                EmitRegReg(0x85, Rax, Rax); // test rax, rax
            }
            EmitJccNotEqual(instruction.TargetBlock);
            EmitJmp(instruction.ElseBlock);
        }

        /// <summary><c>left instanceof Class</c>: walk the prototype chain looking
        /// for the class's prototype object (TR-037).</summary>
        private void EmitInstanceOf(IrInstruction instruction, IrOperand left, IrOperand right, int resultOffset)
        {
            string loopLabel = NewLocalLabel("instanceof-loop");
            string trueLabel = NewLocalLabel("instanceof-true");
            string doneLabel = NewLocalLabel("instanceof-done");
            string badRightLabel = NewLocalLabel("instanceof-bad-right");
            EmitXor32(Rax);
            EmitMovMemFromReg(resultOffset, Rax);             // result = false (preset)
            // Expected prototype into $concatL, by right-operand form (TR-037):
            if (instruction.Name == "proto-right")
            {
                // Lowering already evaluated the right side to the prototype object.
                LoadIntOperand(right, Rax, OperationName(instruction));
                EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            }
            else if (right.Kind == IrOperandKind.FunctionReference
                && protoSlotByClass.TryGetValue(right.Name!, out string? protoSlotName))
            {
                EmitLoadProtoObject(protoSlotName);
                EmitMovMemFromReg(SlotOffset("$concatL"), Rax);   // expected prototype
            }
            else if (right.Kind is IrOperandKind.Register or IrOperandKind.Variable)
            {
                // Constructor object {code, proto, env, tag=1}: proto at +24.
                LoadIntOperand(right, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, badRightLabel);                // je bad (null)
                EmitMovRegFromMemDisp(Rcx, Rax, 0);
                EmitMovRegImm64(Rdx, 4);
                EmitRegReg(0x39, Rcx, Rdx);                      // cmp rcx, rdx (field count)
                EmitJccLocal(0x5, badRightLabel);                // jne bad (not a ctor object)
                EmitMovRegFromMemDisp(Rcx, Rax, 40);             // tag
                EmitMovRegImm64(Rdx, 1);
                EmitRegReg(0x39, Rcx, Rdx);                      // cmp rcx, rdx
                EmitJccLocal(0x5, badRightLabel);                // jne bad (tag != 1)
                EmitMovRegFromMemDisp(Rax, Rax, 24);             // proto
                EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            }
            else
            {
                throw Unsupported("instanceof with a non-class right operand", instruction);
            }
            string loadLeftLabel = NewLocalLabel("instanceof-load-left");
            EmitJmp(loadLeftLabel);
            MarkLocalLabel(badRightLabel);
            EmitJmp(doneLabel);
            MarkLocalLabel(loadLeftLabel);
            LoadIntOperand(left, Rax, OperationName(instruction));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneLabel);                     // je done (null)
            EmitJumpIfNotPromiseLike(doneLabel);
            MarkLocalLabel(loopLabel);
            EmitRuntimeDynDisp(true);                            // rcx = proto slot disp
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 0);            // rdx = proto
            EmitRegReg(0x85, Rdx, Rdx);
            EmitJccLocal(0x4, doneLabel);                     // je done (chain ended)
            EmitMovRegFromMem(Rcx, SlotOffset("$concatL"));
            EmitRegReg(0x39, Rdx, Rcx);                       // cmp rdx, rcx
            EmitJccLocal(0x4, trueLabel);                     // je true
            EmitRegReg(0x89, Rax, Rdx);                       // rax = proto
            EmitJmp(loopLabel);
            MarkLocalLabel(trueLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(resultOffset, Rax);
            MarkLocalLabel(doneLabel);
        }

        private void EmitBinary(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Left is null || instruction.Right is null || instruction.Operator is null)
                throw Unsupported(instruction);
            TokenKind op = instruction.Operator.Value;
            IrOperand left = instruction.Left.Value;
            IrOperand right = instruction.Right.Value;
            int resultOffset = SlotOffset(instruction.Result);

            if (op == TokenKind.KeywordInstanceOf)
            {
                EmitInstanceOf(instruction, left, right, resultOffset);
                return;
            }

            if (IsStringOperand(left) || IsStringOperand(right))
            {
                // Fast paths trust the static string layout; a tainted operand
                // (value flows from an untyped source) may carry a stale
                // string layout from a branch join, so it must go through
                // runtime conversion/dispatch instead (TR-062: err.code).
                if (op == TokenKind.Plus && IsStringOperand(left) && IsStringOperand(right)
                    && !IsTainted(left) && !IsTainted(right))
                {
                    EmitStringConcat(instruction, left, right, resultOffset);
                    return;
                }
                if (op == TokenKind.Plus && (IsStringOperand(left) != IsStringOperand(right) || IsTainted(left) || IsTainted(right)))
                {
                    // JS string concatenation converts the non-string side (TR-038);
                    // tainted sides are converted too (runtime shape dispatch).
                    IrOperand convLeft = left;
                    IrOperand convRight = right;
                    if (IsTainted(left) || !IsStringOperand(left))
                    {
                        EmitConvertToString(left, SlotOffset("$concatL"), instruction);
                        convLeft = IrOperand.Variable("$concatL");
                    }
                    if (IsTainted(right) || !IsStringOperand(right))
                    {
                        EmitConvertToString(right, SlotOffset("$concatR"), instruction);
                        convRight = IrOperand.Variable("$concatR");
                    }
                    EmitStringConcat(instruction, convLeft, convRight, resultOffset);
                    return;
                }
                if (op is TokenKind.EqualsEquals or TokenKind.StrictEquals or TokenKind.NotEquals or TokenKind.StrictNotEquals
                    && IsStringOperand(left) && IsStringOperand(right) && !IsTainted(left) && !IsTainted(right))
                {
                    EmitStringEquality(instruction, left, right, resultOffset,
                        negate: op is TokenKind.NotEquals or TokenKind.StrictNotEquals);
                    return;
                }
                if (op is TokenKind.EqualsEquals or TokenKind.StrictEquals or TokenKind.NotEquals or TokenKind.StrictNotEquals)
                {
                    // One side is statically a string, the other is not known:
                    // dispatch at runtime on string shape (residual cleanup).
                    EmitBinaryEqualityRuntime(instruction, left, right, resultOffset,
                        negate: op is TokenKind.NotEquals or TokenKind.StrictNotEquals);
                    return;
                }
                throw Unsupported(instruction);
            }

            if (BinaryIsFloat(instruction))
            {
                EmitFloatBinary(instruction, op, left, right, resultOffset);
                return;
            }

            // Right first: floatâ†’int conversion of a constant clobbers rax.
            LoadIntConverted(right, Rcx, OperationName(instruction));
            LoadIntConverted(left, Rax, OperationName(instruction));
            switch (op)
            {
                case TokenKind.Plus: EmitRegReg(0x01, Rax, Rcx); break;
                case TokenKind.Minus: EmitRegReg(0x29, Rax, Rcx); break;
                case TokenKind.Star: EmitImul(Rax, Rcx); break;
                case TokenKind.Slash:
                    Emit(0x48, 0x99);       // cqo
                    Emit(0x48, 0xF7, 0xF9); // idiv rcx
                    break;
                case TokenKind.Percent:
                    Emit(0x48, 0x99);
                    Emit(0x48, 0xF7, 0xF9);
                    EmitRegReg(0x89, Rax, Rdx); // mov rax, rdx
                    break;
                case TokenKind.ShiftLeft: EmitShift(4); break;
                case TokenKind.ShiftRight: EmitShift(7); break;
                case TokenKind.ShiftRightUnsigned: EmitShift(5); break;
                case TokenKind.BitAnd: EmitRegReg(0x21, Rax, Rcx); break;
                case TokenKind.BitOr: EmitRegReg(0x09, Rax, Rcx); break;
                case TokenKind.BitXor: EmitRegReg(0x31, Rax, Rcx); break;
                case TokenKind.LogicAnd: EmitRegReg(0x21, Rax, Rcx); break;
                case TokenKind.LogicOr: EmitRegReg(0x09, Rax, Rcx); break;
                case TokenKind.EqualsEquals or TokenKind.StrictEquals or TokenKind.NotEquals or TokenKind.StrictNotEquals
                    or TokenKind.LessThan or TokenKind.GreaterThan or TokenKind.LessThanOrEqual or TokenKind.GreaterThanOrEqual:
                    // Zero the result holder BEFORE cmp (xor clobbers flags), then setcc from cmp flags.
                    EmitXor32(R10);
                    EmitRegReg(0x39, Rax, Rcx); // cmp rax, rcx
                    EmitSetcc(SignedCondition(op), R10);
                    EmitMovMemFromReg(resultOffset, R10);
                    return;
                default:
                    throw Unsupported(instruction);
            }
            EmitMovMemFromReg(resultOffset, Rax);
        }

        private void EmitShift(int digit)
        {
            // shl/shr/sar rax, cl  (D3 /digit, rm=rax)
            Emit(Rex(w: true), 0xD3, ModRm(3, digit, Rax));
        }

        private void EmitFloatBinary(IrInstruction instruction, TokenKind op, IrOperand left, IrOperand right, int resultOffset)
        {
            bool isComparison = IsComparison(op);
            if (!isComparison && op is not (TokenKind.Plus or TokenKind.Minus or TokenKind.Star or TokenKind.Slash))
                throw Unsupported(instruction);
            LoadFloatConverted(left, 0, OperationName(instruction));
            LoadFloatConverted(right, 1, OperationName(instruction));
            if (isComparison)
            {
                Emit(0x31, 0xC0);             // xor eax, eax (before comisd: xor would clobber its flags)
                Emit(0x66, 0x0F, 0x2F, 0xC1); // comisd xmm0, xmm1
                EmitSetcc(FloatCondition(op), Rax);
                EmitMovMemFromReg(resultOffset, Rax);
                return;
            }
            byte opcode = op switch
            {
                TokenKind.Plus => 0x58,
                TokenKind.Minus => 0x5C,
                TokenKind.Star => 0x59,
                TokenKind.Slash => 0x5E,
                _ => throw Unsupported(instruction),
            };
            Emit(0xF2, 0x0F, opcode, 0xC1); // op sd xmm0, xmm1
            EmitMovsdMemFromXmm(resultOffset, 0);
        }

        /// <summary>Await unwrapping (TR-034): non-promises pass through, fulfilled
        /// promises yield their value, rejected promises throw their reason into
        /// the handler chain, pending promises drain the microtask queue until
        /// they settle (trapping if the queue empties first).</summary>
        private void EmitAwaitUnwrap(IrInstruction instruction)
        {
            IrOperand operand = instruction.Left!.Value;
            int resultOffset = SlotOffset(instruction.Result!);
            string loopLabel = NewLocalLabel("await-loop");
            string fulfilledLabel = NewLocalLabel("await-fulfilled");
            string rejectedLabel = NewLocalLabel("await-rejected");
            string notPromiseLabel = NewLocalLabel("await-not-promise");
            string trapLabel = NewLocalLabel("await-deadlock");
            string doneLabel = NewLocalLabel("await-done");

            MarkLocalLabel(loopLabel);
            LoadIntOperand(operand, Rax, OperationName(instruction));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, notPromiseLabel);        // je notPromise (null/undefined)
            EmitJumpIfNotPromiseLike(notPromiseLabel);
            EmitCmpPromiseMagic(Rax);
            EmitJccLocal(0x5, notPromiseLabel);        // jne notPromise
            EmitMovRegFromMemDisp(Rcx, Rax, 16);       // state
            EmitMovRegImm64(Rdx, 1);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x4, fulfilledLabel);         // je fulfilled
            EmitMovRegImm64(Rdx, 2);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x4, rejectedLabel);          // je rejected
            // Pending: drain microtasks until settled; when the microtask
            // queue is empty but timers/nextTick may settle it, run the
            // event loop (residual cleanup); no work left = deadlock trap.
            string drainMtLabel = NewLocalLabel("await-drain-mt");
            EmitLeaString(Rcx, 0);
            EmitMovRegFromMemDisp(Rcx, Rcx, 16);       // mt head
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x5, drainMtLabel);           // jne drainMt
            if (emitEventLoop)
            {
                EmitCallSharedDrain("$drainEventLoop");
                LoadIntOperand(operand, Rax, OperationName(instruction));
                EmitMovRegFromMemDisp(Rcx, Rax, 16);   // state
                EmitRegReg(0x85, Rcx, Rcx);
                EmitJccLocal(0x4, trapLabel);          // je trap (still pending, no work left)
            }
            else EmitJmp(trapLabel);
            EmitJmp(loopLabel);
            MarkLocalLabel(drainMtLabel);
            EmitCallSharedDrain("$drainMicrotasks");
            EmitJmp(loopLabel);

            MarkLocalLabel(fulfilledLabel);
            EmitMovRegFromMemDisp(Rax, Rax, 24);       // value (rax still holds the promise)
            EmitMovMemFromReg(resultOffset, Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(rejectedLabel);
            EmitMovRegFromMemDisp(Rcx, Rax, 24);       // reason
            EmitMovMemFromReg(resultOffset, Rcx);
            EmitThrowUnwind(new IrInstruction { Opcode = IrOpcode.Throw, Left = IrOperand.Register(instruction.Result!) });
            // Reached only if a handler caught and returned here (never in practice:
            // the unwind jumps straight to the dispatch block).
            EmitJmp(doneLabel);
            MarkLocalLabel(notPromiseLabel);
            EmitMovMemFromReg(resultOffset, Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(trapLabel);
            Emit(0x0F, 0x0B);                          // ud2: awaited promise can never settle
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>typeof (TR-022-D): statically-known operand shapes map
        /// directly; unknown values dispatch on runtime shape (undefined is
        /// 0, closures/ctor objects are "function", strings by shape,
        /// everything else heap-shaped is "object", the rest "number").</summary>
        private void EmitTypeOf(IrInstruction instruction, IrOperand operand, int resultOffset)
        {
            void EmitTypeName(string typeName)
            {
                EmitLeaString(Rax, internStringBlob(typeName));
                EmitMovMemFromReg(resultOffset, Rax);
            }

            // Provenance-marked function values (legacy raw code pointers).
            if (instruction.Result is { } resultReg
                && _regLayouts.GetValueOrDefault(resultReg) is { ClassName: "$typeofFn" })
            {
                EmitTypeName("function");
                return;
            }

            if (operand is { Kind: IrOperandKind.Constant, Constant: { } constant })
            {
                EmitTypeName(constant.Kind switch
                {
                    IrConstantKind.Undefined => "undefined",
                    IrConstantKind.Null => "object",
                    IrConstantKind.String => "string",
                    IrConstantKind.Boolean => "boolean",
                    _ => "number",
                });
                return;
            }
            if (operand.Kind == IrOperandKind.FunctionReference)
            {
                EmitTypeName("function");
                return;
            }
            // Registers produced by constant instructions keep their kind
            // (typeof null is "object", distinct from undefined's 0 bits).
            if (operand is { Kind: IrOperandKind.Register, Name: { } regName }
                && _regConstantKinds.TryGetValue(regName, out var constKind))
            {
                EmitTypeName(constKind switch
                {
                    IrConstantKind.Undefined => "undefined",
                    IrConstantKind.Null => "object",
                    IrConstantKind.String => "string",
                    IrConstantKind.Boolean => "boolean",
                    _ => "number",
                });
                return;
            }
            AllocLayout? operandLayout = OperandLayout(operand);
            if (operandLayout is { IsString: true })
            {
                EmitTypeName("string");
                return;
            }
            if (operandLayout is { IsArray: true })
            {
                EmitTypeName("object");
                return;
            }
            // Plain object layouts (empty ones are string-shaped by the
            // numbers alone, so this must precede runtime dispatch);
            // closure/ctor shapes carry a "code" field and fall through.
            if (operandLayout is not null && !operandLayout.Fields.Contains("code"))
            {
                EmitTypeName("object");
                return;
            }
            // Static numeric/bool answers only without a layout: closure
            // and ctor-object layouts carry a "code" field and must reach
            // the runtime shape dispatch below.
            if (operandLayout is null && !IsTainted(operand))
            {
                switch (OperandType(operand))
                {
                    case NumType.Float:
                    case NumType.Int:
                        EmitTypeName("number");
                        return;
                    case NumType.Bool:
                        EmitTypeName("boolean");
                        return;
                }
            }

            string undefinedLabel = NewLocalLabel("typeof-undefined");
            string numberLabel = NewLocalLabel("typeof-number");
            string notStringLabel = NewLocalLabel("typeof-notstring");
            string checkCtorLabel = NewLocalLabel("typeof-check-ctor");
            string functionLabel = NewLocalLabel("typeof-function");
            string objectLabel = NewLocalLabel("typeof-object");
            string doneLabel = NewLocalLabel("typeof-done");
            LoadIntOperand(operand, Rax, OperationName(instruction));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, undefinedLabel);          // je undefined (0)
            if (IsTainted(operand))
            {
                // Untyped-param values may be large integers: only dereference
                // at true heap addresses (see EmitConvertToString).
                long floor = linuxMode ? 0x400000 : 0x100000;
                EmitJumpIfNotHeapShaped(numberLabel, floor);
                EmitJumpIfNotStringShaped(notStringLabel, floor);
            }
            else
            {
                EmitJumpIfNotHeapShaped(numberLabel);       // jb number (numeric bits)
                EmitJumpIfNotStringShaped(notStringLabel);
            }
            EmitLeaString(Rax, internStringBlob("string"));
            EmitMovMemFromReg(resultOffset, Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(notStringLabel);
            LoadIntOperand(operand, Rax, OperationName(instruction));
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovRegImm64(Rdx, 2);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, checkCtorLabel);          // jne ctor check (header0 != 2)
            EmitMovRegFromMemDisp(Rcx, Rax, 8);         // closure header8 also 2
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x4, functionLabel);           // je function (closure)
            EmitJmp(objectLabel);
            MarkLocalLabel(checkCtorLabel);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovRegImm64(Rdx, 4);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, objectLabel);             // jne object
            EmitMovRegFromMemDisp(Rcx, Rax, 40);        // ctor tag field
            EmitMovRegImm64(Rdx, 1);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x4, functionLabel);           // je function (ctor object tag=1)
            EmitJmp(objectLabel);
            MarkLocalLabel(undefinedLabel);
            EmitTypeName("undefined");
            EmitJmp(doneLabel);
            MarkLocalLabel(numberLabel);
            EmitTypeName("number");
            EmitJmp(doneLabel);
            MarkLocalLabel(functionLabel);
            EmitTypeName("function");
            EmitJmp(doneLabel);
            MarkLocalLabel(objectLabel);
            EmitTypeName("object");
            MarkLocalLabel(doneLabel);
        }

        private void EmitUnary(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Left is null)
                throw Unsupported(instruction);
            if (instruction.Name == "await" && instruction.Operator is null)
            {
                EmitAwaitUnwrap(instruction);
                return;
            }
            if (instruction.Name == "length" && instruction.Operator is null)
            {
                // For-of bound (TR-039): header[0] of arrays and strings alike.
                string zeroLabel = NewLocalLabel("length-zero");
                string doneLabel = NewLocalLabel("length-done");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, zeroLabel);            // je zero (nullish iterable)
                EmitMovRegFromMemDisp(Rax, Rax, 0);
                EmitJmp(doneLabel);
                MarkLocalLabel(zeroLabel);
                EmitXor32(Rax);
                MarkLocalLabel(doneLabel);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                return;
            }
            if (instruction.Name == "element" && instruction.Operator is null)
            {
                EmitForOfElement(instruction, instruction.Left.Value, SlotOffset(instruction.Result));
                return;
            }
            if (instruction.Operator is null)
                throw Unsupported(instruction);
            TokenKind op = instruction.Operator.Value;
            IrOperand operand = instruction.Left.Value;
            int resultOffset = SlotOffset(instruction.Result);

            if (op == TokenKind.KeywordTypeOf)
            {
                EmitTypeOf(instruction, operand, resultOffset);
                return;
            }

            if (op == TokenKind.Not)
            {
                LoadIntOperand(operand, Rax, OperationName(instruction));
                EmitXor32(Rcx);
                EmitXor32(R10);
                EmitRegReg(0x39, Rax, Rcx); // cmp rax, rcx (rcx == 0)
                EmitSetcc(0x4, R10);        // sete r10b
                EmitMovMemFromReg(resultOffset, R10);
                return;
            }

            if (IsFloatOperand(operand))
            {
                if (op != TokenKind.Minus) throw Unsupported(instruction);
                LoadFloatOperand(operand, 0, OperationName(instruction));
                EmitMovRegImm64(Rax, long.MinValue); // sign bit mask
                EmitMovqXmmFromReg(1, Rax);
                Emit(0x66, 0x0F, 0x57, 0xC1); // xorpd xmm0, xmm1
                EmitMovsdMemFromXmm(resultOffset, 0);
                return;
            }

            LoadIntOperand(operand, Rax, OperationName(instruction));
            switch (op)
            {
                case TokenKind.Minus: Emit(0x48, 0xF7, 0xD8); break; // neg rax
                case TokenKind.Plus: break;                            // identity
                case TokenKind.BitNot: Emit(0x48, 0xF7, 0xD0); break;  // not rax
                default: throw Unsupported(instruction);
            }
            EmitMovMemFromReg(resultOffset, Rax);
        }

        private sealed record ArgPlan(bool IsFloat, int ClassIndex, int StackSlot)
        {
            public bool IsStack => StackSlot >= 0;
        }

    }
}
