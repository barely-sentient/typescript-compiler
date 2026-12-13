// <summary>
// WindowsX64CodeGenerator.FunctionCompiler.MachinePrimitives.cs — raw byte emitters
//
// Part of the FunctionCompiler partial class: the lowest-level instruction
// byte builders (mov/jcc/call primitives, operand load/store helpers,
// binder-call and arena-allocation sequences). Everything above this layer
// composes these; nothing here knows about IR semantics.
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
        private void Emit(params byte[] bytes) => _code.AddRange(bytes);

        private void EmitInt32(int value)
        {
            Span<byte> tmp = stackalloc byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(tmp, value);
            _code.AddRange(tmp.ToArray());
        }

        private void EmitInt64(long value)
        {
            Span<byte> tmp = stackalloc byte[8];
            BinaryPrimitives.WriteInt64LittleEndian(tmp, value);
            _code.AddRange(tmp.ToArray());
        }

        private static byte Rex(bool w, bool r = false, bool b = false, bool x = false) =>
            (byte)(0x40 | (w ? 8 : 0) | (r ? 4 : 0) | (x ? 2 : 0) | (b ? 1 : 0));

        private static byte ModRm(int mod, int reg, int rm) => (byte)((mod << 6) | ((reg & 7) << 3) | (rm & 7));

        private void EmitMovRegImm64(int reg, long value)
        {
            Emit(Rex(w: true, b: reg >= 8), (byte)(0xB8 + (reg & 7)));
            EmitInt64(value);
        }

        private void EmitMovRegFromMem(int reg, int slotOffset)
        {
            Emit(Rex(w: true, r: reg >= 8), 0x8B, ModRm(2, reg, 4), 0x24);
            EmitInt32(slotOffset);
        }

        private void EmitMovMemFromReg(int slotOffset, int reg)
        {
            Emit(Rex(w: true, r: reg >= 8), 0x89, ModRm(2, reg, 4), 0x24);
            EmitInt32(slotOffset);
        }

        // General [baseReg + disp32] / [baseReg + indexReg*8 + disp32] addressing (TR-017).
        private void EmitMovRegFromMemDisp(int reg, int baseReg, int disp)
        {
            Emit(Rex(w: true, r: reg >= 8, b: baseReg >= 8), 0x8B, ModRm(2, reg, baseReg));
            if ((baseReg & 7) == 4) Emit(0x24);
            EmitInt32(disp);
        }

        private void EmitMovMemDispFromReg(int disp, int baseReg, int srcReg)
        {
            Emit(Rex(w: true, r: srcReg >= 8, b: baseReg >= 8), 0x89, ModRm(2, srcReg, baseReg));
            if ((baseReg & 7) == 4) Emit(0x24);
            EmitInt32(disp);
        }

        private void EmitMovsdMemDispFromXmm(int disp, int baseReg, int xmm)
        {
            Emit(0xF2, 0x0F, 0x11, ModRm(2, xmm, baseReg));
            if ((baseReg & 7) == 4) Emit(0x24);
            EmitInt32(disp);
        }

        private void EmitMovRegFromIndex(int destReg, int baseReg, int indexReg, int disp)
        {
            Emit(Rex(w: true, r: destReg >= 8, b: baseReg >= 8, x: indexReg >= 8), 0x8B, ModRm(2, destReg, 4),
                (byte)((3 << 6) | ((indexReg & 7) << 3) | (baseReg & 7)));
            EmitInt32(disp);
        }

        private void EmitMovMemIndexFromReg(int baseReg, int indexReg, int srcReg, int disp)
        {
            Emit(Rex(w: true, r: srcReg >= 8, b: baseReg >= 8, x: indexReg >= 8), 0x89, ModRm(2, srcReg, 4),
                (byte)((3 << 6) | ((indexReg & 7) << 3) | (baseReg & 7)));
            EmitInt32(disp);
        }

        private void EmitMovsdMemIndexFromXmm(int baseReg, int indexReg, int xmm, int disp)
        {
            Emit(0xF2, Rex(w: true, r: xmm >= 8, b: baseReg >= 8, x: indexReg >= 8), 0x0F, 0x11, ModRm(2, xmm, 4),
                (byte)((3 << 6) | ((indexReg & 7) << 3) | (baseReg & 7)));
            EmitInt32(disp);
        }

        private void EmitMovzxRegFromMemDisp(int reg, int baseReg, int disp)
        {
            Emit(Rex(w: false, r: reg >= 8, b: baseReg >= 8), 0x0F, 0xB7, ModRm(2, reg, baseReg));
            if ((baseReg & 7) == 4) Emit(0x24);
            EmitInt32(disp);
        }

        private void EmitMovzxRegFromIndex(int destReg, int baseReg, int indexReg, int disp)
        {
            Emit(Rex(w: false, r: destReg >= 8, x: indexReg >= 8, b: baseReg >= 8), 0x0F, 0xB7, ModRm(2, destReg, 4),
                (byte)((1 << 6) | ((indexReg & 7) << 3) | (baseReg & 7)));
            EmitInt32(disp);
        }

        /// <summary>Jump to outOfRangeLabel when indexReg (unsigned) is at or
        /// past the qword bound at [pointerReg+boundOffset]. Out-of-range
        /// reads yield undefined (0) rather than trapping (residual cleanup).</summary>
        private void EmitJumpIfIndexOutOfRange(int pointerReg, int indexReg, int boundOffset, string outOfRangeLabel)
        {
            Emit(Rex(w: true, b: pointerReg >= 8), 0x3B, ModRm(2, indexReg, pointerReg));
            if ((pointerReg & 7) == 4) Emit(0x24);
            EmitInt32(boundOffset);
            EmitJccLocal(0x3, outOfRangeLabel); // jae outOfRange
        }

        private void EmitMovsdXmmFromMem(int xmm, int slotOffset)
        {
            Emit(0xF2, 0x0F, 0x10, ModRm(2, xmm, 4), 0x24);
            EmitInt32(slotOffset);
        }

        private void EmitMovsdXmmFromMemDisp(int xmm, int baseReg, int disp)
        {
            Emit(0xF2, 0x0F, 0x10, ModRm(2, xmm, baseReg));
            if ((baseReg & 7) == 4) Emit(0x24);
            EmitInt32(disp);
        }

        private void EmitMovsdMemFromXmm(int slotOffset, int xmm)
        {
            Emit(0xF2, 0x0F, 0x11, ModRm(2, xmm, 4), 0x24);
            EmitInt32(slotOffset);
        }

        private void EmitMovqXmmFromReg(int xmm, int reg)
        {
            Emit(0x66, Rex(w: true, r: xmm >= 8, b: reg >= 8), 0x0F, 0x6E, ModRm(3, xmm, reg));
        }

        private void EmitRegReg(byte opcode, int destRm, int srcReg)
        {
            Emit(Rex(w: true, r: srcReg >= 8, b: destRm >= 8), opcode, ModRm(3, srcReg, destRm));
        }

        private void EmitImul(int dest, int src)
        {
            Emit(Rex(w: true, r: dest >= 8, b: src >= 8), 0x0F, 0xAF, ModRm(3, dest, src));
        }

        private void EmitSetcc(byte conditionCode, int reg)
        {
            if (reg >= 8) Emit(Rex(w: false, b: true));
            Emit(0x0F, (byte)(0x90 + conditionCode), ModRm(3, 0, reg));
        }

        private void EmitXor32(int reg)
        {
            // Both ModRM fields name the register: REX.R (reg field) and REX.B (rm field).
            if (reg >= 8) Emit(Rex(w: false, r: true, b: true));
            Emit(0x31, ModRm(3, reg, reg));
        }

        private static byte SignedCondition(TokenKind op) => op switch
        {
            TokenKind.LessThan => 0xC,          // setl
            TokenKind.GreaterThan => 0xF,       // setg
            TokenKind.LessThanOrEqual => 0xE,   // setle
            TokenKind.GreaterThanOrEqual => 0xD,// setge
            TokenKind.EqualsEquals or TokenKind.StrictEquals => 0x4, // sete
            TokenKind.NotEquals or TokenKind.StrictNotEquals => 0x5, // setne
            _ => throw new ArgumentOutOfRangeException(nameof(op)),
        };

        private static byte FloatCondition(TokenKind op) => op switch
        {
            TokenKind.LessThan => 0x2,          // setb (comisd)
            TokenKind.GreaterThan => 0x7,       // seta
            TokenKind.LessThanOrEqual => 0x6,   // setbe
            TokenKind.GreaterThanOrEqual => 0x3,// setae
            TokenKind.EqualsEquals or TokenKind.StrictEquals => 0x4,
            TokenKind.NotEquals or TokenKind.StrictNotEquals => 0x5,
            _ => throw new ArgumentOutOfRangeException(nameof(op)),
        };

        private void PatchBlockFixups()
        {
            foreach ((int patchPos, string label) in _blockFixups)
            {
                if (!_blockOffsets.TryGetValue(label, out int target))
                    throw Unsupported($"branch to unknown block '{label}'", null);
                int rel = target - (patchPos + 4);
                byte[] bytes = BitConverter.GetBytes(rel);
                for (int i = 0; i < 4; i++) _code[patchPos + i] = bytes[i];
            }
        }

        private void EmitJmp(string label)
        {
            Emit(0xE9);
            _blockFixups.Add((_code.Count, label));
            EmitInt32(0);
        }

        private void EmitJccNotEqual(string label)
        {
            Emit(0x0F, 0x85);
            _blockFixups.Add((_code.Count, label));
            EmitInt32(0);
        }

        // ---------- operand loads ----------

        private int SlotOf(IrOperand operand) => operand.Name is { } name && _slotOffsets.TryGetValue(name, out int offset)
            ? offset
            : throw Unsupported("operand slot", null);

        private bool IsFloatOperand(IrOperand? operand) => OperandType(operand) == NumType.Float;

        private void LoadIntOperand(IrOperand operand, int reg, string operation)
        {
            switch (operand.Kind)
            {
                case IrOperandKind.Register:
                case IrOperandKind.Variable:
                    EmitMovRegFromMem(reg, SlotOf(operand));
                    break;
                case IrOperandKind.FunctionReference:
                    EmitLeaFunction(reg, operand.Name!);
                    break;
                case IrOperandKind.Constant:
                    switch (operand.Constant)
                    {
                        case { Kind: IrConstantKind.Numeric, Number: { } number }:
                            EmitMovRegImm64(reg, unchecked((long)number));
                            break;
                        case { Kind: IrConstantKind.Boolean, Bool: { } b }:
                            EmitMovRegImm64(reg, b ? 1 : 0);
                            break;
                        case { Kind: IrConstantKind.Null or IrConstantKind.Undefined }:
                            EmitRegReg(0x31, reg, reg); // xor reg,reg
                            break;
                        case { Kind: IrConstantKind.String }:
                            EmitLeaString(reg, internStringBlob(DecodeJsString(operand.Constant.StringValue ?? "")));
                            break;
                        default:
                            throw Unsupported($"Constant ({operand.Constant?.Kind}) in {operation}", null);
                    }
                    break;
                default:
                    throw Unsupported($"{operation} with {operand.Kind} operand", null);
            }
        }

        private void LoadFloatOperand(IrOperand operand, int xmm, string operation)
        {
            switch (operand.Kind)
            {
                case IrOperandKind.Register:
                case IrOperandKind.Variable:
                    EmitMovsdXmmFromMem(xmm, SlotOf(operand));
                    break;
                case IrOperandKind.Constant when operand.Constant is { Kind: IrConstantKind.Numeric, Number: { } number }:
                    EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(number));
                    EmitMovqXmmFromReg(xmm, Rax);
                    break;
                default:
                    throw Unsupported($"{operation} with {operand.Kind} operand", null);
            }
        }

        /// <summary>Load an operand as int64, converting float-typed operands via
        /// cvttsd2si (mixed int/float arithmetic coherence, residual cleanup).</summary>
        private void LoadIntConverted(IrOperand operand, int reg, string operation)
        {
            if (IsFloatOperand(operand))
            {
                LoadFloatOperand(operand, 0, operation);
                // cvttsd2si reg, xmm0: destination is the ModRM reg field.
                Emit(0xF2, Rex(w: true, r: reg >= 8), 0x0F, 0x2C, ModRm(3, reg, 0));
            }
            else LoadIntOperand(operand, reg, operation);
        }

        /// <summary>Load an operand as double in xmm, converting int-typed operands
        /// via cvtsi2sd (mixed int/float arithmetic coherence).</summary>
        private void LoadFloatConverted(IrOperand operand, int xmm, string operation)
        {
            if (IsFloatOperand(operand)) LoadFloatOperand(operand, xmm, operation);
            else
            {
                LoadIntOperand(operand, Rax, operation);
                Emit(0xF2, 0x48, 0x0F, 0x2A, ModRm(3, xmm, Rax)); // cvtsi2sd xmmN, rax
            }
        }

        private void StoreOperandToSlot(string slot, IrOperand operand, string operation)
        {
            int offset = SlotOffset(slot);
            bool valueIsFloat = IsFloatOperand(operand);
            NumType slotType = _slotTypes.GetValueOrDefault(slot);
            bool slotIsFloat = slotType == NumType.Float;
            if (valueIsFloat && slotType == NumType.Int)
            {
                LoadIntConverted(operand, Rax, operation);
                EmitMovMemFromReg(offset, Rax);
            }
            else if (slotIsFloat && !valueIsFloat)
            {
                LoadFloatConverted(operand, 0, operation);
                EmitMovsdMemFromXmm(offset, 0);
            }
            else if (valueIsFloat)
            {
                LoadFloatOperand(operand, 0, operation);
                EmitMovsdMemFromXmm(offset, 0);
            }
            else
            {
                LoadIntOperand(operand, Rax, operation);
                EmitMovMemFromReg(offset, Rax);
            }
        }

        // ---------- prologue / parameters ----------

        /// <summary>Call a bound extern by name: absolute pointer (in-process) or IAT slot (PE import mode).
        /// Caller owns shadow-space sub/add around this helper.</summary>
        private void EmitBinderCall(string externName)
        {
            if (linuxMode)
            {
                // Linux (TR-049): rel32 call to the per-API syscall thunk
                // appended at assembly time (patched like function calls).
                Emit(0xE8);
                _callFixups.Add((_code.Count, "$thunk$" + externName));
                EmitInt32(0);
            }
            else if (importExternCalls)
            {
                Emit(0xFF, 0x15); // call qword ptr [rip + disp32]
                ExternCallSites.Add(new ExternCallSite(externName, _code.Count));
                EmitInt32(0);
            }
            else
            {
                EmitMovRegImm64(Rax, (long)binder.Resolve(externName));
                Emit(0xFF, 0xD0); // call rax
            }
        }

        /// <summary>Allocate with rcx/rdx/r8/r9 preset as for VirtualAlloc; result in rax.
        /// Ordinary fresh allocations (rcx=0, MEM_COMMIT|RESERVE, RW, size â‰¤ 1MB) bump-
        /// allocate from a 4MB arena chunk tracked in the handler blob (+64 base/+72
        /// offset/+80 capacity/+88 temp) â€” chunks are fresh OS pages, hence zero-filled.
        /// Reserve/commit calls and oversized requests fall through to the real
        /// VirtualAlloc. Traps (ud2) on failure.</summary>
        private void EmitCallVirtualAllocRaw()
        {
            string realLabel = NewLocalLabel("alloc-real");
            string growLabel = NewLocalLabel("alloc-grow");
            string okLabel = NewLocalLabel("alloc-ok");
            // Fast-path gate: rcx==0, r8d==0x3000, r9d==0x40, rdx<=1MB.
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x5, realLabel);              // jne real
            Emit(0x41, 0x81, 0xF8); EmitInt32(0x3000);  // cmp r8d, 0x3000
            EmitJccLocal(0x5, realLabel);              // jne real
            Emit(0x41, 0x81, 0xF9); EmitInt32(0x40);    // cmp r9d, 0x40
            EmitJccLocal(0x5, realLabel);              // jne real
            EmitMovRegImm64(Rax, 1024 * 1024);
            EmitRegReg(0x39, Rdx, Rax);                // cmp rdx, rax
            EmitJccLocal(0x7, realLabel);              // ja real (size > 1MB)
            // r11 = aligned size
            EmitRegReg(0x89, 11, Rdx);                 // mov r11, rdx
            Emit(0x49, 0x83, 0xC3, 0x0F);              // add r11, 15
            Emit(0x49, 0x81, 0xE3); EmitInt32(-16);    // and r11, -16
            EmitLeaString(Rcx, 0);                     // blob base
            EmitMovRegFromMemDisp(Rax, Rcx, 64);       // arena base
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, growLabel);              // je grow (uninitialised)
            EmitMovRegFromMemDisp(Rax, Rcx, 72);       // offset
            EmitRegReg(0x01, Rax, 11);                 // needed = offset + aligned (add rax, r11)
            EmitMovMemDispFromReg(88, Rcx, R11);       // temp = aligned
            EmitMovRegFromMemDisp(Rdx, Rcx, 80);       // capacity
            EmitRegReg(0x39, Rdx, Rax);                // cmp capacity, needed
            EmitJccLocal(0x2, growLabel);              // jb grow
            EmitMovMemDispFromReg(72, Rcx, Rax);       // offset = needed
            Emit(0x4C, 0x29, 0xD8);                    // sub rax, r11 (old offset)
            EmitMovRegFromMemDisp(Rdx, Rcx, 64);       // arena base
            EmitRegReg(0x01, Rax, Rdx);                // rax = base + oldOffset
            EmitJmp(okLabel);
            // Grow: fresh 4MB chunk via the real VirtualAlloc.
            MarkLocalLabel(growLabel);
            EmitMovMemDispFromReg(88, Rcx, R11);       // temp = aligned (survives the call in blob)
            EmitXor32(Rcx);
            EmitMovRegImm64(Rdx, 4 * 1024 * 1024);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            Emit(0x48, 0x83, 0xEC, 0x20);              // sub rsp, 32 (shadow)
            EmitBinderCall("VirtualAlloc");
            Emit(0x48, 0x83, 0xC4, 0x20);              // add rsp, 32
            EmitLeaString(Rcx, 0);
            EmitMovMemDispFromReg(64, Rcx, Rax);       // base = chunk
            EmitMovRegImm64(Rdx, 4 * 1024 * 1024);
            EmitMovMemDispFromReg(80, Rcx, Rdx);       // capacity = 4MB
            EmitMovRegFromMemDisp(Rdx, Rcx, 88);       // aligned
            EmitMovMemDispFromReg(72, Rcx, Rdx);       // offset = aligned
            // rax already holds the chunk base = result
            EmitJmp(okLabel);
            // Real VirtualAlloc path (reserve/commit/oversized/nonstandard).
            MarkLocalLabel(realLabel);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            Emit(0x48, 0x83, 0xEC, 0x20);              // sub rsp, 32 (shadow)
            EmitBinderCall("VirtualAlloc");
            Emit(0x48, 0x83, 0xC4, 0x20);              // add rsp, 32
            EmitRegReg(0x85, Rax, Rax);                // test rax, rax
            EmitJccLocal(0x5, okLabel);                // jne ok (past the trap)
            Emit(0x0F, 0x0B);                          // ud2 (allocation failure traps)
            MarkLocalLabel(okLabel);
        }

        // ---------- dynamic objects & prototypes (TR-037) ----------
        // Every heap object carries two trailing slots after its declared
        // fields: dynamic-map head at 16+count*8, prototype at 16+(count+1)*8
        // (count = header[0]). Map nodes are {key(+16), value(+24), next(+32)}.

        private void EmitLeaBlock(int reg, string label)
        {
            Emit(Rex(w: true, r: reg >= 8), 0x8D, ModRm(0, reg, 5)); // lea reg, [rip + disp32]
            _blockFixups.Add((_code.Count, label));
            EmitInt32(0);
        }

        private void EmitLeaRegRspDisp(int reg, int offset)
        {
            Emit(Rex(w: true, r: reg >= 8), 0x8D, ModRm(2, reg, 4), 0x24);
            EmitInt32(offset);
        }

        private void EmitJccEqualLocal(string label)
        {
            Emit(0x0F, 0x84);
            _blockFixups.Add((_code.Count, label));
            EmitInt32(0);
        }

        private void EmitSubRsp(int amount)
        {
            if (amount <= 127) Emit(0x48, 0x83, 0xEC, (byte)amount);
            else { Emit(0x48, 0x81, 0xEC); EmitInt32(amount); }
        }

        private void EmitAddRsp(int amount)
        {
            if (amount <= 127) Emit(0x48, 0x83, 0xC4, (byte)amount);
            else { Emit(0x48, 0x81, 0xC4); EmitInt32(amount); }
        }

        private void EmitStoreByteAtIndex(int baseReg, int indexReg, int srcReg)
        {
            Emit(Rex(w: false, r: srcReg >= 8, x: indexReg >= 8, b: baseReg >= 8), 0x88, ModRm(0, srcReg, 4),
                (byte)(((indexReg & 7) << 3) | (baseReg & 7)));
        }

        private void EmitLoadByteAtIndex(int destReg, int baseReg, int indexReg)
        {
            Emit(Rex(w: false, r: destReg >= 8, x: indexReg >= 8, b: baseReg >= 8), 0x0F, 0xB6, ModRm(2, destReg, 4),
                (byte)(((indexReg & 7) << 3) | (baseReg & 7)));
            EmitInt32(0);
        }

        private void EmitJccLocal(byte condition, string label)
        {
            Emit(0x0F, (byte)(0x80 + condition));
            _blockFixups.Add((_code.Count, label));
            EmitInt32(0);
        }

        /// <summary>movzx destReg, word ptr [baseReg + indexReg*2 + 16] (string data).</summary>
        private void EmitLoadCharWord(int destReg, int baseReg, int indexReg)
        {
            Emit(Rex(w: false, r: destReg >= 8, x: indexReg >= 8, b: baseReg >= 8), 0x0F, 0xB7, ModRm(2, destReg, 4),
                (byte)((1 << 6) | ((indexReg & 7) << 3) | (baseReg & 7)));
            EmitInt32(16);
        }

        /// <summary>movzx destReg, word ptr [baseReg + indexReg*2] (bare wide string, no header).</summary>
        private void EmitLoadWideCharWord(int destReg, int baseReg, int indexReg)
        {
            Emit(Rex(w: false, r: destReg >= 8, x: indexReg >= 8, b: baseReg >= 8), 0x0F, 0xB7, ModRm(2, destReg, 4),
                (byte)((1 << 6) | ((indexReg & 7) << 3) | (baseReg & 7)));
            EmitInt32(0);
        }

        /// <summary>cmp dx, imm8 (char compare on the low word in rdx).</summary>
        private void EmitCmpDxImm8(byte imm) => Emit(0x66, 0x83, 0xFA, imm);

        private void EmitIncSlot(string slot)
        {
            EmitMovRegFromMem(Rax, SlotOffset(slot));
            Emit(0x48, 0xFF, 0xC0); // inc rax
            EmitMovMemFromReg(SlotOffset(slot), Rax);
        }

        private void EmitDecSlot(string slot)
        {
            EmitMovRegFromMem(Rax, SlotOffset(slot));
            Emit(0x48, 0xFF, 0xC8); // dec rax
            EmitMovMemFromReg(SlotOffset(slot), Rax);
        }

    }
}
