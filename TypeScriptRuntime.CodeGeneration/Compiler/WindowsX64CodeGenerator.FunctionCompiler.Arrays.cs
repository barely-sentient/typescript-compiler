// <summary>
// WindowsX64CodeGenerator.FunctionCompiler.Arrays.cs — array library
//
// Part of the FunctionCompiler partial class: array growth, push/pop/
// shift/unshift, slice/fill/reverse/concat/join/search, callback methods
// (map/filter/forEach/reduce), and for-of element loads. Header contract:
// [0]=count, [8]=capacity (negative = reserve-backed) — see Objects.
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
        /// <summary>Array library, dynamic length and callbacks (TR-039).</summary>
        private void EmitArrayMethodCall(IrInstruction instruction, IrOperand objOperand)
        {
            string method = instruction.MethodName!;
            string op = OperationName(instruction);
            int resultOffset = instruction.Result is not null ? SlotOffset(instruction.Result) : -1;
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(ArrObjSlot, Rax);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(ArrLenSlot, Rcx);
            switch (method)
            {
                case "push": EmitArrayPush(instruction, objOperand, resultOffset); break;
                case "pop": EmitArrayPop(instruction, resultOffset); break;
                case "shift": EmitArrayShift(instruction, resultOffset); break;
                case "unshift": EmitArrayUnshift(instruction, objOperand, resultOffset); break;
                case "includes": EmitArraySearch(instruction, resultOffset, indexOfMode: false); break;
                case "indexOf": EmitArraySearch(instruction, resultOffset, indexOfMode: true); break;
                case "join": EmitArrayJoin(instruction, resultOffset); break;
                case "slice": EmitArraySlice(instruction, resultOffset); break;
                case "concat": EmitArrayConcat(instruction, objOperand, resultOffset); break;
                case "fill": EmitArrayFill(instruction, resultOffset); break;
                case "reverse": EmitArrayReverse(instruction, resultOffset); break;
                case "map":
                case "filter":
                case "forEach":
                case "find":
                case "some":
                case "every":
                    EmitArrayCallbackMethod(instruction, resultOffset);
                    break;
                case "reduce": EmitArrayReduce(instruction, resultOffset); break;
                default: throw Unsupported($"Array method '{method}'", instruction);
            }
        }

        /// <summary>Grow the array in $arrObj so capacity >= $arrTmp2 (required
        /// length), doubling capacity and copying live elements; write the new
        /// pointer back to the receiver operand slot when it is addressable.</summary>
        private void EmitGrowArrayIfNeeded(IrOperand arrOperand)
        {
            string doneLabel = NewLocalLabel("arr-grow-done");
            string growLabel = NewLocalLabel("arr-grow-loop");
            string haveCapLabel = NewLocalLabel("arr-grow-havecap");
            string set16Label = NewLocalLabel("arr-grow-16");
            string absCapLabel = NewLocalLabel("arr-grow-abscap");
            string reallocLabel = NewLocalLabel("arr-grow-realloc");
            // Absolute capacity (header[8] is negated on reserve-backed arrays).
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 8);          // raw capacity
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x9, absCapLabel);              // jns absCap (exact alloc)
            Emit(0x48, 0xF7, 0xD8);                      // neg rax
            MarkLocalLabel(absCapLabel);
            EmitMovMemFromReg(ArrGrowCapSlot, Rax);      // absCap parked
            EmitMovRegFromMem(Rcx, ArrTmp2Slot);         // required
            EmitRegReg(0x39, Rax, Rcx);                  // cmp absCap, required
            EmitJccLocal(0x3, doneLabel);                // jae done (fits)
            // Reserved arrays grow in place by committing more pages.
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 8);          // raw capacity again
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, reallocLabel);             // jge realloc (exact alloc)
            EmitMovRegFromMem(Rax, ArrTmp2Slot);         // required
            EmitMovRegImm64(Rcx, ArrayReserveElems);
            EmitRegReg(0x39, Rax, Rcx);                  // cmp required, reserve
            EmitJccLocal(0x7, reallocLabel);             // ja realloc (beyond reserve)
            EmitMovRegFromMem(Rdx, ArrTmp2Slot);
            Emit(0x48, 0xC1, 0xE2, 0x03);                // shl rdx, 3
            Emit(0x48, 0x83, 0xC2, 0x10);                // add rdx, 16
            Emit(0x48, 0x81, 0xC2); EmitInt32(4095);     // add rdx, 4095
            Emit(0x48, 0x81, 0xE2); EmitInt32(-4096);    // and rdx, -4096
            EmitMovRegFromMem(Rcx, ArrObjSlot);
            Emit(0x41, 0xB8); EmitInt32(0x1000);         // MEM_COMMIT
            Emit(0x41, 0xB9); EmitInt32(0x04);           // PAGE_READWRITE
            EmitCallVirtualAllocRaw();
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrTmp2Slot);
            Emit(0x48, 0xF7, 0xD9);                      // neg rcx
            EmitMovMemDispFromReg(8, Rax, Rcx);          // header[8] = -required
            EmitJmp(doneLabel);
            MarkLocalLabel(reallocLabel);
            EmitMovRegFromMem(Rax, ArrGrowCapSlot);      // rax = absCap
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, growLabel);                // jne growLoop (cap > 0)
            EmitJmp(set16Label);
            MarkLocalLabel(growLabel);
            EmitMovRegFromMem(Rcx, ArrTmp2Slot);
            EmitRegReg(0x39, Rax, Rcx);                  // cmp newCap, required
            EmitJccLocal(0x3, haveCapLabel);             // jae haveCap
            Emit(0x48, 0x01, 0xC0);                      // add rax, rax
            EmitJmp(growLabel);
            MarkLocalLabel(set16Label);
            EmitMovRegImm64(Rax, 16);
            EmitJmp(growLabel);
            MarkLocalLabel(haveCapLabel);
            EmitMovMemFromReg(ArrGrowCapSlot, Rax);      // newCap
            EmitMovRegFromMem(Rdx, ArrGrowCapSlot);
            Emit(0x48, 0xC1, 0xE2, 0x03);                // shl rdx, 3
            Emit(0x48, 0x83, 0xC2, 0x10);                // add rdx, 16
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(ArrNewSlot, Rax);
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);          // len
            EmitMovMemFromReg(ArrGrowLenSlot, Rcx);
            Emit(0x48, 0xC1, 0xE1, 0x03);                // shl rcx, 3 (bytes)
            EmitMovRegFromMem(Rsi, ArrObjSlot);
            Emit(0x48, 0x83, 0xC6, 0x10);                // add rsi, 16
            EmitMovRegFromMem(Rdi, ArrNewSlot);
            Emit(0x48, 0x83, 0xC7, 0x10);                // add rdi, 16
            Emit(0xF3, 0xA4);                            // rep movsb
            EmitMovRegFromMem(Rax, ArrNewSlot);
            EmitMovRegFromMem(Rcx, ArrGrowLenSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);          // [new] = len
            EmitMovRegFromMem(Rcx, ArrGrowCapSlot);
            EmitMovMemDispFromReg(8, Rax, Rcx);          // [new+8] = newCap
            EmitMovMemFromReg(ArrObjSlot, Rax);
            if (arrOperand is { Kind: IrOperandKind.Register or IrOperandKind.Variable } && arrOperand.Name is { } arrName)
            {
                EmitMovMemFromReg(SlotOf(arrOperand), Rax);
                // Receiver loaded from a variable: later loads read the variable
                // slot (or env cell), so publish the grown pointer there too.
                if (arrOperand.Kind == IrOperandKind.Register
                    && _regVarSources.TryGetValue(arrName, out string? sourceSlot))
                    EmitMovMemFromReg(SlotOffset(sourceSlot), Rax);
                if (arrOperand.Kind == IrOperandKind.Register
                    && _regCellSources.TryGetValue(arrName, out string? cellField)
                    && EnvFieldIndex(cellField) >= 0
                    && _slotOffsets.TryGetValue("$envSelf", out int cellEnvOff))
                {
                    EmitMovRegFromMem(Rcx, cellEnvOff);
                    EmitMovRegFromMemDisp(Rcx, Rcx, 16 + EnvFieldIndex(cellField) * 8); // cell
                    EmitMovMemDispFromReg(16, Rcx, Rax);     // cell.value = new block
                }
            }
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Allocate a zero-length array with capacity max(16, slot value); rax = pointer.</summary>
        private void EmitAllocArrayWithCapacity(int capValueSlot)
        {
            string capOkLabel = NewLocalLabel("arr-cap-ok");
            EmitMovRegFromMem(Rcx, capValueSlot);
            EmitMovRegImm64(Rdx, 16);
            EmitRegReg(0x39, Rcx, Rdx);                  // cmp cap, 16
            EmitJccLocal(0x3, capOkLabel);               // jae ok
            EmitMovRegImm64(Rcx, 16);
            MarkLocalLabel(capOkLabel);
            EmitMovMemFromReg(ArrGrowCapSlot, Rcx);
            // Reserve-backed when the clamped capacity fits the arena (see EmitAllocate).
            string exactLabel = NewLocalLabel("arr-cap-exact");
            string reserveDoneLabel = NewLocalLabel("arr-cap-reservedone");
            EmitMovRegImm64(Rax, ArrayReserveElems);
            EmitRegReg(0x39, Rcx, Rax);                  // cmp cap, reserveElems
            EmitJccLocal(0x7, exactLabel);               // ja exact (cap > reserve)
            EmitXor32(Rcx);
            EmitMovRegImm64(Rdx, 16 + ArrayReserveElems * 8);
            Emit(0x41, 0xB8); EmitInt32(0x2000);         // MEM_RESERVE
            Emit(0x41, 0xB9); EmitInt32(0x01);           // PAGE_NOACCESS
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(ArrNewSlot, Rax);          // park base (ArrObjSlot holds the receiver)
            EmitMovRegFromMem(Rdx, ArrGrowCapSlot);
            Emit(0x48, 0xC1, 0xE2, 0x03);                // shl rdx, 3
            Emit(0x48, 0x83, 0xC2, 0x10);                // add rdx, 16
            Emit(0x48, 0x81, 0xC2); EmitInt32(4095);
            Emit(0x48, 0x81, 0xE2); EmitInt32(-4096);
            EmitMovRegFromMem(Rcx, ArrNewSlot);
            Emit(0x41, 0xB8); EmitInt32(0x1000);         // MEM_COMMIT
            Emit(0x41, 0xB9); EmitInt32(0x04);           // PAGE_READWRITE
            EmitCallVirtualAllocRaw();
            EmitMovRegFromMem(Rax, ArrNewSlot);
            EmitXor32(Rcx);
            EmitMovMemDispFromReg(0, Rax, Rcx);          // length = 0
            EmitMovRegFromMem(Rcx, ArrGrowCapSlot);
            Emit(0x48, 0xF7, 0xD9);                      // neg rcx
            EmitMovMemDispFromReg(8, Rax, Rcx);          // capacity (negated = reserved)
            EmitJmp(reserveDoneLabel);
            MarkLocalLabel(exactLabel);
            EmitMovRegFromMem(Rcx, ArrGrowCapSlot);
            Emit(0x48, 0xC1, 0xE1, 0x03);                // shl rcx, 3
            Emit(0x48, 0x83, 0xC1, 0x10);                // add rcx, 16
            EmitRegReg(0x89, Rdx, Rcx);                  // mov rdx, rcx (size)
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitXor32(Rcx);
            EmitMovMemDispFromReg(0, Rax, Rcx);          // length = 0
            EmitMovRegFromMem(Rcx, ArrGrowCapSlot);
            EmitMovMemDispFromReg(8, Rax, Rcx);          // capacity
            MarkLocalLabel(reserveDoneLabel);
        }

        private void EmitArrayPush(IrInstruction instruction, IrOperand objOperand, int resultOffset)
        {
            string op = OperationName(instruction);
            // Value bits are parked in $arrRes across the grow; PushOne appends.
            void PushOne()
            {
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMemDisp(Rax, Rax, 0);
                Emit(0x48, 0xFF, 0xC0);                  // inc rax (required = len+1)
                EmitMovMemFromReg(ArrTmp2Slot, Rax);
                EmitGrowArrayIfNeeded(objOperand);
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 0);      // rcx = len (index)
                EmitMovRegFromMem(Rdx, ArrResSlot);
                EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
                Emit(0x48, 0xFF, 0xC1);                  // inc rcx (new length)
                EmitMovMemDispFromReg(0, Rax, Rcx);
            }
            foreach (IrArgument argument in instruction.Arguments)
            {
                if (!argument.IsSpread)
                {
                    IrOperand value = argument.Operand;
                    if (IsFloatOperand(value))
                    {
                        LoadFloatOperand(value, 1, op);
                        EmitMovsdMemFromXmm(ArrResSlot, 1);
                    }
                    else
                    {
                        LoadIntOperand(value, Rax, op);
                        EmitMovMemFromReg(ArrResSlot, Rax);
                    }
                    PushOne();
                }
                else
                {
                    // Spread source: push each element / character in order.
                    IrOperand source = argument.Operand;
                    string loopLabel = NewLocalLabel("arr-push-spread-loop");
                    string doneLabel = NewLocalLabel("arr-push-spread-done");
                    string skipLenLabel = NewLocalLabel("arr-push-spread-skiplen");
                    LoadIntOperand(source, Rax, op);
                    EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                    EmitXor32(Rax);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                    EmitJumpIfNotHeapShaped(skipLenLabel);
                    EmitMovRegFromMemDisp(Rax, Rax, 0);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    MarkLocalLabel(skipLenLabel);
                    EmitXor32(Rax);
                    EmitMovMemFromReg(SlotOffset("$strJ"), Rax);
                    MarkLocalLabel(loopLabel);
                    EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
                    EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
                    EmitRegReg(0x39, Rax, Rcx);
                    EmitJccLocal(0x3, doneLabel);        // jae done
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                    EmitMovRegFromMem(Rcx, SlotOffset("$strJ"));
                    if (IsStringOperand(source))
                    {
                        EmitMovzxRegFromIndex(Rax, Rax, Rcx, 16);
                        EmitMovMemFromReg(SlotOffset("$strNum"), Rax); // char code
                        EmitAllocRaw(1, 2, 32);
                        EmitMovRegFromMem(Rcx, SlotOffset("$strNum"));
                        EmitXor32(Rdx);
                        EmitStoreCharWord(Rcx, Rax, Rdx);
                    }
                    else
                    {
                        EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
                    }
                    EmitMovMemFromReg(ArrResSlot, Rax);
                    PushOne();
                    EmitIncSlot("$strJ");
                    EmitJmp(loopLabel);
                    MarkLocalLabel(doneLabel);
                }
            }
            if (resultOffset >= 0)
            {
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMemDisp(Rax, Rax, 0);
                EmitMovMemFromReg(resultOffset, Rax);
            }
        }

        private void EmitArrayPop(IrInstruction instruction, int resultOffset)
        {
            string zeroLabel = NewLocalLabel("arr-pop-zero");
            string doneLabel = NewLocalLabel("arr-pop-done");
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, zeroLabel);                // je zero (empty)
            Emit(0x48, 0xFF, 0xC9);                      // dec rcx
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 16);
            if (resultOffset >= 0) EmitMovMemFromReg(resultOffset, Rdx);
            EmitJmp(doneLabel);
            MarkLocalLabel(zeroLabel);
            if (resultOffset >= 0)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(resultOffset, Rax);
            }
            MarkLocalLabel(doneLabel);
        }

        private void EmitArrayShift(IrInstruction instruction, int resultOffset)
        {
            string zeroLabel = NewLocalLabel("arr-shift-zero");
            string doneLabel = NewLocalLabel("arr-shift-done");
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, zeroLabel);                // je zero (empty)
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMemDisp(Rdx, Rax, 16);         // first element
            if (resultOffset >= 0) EmitMovMemFromReg(resultOffset, Rdx);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            Emit(0x48, 0xFF, 0xC9);                      // dec rcx
            Emit(0x48, 0xC1, 0xE1, 0x03);                // shl rcx, 3 (bytes)
            EmitMovRegFromMem(Rsi, ArrObjSlot);
            Emit(0x48, 0x83, 0xC6, 0x18);                // add rsi, 24 (src = elem 1)
            EmitMovRegFromMem(Rdi, ArrObjSlot);
            Emit(0x48, 0x83, 0xC7, 0x10);                // add rdi, 16 (dst = elem 0)
            Emit(0xF3, 0xA4);                            // rep movsb (forward, dst < src)
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            Emit(0x48, 0xFF, 0xC9);                      // dec rcx
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitJmp(doneLabel);
            MarkLocalLabel(zeroLabel);
            if (resultOffset >= 0)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(resultOffset, Rax);
            }
            MarkLocalLabel(doneLabel);
        }

        private void EmitArrayUnshift(IrInstruction instruction, IrOperand objOperand, int resultOffset)
        {
            string op = OperationName(instruction);
            string skipMoveLabel = NewLocalLabel("arr-unshift-skipmove");
            string doneLabel = NewLocalLabel("arr-unshift-done");
            // Total inserted count (runtime when spreads are present) in $arrTmp.
            EmitMovRegImm64(Rax, instruction.Arguments.Count(a => !a.IsSpread));
            EmitMovMemFromReg(ArrTmpSlot, Rax);
            foreach (IrArgument argument in instruction.Arguments.Where(a => a.IsSpread))
            {
                string skipLenLabel = NewLocalLabel("arr-unshift-skiplen");
                LoadIntOperand(argument.Operand, Rax, op);
                EmitJumpIfNotHeapShaped(skipLenLabel);
                EmitMovRegFromMemDisp(Rax, Rax, 0);      // src length
                EmitMovRegFromMem(Rdx, ArrTmpSlot);
                EmitRegReg(0x01, Rdx, Rax);              // total += srcLen (rdx = total+len)
                EmitMovMemFromReg(ArrTmpSlot, Rdx);
                MarkLocalLabel(skipLenLabel);
            }
            EmitMovRegFromMem(Rax, ArrLenSlot);
            EmitMovRegFromMem(Rdx, ArrTmpSlot);
            EmitRegReg(0x01, Rax, Rdx);                  // len + total
            EmitMovMemFromReg(ArrTmp2Slot, Rax);         // required
            EmitGrowArrayIfNeeded(objOperand);
            EmitMovRegFromMem(Rcx, ArrTmpSlot);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, skipMoveLabel);            // je skip (nothing inserted)
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, skipMoveLabel);            // je skip (empty: nothing to move)
            Emit(0xFD);                                  // std (backward copy)
            EmitMovRegFromMem(Rsi, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            Emit(0x48, 0xFF, 0xC9);                      // dec rcx
            Emit(0x48, 0xC1, 0xE1, 0x03);                // shl rcx, 3
            EmitRegReg(0x01, Rsi, Rcx);
            Emit(0x48, 0x83, 0xC6, 0x10);                // add rsi, 16
            EmitMovRegFromMem(Rdi, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitMovRegFromMem(Rdx, ArrTmpSlot);
            EmitRegReg(0x01, Rcx, Rdx);                  // len + total
            Emit(0x48, 0xFF, 0xC9);                      // dec rcx
            Emit(0x48, 0xC1, 0xE1, 0x03);                // shl rcx, 3
            EmitRegReg(0x01, Rdi, Rcx);
            Emit(0x48, 0x83, 0xC7, 0x10);                // add rdi, 16
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            Emit(0x48, 0xC1, 0xE1, 0x03);                // shl rcx, 3 (bytes)
            Emit(0xF3, 0xA4);                            // rep movsb
            Emit(0xFC);                                  // cld (restore ABI direction flag)
            MarkLocalLabel(skipMoveLabel);
            // Store inserted values at cursor $arrIdx, in argument order.
            EmitXor32(Rax);
            EmitMovMemFromReg(ArrIdxSlot, Rax);
            void StoreAtCursor()
            {
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMem(Rcx, ArrIdxSlot);
                EmitMovRegFromMem(Rdx, ArrResSlot);
                EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
                EmitIncSlot("$arrIdx");
            }
            foreach (IrArgument argument in instruction.Arguments)
            {
                if (!argument.IsSpread)
                {
                    IrOperand value = argument.Operand;
                    if (IsFloatOperand(value))
                    {
                        LoadFloatOperand(value, 1, op);
                        EmitMovsdMemFromXmm(ArrResSlot, 1);
                    }
                    else
                    {
                        LoadIntOperand(value, Rax, op);
                        EmitMovMemFromReg(ArrResSlot, Rax);
                    }
                    StoreAtCursor();
                }
                else
                {
                    IrOperand source = argument.Operand;
                    string loopLabel = NewLocalLabel("arr-unshift-spread-loop");
                    string loopDoneLabel = NewLocalLabel("arr-unshift-spread-done");
                    string skipLenLabel = NewLocalLabel("arr-unshift-spread-skiplen");
                    LoadIntOperand(source, Rax, op);
                    EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                    EmitXor32(Rax);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                    EmitJumpIfNotHeapShaped(skipLenLabel);
                    EmitMovRegFromMemDisp(Rax, Rax, 0);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    MarkLocalLabel(skipLenLabel);
                    EmitXor32(Rax);
                    EmitMovMemFromReg(SlotOffset("$strJ"), Rax);
                    MarkLocalLabel(loopLabel);
                    EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
                    EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
                    EmitRegReg(0x39, Rax, Rcx);
                    EmitJccLocal(0x3, loopDoneLabel);    // jae done
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                    EmitMovRegFromMem(Rcx, SlotOffset("$strJ"));
                    if (IsStringOperand(source))
                    {
                        EmitMovzxRegFromIndex(Rax, Rax, Rcx, 16);
                        EmitMovMemFromReg(SlotOffset("$strNum"), Rax);
                        EmitAllocRaw(1, 2, 32);
                        EmitMovRegFromMem(Rcx, SlotOffset("$strNum"));
                        EmitXor32(Rdx);
                        EmitStoreCharWord(Rcx, Rax, Rdx);
                    }
                    else
                    {
                        EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
                    }
                    EmitMovMemFromReg(ArrResSlot, Rax);
                    StoreAtCursor();
                    EmitIncSlot("$strJ");
                    EmitJmp(loopLabel);
                    MarkLocalLabel(loopDoneLabel);
                }
            }
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitMovRegFromMem(Rdx, ArrTmpSlot);
            EmitRegReg(0x01, Rcx, Rdx);                  // new length = len + total
            EmitMovMemDispFromReg(0, Rax, Rcx);
            if (resultOffset >= 0) EmitMovMemFromReg(resultOffset, Rcx);
            EmitJmp(doneLabel);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Normalize a slice/fill bound from rawSlot into destSlot:
        /// negative wraps from the end, clamped to [0, length].</summary>
        private void EmitArrayNormBound(int rawSlot, int destSlot)
        {
            string nonNegLabel = NewLocalLabel("arr-bound-nonneg");
            string storeLabel = NewLocalLabel("arr-bound-store");
            EmitMovRegFromMem(Rax, rawSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, nonNegLabel);              // jge nonNeg
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitRegReg(0x01, Rax, Rcx);                  // len + raw
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, storeLabel);               // jge store
            EmitXor32(Rax);
            EmitJmp(storeLabel);
            MarkLocalLabel(nonNegLabel);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitRegReg(0x39, Rax, Rcx);                  // cmp raw, len
            EmitJccLocal(0x6, storeLabel);               // jbe store
            EmitRegReg(0x89, Rax, Rcx);                  // mov rax, rcx (len)
            MarkLocalLabel(storeLabel);
            EmitMovMemFromReg(destSlot, Rax);
        }

        private void EmitArraySlice(IrInstruction instruction, int resultOffset)
        {
            string op = OperationName(instruction);
            if (instruction.Arguments.Count == 0)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(ArrTmpSlot, Rax);      // start raw = 0
            }
            else EmitLoadNumberAsInt64(instruction.Arguments[0].Operand, op);
            if (instruction.Arguments.Count > 0) EmitMovMemFromReg(ArrTmpSlot, Rax);
            if (instruction.Arguments.Count > 1)
            {
                EmitLoadNumberAsInt64(instruction.Arguments[1].Operand, op);
                EmitMovMemFromReg(ArrTmp2Slot, Rax);
            }
            else
            {
                EmitMovRegFromMem(Rax, ArrLenSlot);
                EmitMovMemFromReg(ArrTmp2Slot, Rax);     // end raw = length
            }
            EmitArrayNormBound(ArrTmpSlot, ArrIdxSlot);  // start
            EmitArrayNormBound(ArrTmp2Slot, ArrAccSlot); // end
            // count = max(0, end-start) â†’ $arrTmp
            EmitMovRegFromMem(Rax, ArrAccSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            EmitRegReg(0x29, Rax, Rcx);                  // end - start
            string countOkLabel = NewLocalLabel("arr-slice-countok");
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, countOkLabel);             // jge countOk
            EmitXor32(Rax);
            MarkLocalLabel(countOkLabel);
            EmitMovMemFromReg(ArrTmpSlot, Rax);          // count
            EmitAllocArrayWithCapacity(ArrTmpSlot);
            EmitMovMemFromReg(ArrNewSlot, Rax);
            if (resultOffset >= 0) EmitMovMemFromReg(resultOffset, Rax);
            EmitMovRegFromMem(Rcx, ArrTmpSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);          // length = count
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$strJ"), Rax); // dst index
            string loopLabel = NewLocalLabel("arr-slice-loop");
            string doneLabel = NewLocalLabel("arr-slice-done");
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, ArrIdxSlot);
            EmitMovRegFromMem(Rcx, ArrAccSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                // jae done
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
            EmitMovMemFromReg(ArrElemSlot, Rax);
            EmitMovRegFromMem(Rax, ArrNewSlot);
            EmitMovRegFromMem(Rcx, SlotOffset("$strJ"));
            EmitMovRegFromMem(Rdx, ArrElemSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
            EmitIncSlot("$arrIdx");
            EmitIncSlot("$strJ");
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
        }

        private void EmitArrayFill(IrInstruction instruction, int resultOffset)
        {
            string op = OperationName(instruction);
            if (instruction.Arguments.Count < 1) throw Unsupported(instruction);
            IrOperand value = instruction.Arguments[0].Operand;
            if (IsFloatOperand(value))
            {
                LoadFloatOperand(value, 1, op);
                EmitMovsdMemFromXmm(ArrResSlot, 1);
            }
            else
            {
                LoadIntOperand(value, Rax, op);
                EmitMovMemFromReg(ArrResSlot, Rax);
            }
            if (instruction.Arguments.Count > 1)
            {
                EmitLoadNumberAsInt64(instruction.Arguments[1].Operand, op);
                EmitMovMemFromReg(ArrTmpSlot, Rax);
            }
            else
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(ArrTmpSlot, Rax);
            }
            if (instruction.Arguments.Count > 2)
            {
                EmitLoadNumberAsInt64(instruction.Arguments[2].Operand, op);
                EmitMovMemFromReg(ArrTmp2Slot, Rax);
            }
            else
            {
                EmitMovRegFromMem(Rax, ArrLenSlot);
                EmitMovMemFromReg(ArrTmp2Slot, Rax);
            }
            EmitArrayNormBound(ArrTmpSlot, ArrIdxSlot);
            EmitArrayNormBound(ArrTmp2Slot, ArrAccSlot);
            string loopLabel = NewLocalLabel("arr-fill-loop");
            string doneLabel = NewLocalLabel("arr-fill-done");
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, ArrIdxSlot);
            EmitMovRegFromMem(Rcx, ArrAccSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                // jae done
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            EmitMovRegFromMem(Rdx, ArrResSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
            EmitIncSlot("$arrIdx");
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
            if (resultOffset >= 0)
            {
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovMemFromReg(resultOffset, Rax);    // fill returns the array
            }
        }

        private void EmitArrayReverse(IrInstruction instruction, int resultOffset)
        {
            string loopLabel = NewLocalLabel("arr-reverse-loop");
            string doneLabel = NewLocalLabel("arr-reverse-done");
            EmitMovRegFromMem(Rax, ArrLenSlot);
            EmitMovRegImm64(Rcx, 2);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x2, doneLabel);                // jb done (len < 2)
            EmitXor32(Rax);
            EmitMovMemFromReg(ArrIdxSlot, Rax);          // i = 0
            EmitMovRegFromMem(Rax, ArrLenSlot);
            Emit(0x48, 0xFF, 0xC8);                      // dec rax
            EmitMovMemFromReg(ArrAccSlot, Rax);          // j = len-1
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, ArrIdxSlot);
            EmitMovRegFromMem(Rcx, ArrAccSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                // jae done (i >= j)
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
            EmitMovMemFromReg(ArrElemSlot, Rax);         // a
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrAccSlot);
            EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
            EmitMovMemFromReg(ArrResSlot, Rax);          // b
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            EmitMovRegFromMem(Rdx, ArrResSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);   // arr[i] = b
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrAccSlot);
            EmitMovRegFromMem(Rdx, ArrElemSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);   // arr[j] = a
            EmitIncSlot("$arrIdx");
            EmitDecSlot("$arrAcc");
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
            if (resultOffset >= 0)
            {
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovMemFromReg(resultOffset, Rax);    // reverse returns the array
            }
        }

        private void EmitArrayConcat(IrInstruction instruction, IrOperand objOperand, int resultOffset)
        {
            string op = OperationName(instruction);
            // Total length in $arrTmp2 (runtime for unknown-layout arguments).
            // Static array/string arguments are counted with runtime guards too.
            EmitMovRegFromMem(Rax, ArrLenSlot);
            EmitMovMemFromReg(ArrTmp2Slot, Rax);
            foreach (IrArgument argument in instruction.Arguments)
            {
                IrOperand arg = argument.Operand;
                string nextLabel = NewLocalLabel("arr-concat-count-next");
                if (IsStringOperand(arg))
                {
                    EmitMovRegFromMem(Rax, ArrTmp2Slot);
                    Emit(0x48, 0xFF, 0xC0);
                    EmitMovMemFromReg(ArrTmp2Slot, Rax);
                }
                else if (OperandLayout(arg) is { IsArray: true })
                {
                    string skipLabel = NewLocalLabel("arr-concat-count-skip");
                    LoadIntOperand(arg, Rax, op);
                    EmitJumpIfNotHeapShaped(skipLabel);
                    EmitMovRegFromMemDisp(Rax, Rax, 0);
                    EmitMovRegFromMem(Rdx, ArrTmp2Slot);
                    EmitRegReg(0x01, Rdx, Rax);
                    EmitMovMemFromReg(ArrTmp2Slot, Rdx);
                    MarkLocalLabel(skipLabel);
                }
                else
                {
                    // Unknown layout: string-shaped counts 1, heap-shaped its length.
                    string notStringLabel = NewLocalLabel("arr-concat-notstring");
                    string plusOneLabel = NewLocalLabel("arr-concat-plusone");
                    LoadIntOperand(arg, Rax, op);
                    EmitJumpIfNotStringShaped(notStringLabel);
                    EmitMovRegFromMem(Rax, ArrTmp2Slot);
                    Emit(0x48, 0xFF, 0xC0);
                    EmitMovMemFromReg(ArrTmp2Slot, Rax);
                    EmitJmp(nextLabel);
                    MarkLocalLabel(notStringLabel);
                    LoadIntOperand(arg, Rax, op);
                    EmitJumpIfNotHeapShaped(plusOneLabel);
                    EmitMovRegFromMemDisp(Rax, Rax, 0);
                    EmitMovRegFromMem(Rdx, ArrTmp2Slot);
                    EmitRegReg(0x01, Rdx, Rax);
                    EmitMovMemFromReg(ArrTmp2Slot, Rdx);
                    EmitJmp(nextLabel);
                    MarkLocalLabel(plusOneLabel);
                    EmitMovRegFromMem(Rax, ArrTmp2Slot);
                    Emit(0x48, 0xFF, 0xC0);
                    EmitMovMemFromReg(ArrTmp2Slot, Rax);
                    MarkLocalLabel(nextLabel);
                }
            }
            EmitAllocArrayWithCapacity(ArrTmp2Slot);
            EmitMovMemFromReg(ArrNewSlot, Rax);
            if (resultOffset >= 0) EmitMovMemFromReg(resultOffset, Rax);
            EmitMovRegFromMem(Rcx, ArrTmp2Slot);
            EmitMovMemDispFromReg(0, Rax, Rcx);          // length = total
            EmitXor32(Rax);
            EmitMovMemFromReg(ArrIdxSlot, Rax);          // write cursor
            void StoreAtCursor()
            {
                EmitMovRegFromMem(Rax, ArrNewSlot);
                EmitMovRegFromMem(Rcx, ArrIdxSlot);
                EmitMovRegFromMem(Rdx, ArrElemSlot);
                EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
                EmitIncSlot("$arrIdx");
            }
            void CopyElementsFrom(int srcSlot, int lenSlot)
            {
                string loopLabel = NewLocalLabel("arr-concat-copy-loop");
                string doneLabel = NewLocalLabel("arr-concat-copy-done");
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$strJ"), Rax);
                MarkLocalLabel(loopLabel);
                EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
                EmitMovRegFromMem(Rcx, lenSlot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, doneLabel);
                EmitMovRegFromMem(Rax, srcSlot);
                EmitMovRegFromMem(Rcx, SlotOffset("$strJ"));
                EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
                EmitMovMemFromReg(ArrElemSlot, Rax);
                StoreAtCursor();
                EmitIncSlot("$strJ");
                EmitJmp(loopLabel);
                MarkLocalLabel(doneLabel);
            }
            // Receiver elements first.
            {
                string loopLabel = NewLocalLabel("arr-concat-self-loop");
                string doneLabel = NewLocalLabel("arr-concat-self-done");
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$strJ"), Rax);
                MarkLocalLabel(loopLabel);
                EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
                EmitMovRegFromMem(Rcx, ArrLenSlot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, doneLabel);
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMem(Rcx, SlotOffset("$strJ"));
                EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
                EmitMovMemFromReg(ArrElemSlot, Rax);
                StoreAtCursor();
                EmitIncSlot("$strJ");
                EmitJmp(loopLabel);
                MarkLocalLabel(doneLabel);
            }
            foreach (IrArgument argument in instruction.Arguments)
            {
                IrOperand arg = argument.Operand;
                if (IsStringOperand(arg))
                {
                    LoadIntOperand(arg, Rax, op);
                    EmitMovMemFromReg(ArrElemSlot, Rax);
                    StoreAtCursor();
                }
                else if (OperandLayout(arg) is { IsArray: true })
                {
                    string skipLabel = NewLocalLabel("arr-concat-skip");
                    string lenOkLabel = NewLocalLabel("arr-concat-lenok");
                    LoadIntOperand(arg, Rax, op);
                    EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                    EmitXor32(Rax);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                    EmitJumpIfNotHeapShaped(skipLabel);
                    EmitMovRegFromMemDisp(Rax, Rax, 0);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    MarkLocalLabel(skipLabel);
                    CopyElementsFrom(SlotOffset("$pathSeg"), SlotOffset("$pathSegLen"));
                }
                else
                {
                    string notStringLabel = NewLocalLabel("arr-concat-copy-notstring");
                    string argDoneLabel = NewLocalLabel("arr-concat-copy-done2");
                    LoadIntOperand(arg, Rax, op);
                    EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                    EmitJumpIfNotStringShaped(notStringLabel);
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                    EmitMovMemFromReg(ArrElemSlot, Rax);
                    StoreAtCursor();
                    EmitJmp(argDoneLabel);
                    MarkLocalLabel(notStringLabel);
                    string plusOneLabel = NewLocalLabel("arr-concat-copy-plusone");
                    EmitXor32(Rax);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                    EmitJumpIfNotHeapShaped(plusOneLabel);
                    EmitMovRegFromMemDisp(Rax, Rax, 0);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    CopyElementsFrom(SlotOffset("$pathSeg"), SlotOffset("$pathSegLen"));
                    EmitJmp(argDoneLabel);
                    MarkLocalLabel(plusOneLabel);
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                    EmitMovMemFromReg(ArrElemSlot, Rax); // scalar appended as-is
                    StoreAtCursor();
                    MarkLocalLabel(argDoneLabel);
                }
            }
        }

        private void EmitArrayJoin(IrInstruction instruction, int resultOffset)
        {
            string op = OperationName(instruction);
            int sepSlot = SlotOffset("$strRepl");     // not $pathSeg: number conversion clobbers it
            int sepLenSlot = SlotOffset("$strSearchLen");
            if (instruction.Arguments.Count >= 1)
            {
                IrOperand sep = instruction.Arguments[0].Operand;
                if (IsStringOperand(sep))
                {
                    LoadIntOperand(sep, Rax, op);
                    EmitMovMemFromReg(sepSlot, Rax);
                }
                else EmitConvertToString(sep, sepSlot, instruction);
            }
            else
            {
                EmitLeaString(Rax, internStringBlob(","));
                EmitMovMemFromReg(sepSlot, Rax);
            }
            EmitMovRegFromMem(Rax, sepSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 0);
            EmitMovMemFromReg(sepLenSlot, Rax);

            void ConvertElemToArrRes()
            {
                string notStringLabel = NewLocalLabel("arr-join-notstring");
                string doneLabel = NewLocalLabel("arr-join-converted");
                EmitMovRegFromMem(Rax, ArrTmpSlot);
                EmitJumpIfNotStringShaped(notStringLabel);
                EmitMovRegFromMem(Rax, ArrTmpSlot);
                EmitMovMemFromReg(ArrResSlot, Rax);      // already a string
                EmitJmp(doneLabel);
                MarkLocalLabel(notStringLabel);
                EmitConvertToString(IrOperand.Variable("$arrTmp"), ArrResSlot, instruction);
                MarkLocalLabel(doneLabel);
            }
            void CopyConvertedToResult()
            {
                // dst = result + 16 + written*2 (written chars in $arrAcc)
                EmitMovRegFromMem(Rsi, ArrResSlot);
                Emit(0x48, 0x83, 0xC6, 0x10);            // add rsi, 16
                EmitMovRegFromMem(Rdi, ArrNewSlot);
                EmitMovRegFromMem(Rcx, ArrAccSlot);
                EmitRegReg(0x01, Rcx, Rcx);              // written*2
                EmitRegReg(0x01, Rdi, Rcx);
                Emit(0x48, 0x83, 0xC7, 0x10);            // add rdi, 16
                EmitMovRegFromMem(Rax, ArrResSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 0);
                EmitRegReg(0x01, Rcx, Rcx);              // bytes
                Emit(0xF3, 0xA4);                        // rep movsb
                EmitMovRegFromMem(Rax, ArrAccSlot);
                EmitMovRegFromMem(Rcx, ArrResSlot);
                EmitMovRegFromMemDisp(Rcx, Rcx, 0);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(ArrAccSlot, Rax);      // written += elemLen
            }

            // Pass 1: total length in $arrAcc.
            EmitXor32(Rax);
            EmitMovMemFromReg(ArrAccSlot, Rax);
            EmitMovMemFromReg(ArrIdxSlot, Rax);
            string loop1Label = NewLocalLabel("arr-join-pass1-loop");
            string done1Label = NewLocalLabel("arr-join-pass1-done");
            MarkLocalLabel(loop1Label);
            EmitMovRegFromMem(Rax, ArrIdxSlot);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, done1Label);
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
            EmitMovMemFromReg(ArrTmpSlot, Rax);
            ConvertElemToArrRes();
            EmitMovRegFromMem(Rax, ArrResSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 0);
            EmitMovRegFromMem(Rcx, ArrAccSlot);
            EmitRegReg(0x01, Rcx, Rax);
            EmitMovMemFromReg(ArrAccSlot, Rcx);
            EmitIncSlot("$arrIdx");
            EmitJmp(loop1Label);
            MarkLocalLabel(done1Label);
            // total += sepLen * (len-1) when len > 0
            EmitMovRegFromMem(Rax, ArrLenSlot);
            EmitRegReg(0x85, Rax, Rax);
            string noSepLabel = NewLocalLabel("arr-join-nosep");
            EmitJccLocal(0x4, noSepLabel);               // je nosep (empty)
            Emit(0x48, 0xFF, 0xC8);                      // dec rax (len-1)
            EmitMovRegFromMem(Rcx, sepLenSlot);
            EmitImul(Rax, Rcx);                          // (len-1) * sepLen
            EmitMovRegFromMem(Rcx, ArrAccSlot);
            EmitRegReg(0x01, Rcx, Rax);
            EmitMovMemFromReg(ArrAccSlot, Rcx);
            MarkLocalLabel(noSepLabel);

            EmitMovRegFromMem(Rax, ArrAccSlot);
            EmitMovMemFromReg(ArrTmp2Slot, Rax);         // total chars
            EmitAllocArrayWithCapacity(ArrTmp2Slot);
            // Reuse the fresh block as a runtime string: header0=chars, header8=chars*2.
            EmitMovMemFromReg(ArrNewSlot, Rax);
            if (resultOffset >= 0) EmitMovMemFromReg(resultOffset, Rax);
            EmitMovRegFromMem(Rcx, ArrTmp2Slot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);

            // Pass 2: copy with separators.
            EmitXor32(Rax);
            EmitMovMemFromReg(ArrAccSlot, Rax);          // written = 0
            EmitMovMemFromReg(ArrIdxSlot, Rax);
            string loop2Label = NewLocalLabel("arr-join-pass2-loop");
            string done2Label = NewLocalLabel("arr-join-pass2-done");
            string skipSepLabel = NewLocalLabel("arr-join-skipsep");
            MarkLocalLabel(loop2Label);
            EmitMovRegFromMem(Rax, ArrIdxSlot);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, done2Label);
            EmitMovRegFromMem(Rax, ArrIdxSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, skipSepLabel);             // je skip (first element)
            EmitMovRegFromMem(Rsi, sepSlot);
            Emit(0x48, 0x83, 0xC6, 0x10);
            EmitMovRegFromMem(Rdi, ArrNewSlot);
            EmitMovRegFromMem(Rcx, ArrAccSlot);
            EmitRegReg(0x01, Rcx, Rcx);
            EmitRegReg(0x01, Rdi, Rcx);
            Emit(0x48, 0x83, 0xC7, 0x10);
            EmitMovRegFromMem(Rcx, sepLenSlot);
            EmitRegReg(0x01, Rcx, Rcx);
            Emit(0xF3, 0xA4);                            // rep movsb (separator)
            EmitMovRegFromMem(Rax, ArrAccSlot);
            EmitMovRegFromMem(Rcx, sepLenSlot);
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovMemFromReg(ArrAccSlot, Rax);
            MarkLocalLabel(skipSepLabel);
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
            EmitMovMemFromReg(ArrTmpSlot, Rax);
            ConvertElemToArrRes();
            CopyConvertedToResult();
            EmitIncSlot("$arrIdx");
            EmitJmp(loop2Label);
            MarkLocalLabel(done2Label);
        }

        private void EmitArraySearch(IrInstruction instruction, int resultOffset, bool indexOfMode)
        {
            string op = OperationName(instruction);
            if (instruction.Arguments.Count < 1) throw Unsupported(instruction);
            IrOperand needle = instruction.Arguments[0].Operand;
            bool needleIsString = IsStringOperand(needle);
            string loopLabel = NewLocalLabel("arr-search-loop");
            string nextLabel = NewLocalLabel("arr-search-next");
            string foundLabel = NewLocalLabel("arr-search-found");
            string notFoundLabel = NewLocalLabel("arr-search-notfound");
            string doneLabel = NewLocalLabel("arr-search-done");
            string idxNonNegLabel = NewLocalLabel("arr-search-from-nonneg");
            string idxStoreLabel = NewLocalLabel("arr-search-from-store");

            LoadIntOperand(needle, Rax, op);
            EmitMovMemFromReg(ArrTmpSlot, Rax);          // needle value
            EmitXor32(Rax);
            EmitMovMemFromReg(ArrIdxSlot, Rax);          // start = 0
            if (instruction.Arguments.Count > 1)
            {
                EmitLoadNumberAsInt64(instruction.Arguments[1].Operand, op);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0xD, idxNonNegLabel);       // jge nonNeg
                EmitMovRegFromMem(Rcx, ArrLenSlot);
                EmitRegReg(0x01, Rax, Rcx);              // len + raw
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0xD, idxStoreLabel);        // jge store
                EmitXor32(Rax);
                EmitJmp(idxStoreLabel);
                MarkLocalLabel(idxNonNegLabel);
                EmitMovRegFromMem(Rcx, ArrLenSlot);
                EmitRegReg(0x39, Rax, Rcx);              // cmp raw, len
                EmitJccLocal(0x6, idxStoreLabel);        // jbe store
                EmitRegReg(0x89, Rax, Rcx);              // mov rax, rcx (len)
                MarkLocalLabel(idxStoreLabel);
                EmitMovMemFromReg(ArrIdxSlot, Rax);
            }

            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, ArrIdxSlot);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, notFoundLabel);            // jae notFound
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
            EmitMovMemFromReg(ArrElemSlot, Rax);
            if (needleIsString)
            {
                // Pointer equality first, then shape-guarded content equality.
                EmitMovRegFromMem(Rcx, ArrTmpSlot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x4, foundLabel);           // je found (same object)
                EmitRegReg(0x89, Rcx, Rax);
                Emit(0x48, 0x83, 0xE1, 0x07);            // and rcx, 7
                EmitRegReg(0x85, Rcx, Rcx);
                EmitJccLocal(0x5, nextLabel);            // jne next (unaligned)
                EmitMovRegImm64(Rcx, 0x10000);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x2, nextLabel);            // jb next (too small for a string)
                EmitMovRegFromMem(Rsi, ArrTmpSlot);
                EmitMovRegFromMemDisp(Rsi, Rsi, 0);      // needle char length
                EmitMovRegFromMemDisp(Rcx, Rax, 0);      // elem char length
                EmitRegReg(0x39, Rcx, Rsi);
                EmitJccLocal(0x5, nextLabel);            // jne next (lengths differ)
                EmitMovRegFromMemDisp(Rdx, Rax, 8);      // elem byte length
                EmitRegReg(0x01, Rcx, Rcx);              // bytes = chars*2
                EmitRegReg(0x39, Rdx, Rcx);
                EmitJccLocal(0x5, nextLabel);            // jne next (not string-shaped)
                EmitMovRegFromMem(Rsi, ArrElemSlot);
                Emit(0x48, 0x83, 0xC6, 0x10);            // add rsi, 16
                EmitMovRegFromMem(Rdi, ArrTmpSlot);
                Emit(0x48, 0x83, 0xC7, 0x10);            // add rdi, 16
                Emit(0xF3, 0xA6);                        // repe cmpsb
                EmitJccLocal(0x4, foundLabel);           // je found
                EmitJmp(nextLabel);
            }
            else
            {
                EmitMovRegFromMem(Rcx, ArrTmpSlot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x4, foundLabel);           // je found
            }
            MarkLocalLabel(nextLabel);
            EmitIncSlot("$arrIdx");
            EmitJmp(loopLabel);
            MarkLocalLabel(foundLabel);
            if (resultOffset >= 0)
            {
                if (indexOfMode) EmitMovRegFromMem(Rax, ArrIdxSlot);
                else EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(resultOffset, Rax);
            }
            EmitJmp(doneLabel);
            MarkLocalLabel(notFoundLabel);
            if (resultOffset >= 0)
            {
                if (indexOfMode) EmitMovRegImm64(Rax, -1);
                else EmitXor32(Rax);
                EmitMovMemFromReg(resultOffset, Rax);
            }
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Invoke an array callback with (elem, idx, arr) or, for reduce,
        /// (acc, elem, idx, arr); the result lands in $arrRes (rax bits, or xmm0
        /// bits for float-returning direct callees).</summary>
        private void EmitInvokeArrayCallback(IrOperand cb, bool reduceMode, string op)
        {
            IrFunction? directFn = null;
            string? directName = null;
            if (cb is { Kind: IrOperandKind.FunctionReference, Name: { } n }
                && functionsByName.TryGetValue(n, out var fn))
            {
                directName = n;
                directFn = fn;
            }
            int envOff = _slotOffsets.GetValueOrDefault("$envSelf", -1);

            if (directName is null)
            {
                // Resolve indirect callee first (uses rcx/rdx scratch): closures
                // {code@16, env@24} unwrap; raw code pointers keep caller env.
                string legacyLabel = NewLocalLabel("arr-cb-legacy");
                string storeLabel = NewLocalLabel("arr-cb-store");
                string trapLabel = NewLocalLabel("arr-cb-trap");
                LoadIntOperand(cb, Rax, op);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, trapLabel);            // je trap (null callback)
                EmitMovRegFromMemDisp(Rcx, Rax, 0);
                EmitMovRegImm64(Rdx, 2);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, legacyLabel);          // jne legacy
                EmitMovRegFromMemDisp(Rcx, Rax, 8);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, legacyLabel);          // jne legacy
                EmitMovRegFromMemDisp(R10, Rax, 24);     // closure env
                EmitMovRegFromMemDisp(Rax, Rax, 16);     // closure code
                EmitJmp(storeLabel);
                MarkLocalLabel(legacyLabel);
                if (envOff >= 0) EmitMovRegFromMem(R10, envOff);
                EmitJmp(storeLabel);
                MarkLocalLabel(trapLabel);
                Emit(0x0F, 0x0B);                        // ud2: null callback
                MarkLocalLabel(storeLabel);
                EmitMovMemFromReg(ArrTmpSlot, Rax);      // park code pointer
            }

            int[] valueSlots = reduceMode
                ? [ArrAccSlot, ArrElemSlot, ArrIdxSlot, ArrObjSlot]
                : [ArrElemSlot, ArrIdxSlot, ArrObjSlot];
            bool[] bitsValue = reduceMode
                ? [true, true, false, false]
                : [true, false, false];
            int[] intRegs = [Rcx, Rdx, R8, R9];
            int intClass = 0, floatClass = 0;
            for (int i = 0; i < valueSlots.Length; i++)
            {
                bool paramFloat = directFn is not null && i < directFn.Parameters.Count
                    && TypeOfRuntime(directFn.Parameters[i].Type) == NumType.Float;
                if (paramFloat && bitsValue[i])
                {
                    EmitMovsdXmmFromMem(floatClass, valueSlots[i]);
                    floatClass++;
                }
                else if (paramFloat)
                {
                    EmitMovRegFromMem(Rax, valueSlots[i]);
                    Emit(0xF2, Rex(w: true), 0x0F, 0x2A, ModRm(3, floatClass, Rax)); // cvtsi2sd xmmN, rax
                    floatClass++;
                }
                else
                {
                    EmitMovRegFromMem(intRegs[intClass], valueSlots[i]);
                    intClass++;
                }
            }

            if (directName is not null)
            {
                if (envOff >= 0) EmitMovRegFromMem(R10, envOff);
                EmitSubRsp(32);
                Emit(0xE8);
                _callFixups.Add((_code.Count, directName));
                EmitInt32(0);
                EmitAddRsp(32);
                if (TypeOfRuntime(directFn!.ReturnType) == NumType.Float)
                    EmitMovsdMemFromXmm(ArrResSlot, 0);
                else
                    EmitMovMemFromReg(ArrResSlot, Rax);
            }
            else
            {
                EmitMovRegFromMem(Rax, ArrTmpSlot);
                EmitSubRsp(32);
                Emit(0xFF, 0xD0);                        // call rax
                EmitAddRsp(32);
                EmitMovMemFromReg(ArrResSlot, Rax);
            }
        }

        private void EmitArrayCallbackMethod(IrInstruction instruction, int resultOffset)
        {
            string method = instruction.MethodName!;
            string op = OperationName(instruction);
            if (instruction.Arguments.Count < 1)
                throw Unsupported($"Array method '{method}' requires a callback", instruction);
            IrOperand cb = instruction.Arguments[0].Operand;
            bool needResultArray = method is "map" or "filter";
            string loopLabel = NewLocalLabel($"arr-{method}-loop");
            string nextLabel = NewLocalLabel($"arr-{method}-next");
            string doneLabel = NewLocalLabel($"arr-{method}-done");

            EmitXor32(Rax);
            EmitMovMemFromReg(ArrIdxSlot, Rax);
            if (needResultArray)
            {
                EmitMovRegFromMem(Rax, ArrLenSlot);
                EmitMovMemFromReg(ArrTmp2Slot, Rax);
                EmitAllocArrayWithCapacity(ArrTmp2Slot);
                EmitMovMemFromReg(ArrNewSlot, Rax);
                if (resultOffset >= 0) EmitMovMemFromReg(resultOffset, Rax);
                if (method == "map")
                {
                    EmitMovRegFromMem(Rcx, ArrLenSlot);
                    EmitMovMemDispFromReg(0, Rax, Rcx);  // map result length = source length
                }
            }
            if (method == "filter")
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(ArrAccSlot, Rax);      // result length counter
            }
            if (resultOffset >= 0 && method == "find")
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(resultOffset, Rax);    // default undefined (0)
            }
            if (resultOffset >= 0 && method == "some")
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(resultOffset, Rax);    // default false
            }
            if (resultOffset >= 0 && method == "every")
            {
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(resultOffset, Rax);    // default true
            }

            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, ArrIdxSlot);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                // jae done
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
            EmitMovMemFromReg(ArrElemSlot, Rax);
            EmitInvokeArrayCallback(cb, reduceMode: false, op);
            switch (method)
            {
                case "map":
                    EmitMovRegFromMem(Rax, ArrNewSlot);
                    EmitMovRegFromMem(Rcx, ArrIdxSlot);
                    EmitMovRegFromMem(Rdx, ArrResSlot);
                    EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
                    break;
                case "filter":
                {
                    string skipLabel = NewLocalLabel("arr-filter-skip");
                    EmitMovRegFromMem(Rax, ArrResSlot);
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, skipLabel);        // je skip (falsy)
                    EmitMovRegFromMem(Rax, ArrNewSlot);
                    EmitMovRegFromMem(Rcx, ArrAccSlot);
                    EmitMovRegFromMem(Rdx, ArrElemSlot);
                    EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
                    EmitIncSlot("$arrAcc");
                    MarkLocalLabel(skipLabel);
                    break;
                }
                case "find":
                    EmitMovRegFromMem(Rax, ArrResSlot);
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, nextLabel);        // je next (falsy)
                    if (resultOffset >= 0)
                    {
                        EmitMovRegFromMem(Rax, ArrElemSlot);
                        EmitMovMemFromReg(resultOffset, Rax);
                    }
                    EmitJmp(doneLabel);
                    break;
                case "some":
                    EmitMovRegFromMem(Rax, ArrResSlot);
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, nextLabel);        // je next (falsy)
                    if (resultOffset >= 0)
                    {
                        EmitMovRegImm64(Rax, 1);
                        EmitMovMemFromReg(resultOffset, Rax);
                    }
                    EmitJmp(doneLabel);
                    break;
                case "every":
                    EmitMovRegFromMem(Rax, ArrResSlot);
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x5, nextLabel);        // jne next (truthy)
                    if (resultOffset >= 0)
                    {
                        EmitXor32(Rax);
                        EmitMovMemFromReg(resultOffset, Rax);
                    }
                    EmitJmp(doneLabel);
                    break;
                case "forEach":
                    break;
            }
            MarkLocalLabel(nextLabel);
            EmitIncSlot("$arrIdx");
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
            if (method == "filter")
            {
                EmitMovRegFromMem(Rax, ArrNewSlot);
                EmitMovRegFromMem(Rcx, ArrAccSlot);
                EmitMovMemDispFromReg(0, Rax, Rcx);      // filtered length
            }
            if (method == "forEach" && resultOffset >= 0)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(resultOffset, Rax);    // undefined (0)
            }
        }

        private void EmitArrayReduce(IrInstruction instruction, int resultOffset)
        {
            string op = OperationName(instruction);
            if (instruction.Arguments.Count < 1)
                throw Unsupported("Array method 'reduce' requires a callback", instruction);
            IrOperand cb = instruction.Arguments[0].Operand;
            bool hasInit = instruction.Arguments.Count > 1;
            string loopLabel = NewLocalLabel("arr-reduce-loop");
            string setupDoneLabel = NewLocalLabel("arr-reduce-setup-done");
            string emptyAccLabel = NewLocalLabel("arr-reduce-emptyacc");
            string doneLabel = NewLocalLabel("arr-reduce-done");

            if (hasInit)
            {
                IrOperand init = instruction.Arguments[1].Operand;
                if (IsFloatOperand(init))
                {
                    LoadFloatOperand(init, 0, op);
                    EmitMovsdMemFromXmm(ArrAccSlot, 0);
                }
                else
                {
                    LoadIntOperand(init, Rax, op);
                    EmitMovMemFromReg(ArrAccSlot, Rax);
                }
                EmitXor32(Rax);
                EmitMovMemFromReg(ArrIdxSlot, Rax);
            }
            else
            {
                // No initial value: first element seeds the accumulator.
                EmitMovRegFromMem(Rcx, ArrLenSlot);
                EmitRegReg(0x85, Rcx, Rcx);
                EmitJccLocal(0x4, emptyAccLabel);        // je empty (len 0)
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMemDisp(Rax, Rax, 16);     // first element
                EmitMovMemFromReg(ArrAccSlot, Rax);
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(ArrIdxSlot, Rax);
                EmitJmp(setupDoneLabel);
                MarkLocalLabel(emptyAccLabel);
                EmitXor32(Rax);
                EmitMovMemFromReg(ArrAccSlot, Rax);
                EmitMovMemFromReg(ArrIdxSlot, Rax);
                MarkLocalLabel(setupDoneLabel);
            }

            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, ArrIdxSlot);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                // jae done
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
            EmitMovMemFromReg(ArrElemSlot, Rax);
            EmitInvokeArrayCallback(cb, reduceMode: true, op);
            EmitMovRegFromMem(Rax, ArrResSlot);
            EmitMovMemFromReg(ArrAccSlot, Rax);
            EmitIncSlot("$arrIdx");
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
            if (resultOffset >= 0)
            {
                EmitMovRegFromMem(Rax, ArrAccSlot);
                EmitMovMemFromReg(resultOffset, Rax);
            }
        }

        /// <summary>For-of element load (TR-039): arrays yield the element at the
        /// index (0 when out of range); strings yield a fresh 1-char string
        /// (the interned empty string when out of range).</summary>
        private void EmitForOfElement(IrInstruction instruction, IrOperand iterable, int resultOffset)
        {
            if (instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand index = instruction.Arguments[0].Operand;
            string op = OperationName(instruction);
            string inRangeLabel = NewLocalLabel("elem-inrange");
            string doneLabel = NewLocalLabel("elem-done");
            LoadIntOperand(iterable, Rax, op);
            EmitMovMemFromReg(ArrObjSlot, Rax);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);          // length
            EmitMovMemFromReg(ArrLenSlot, Rcx);
            LoadIntOperand(index, Rax, op);
            EmitMovMemFromReg(ArrIdxSlot, Rax);
            EmitRegReg(0x39, Rax, Rcx);                  // cmp idx, len
            EmitJccLocal(0x2, inRangeLabel);             // jb inRange
            if (IsStringOperand(iterable)) EmitLeaString(Rax, internStringBlob(""));
            else EmitXor32(Rax);
            EmitMovMemFromReg(resultOffset, Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(inRangeLabel);
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            if (IsStringOperand(iterable))
            {
                EmitMovzxRegFromIndex(Rax, Rax, Rcx, 16);
                EmitMovMemFromReg(ArrResSlot, Rax);      // char code
                EmitAllocRaw(1, 2, 32);                  // 1-char string
                EmitMovRegFromMem(Rcx, ArrResSlot);
                EmitXor32(Rdx);
                EmitStoreCharWord(Rcx, Rax, Rdx);
            }
            else
            {
                EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
            }
            EmitMovMemFromReg(resultOffset, Rax);
            MarkLocalLabel(doneLabel);
        }

    }
}
