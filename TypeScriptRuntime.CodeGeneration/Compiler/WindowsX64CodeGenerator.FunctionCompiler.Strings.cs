// <summary>
// WindowsX64CodeGenerator.FunctionCompiler.Strings.cs — string intrinsics
//
// Part of the FunctionCompiler partial class: the shared string-method
// scratch-slot setup, search (indexOf/includes/startsWith/endsWith),
// slice/substring/charAt/charCodeAt, split, trim, case, replace, repeat,
// pad, and concat emitters.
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
        private int StrArgSlot => SlotOffset("$strArg");
        private int StrNumSlot => SlotOffset("$strNum");
        private int StrNum2Slot => SlotOffset("$strNum2");
        private int StrSearchLenSlot => SlotOffset("$strSearchLen");
        private int StrReplSlot => SlotOffset("$strRepl");

        // ---------- array library (TR-039) ----------
        /// <summary>Elements covered by an array's reserve-commit arena; beyond
        /// this, growth falls back to reallocating (pointer changes).</summary>
        private const int ArrayReserveElems = 65536;

        private int ArrObjSlot => SlotOffset("$arrObj");
        private int ArrIdxSlot => SlotOffset("$arrIdx");
        private int ArrAccSlot => SlotOffset("$arrAcc");
        private int ArrResSlot => SlotOffset("$arrRes");
        private int ArrElemSlot => SlotOffset("$arrElem");
        private int ArrTmpSlot => SlotOffset("$arrTmp");
        private int ArrTmp2Slot => SlotOffset("$arrTmp2");
        private int ArrNewSlot => SlotOffset("$arrNew");
        private int ArrLenSlot => SlotOffset("$arrLen");
        private int ArrGrowCapSlot => SlotOffset("$arrGrowCap");
        private int ArrGrowLenSlot => SlotOffset("$arrGrowLen");

        private void EmitLoadNumberAsInt64(IrOperand operand, string operation)
        {
            if (IsFloatOperand(operand))
            {
                LoadFloatOperand(operand, 0, operation);
                Emit(0xF2, 0x48, 0x0F, 0x2C, ModRm(3, 0, Rax)); // cvttsd2si rax, xmm0
            }
            else
            {
                LoadIntOperand(operand, Rax, operation);
            }
        }

        private void EmitStoreCharWord(int srcReg, int baseReg, int indexReg)
        {
            Emit(0x66, Rex(w: false, r: srcReg >= 8, x: indexReg >= 8, b: baseReg >= 8), 0x89, ModRm(2, srcReg, 4),
                (byte)((1 << 6) | ((indexReg & 7) << 3) | (baseReg & 7)));
            EmitInt32(16);
        }

        private void EmitStringSetup(IrOperand obj, string operation)
        {
            LoadIntOperand(obj, Rax, operation);
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rcx);
        }

        private void EmitAdvancePathDst()
        {
            EmitMovRegFromMem(Rax, SlotOffset("$pathDst"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathEff"));
            EmitRegReg(0x01, Rcx, Rcx);
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$pathDst"), Rax);
        }

        private void EmitArgNumberToSlot(IrInstruction instruction, int argIndex, int destSlot)
        {
            if (instruction.Arguments.Count > argIndex)
                EmitLoadNumberAsInt64(instruction.Arguments[argIndex].Operand, OperationName(instruction));
            else
                EmitXor32(Rax);
            EmitMovMemFromReg(destSlot, Rax);
        }

        /// <summary>Normalize a slice bound from rawSlot into destSlot (slice wraps
        /// negatives from the end; substring clamps negatives to 0).</summary>
        private void EmitNormalizeBound(int rawSlot, int destSlot, bool substringMode)
        {
            string posLabel = NewLocalLabel("str-bound-pos");
            string storeLabel = NewLocalLabel("str-bound-store");
            EmitMovRegFromMem(Rax, rawSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, posLabel);             // jge pos
            if (substringMode)
            {
                EmitXor32(Rax);
                EmitJmp(storeLabel);
            }
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x01, Rax, Rcx);              // rax = len + raw
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, storeLabel);           // jge store
            EmitXor32(Rax);
            EmitJmp(storeLabel);
            MarkLocalLabel(posLabel);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x39, Rax, Rcx);              // cmp rax, rcx
            EmitJccLocal(0x6, storeLabel);           // jbe store (<= len)
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            MarkLocalLabel(storeLabel);
            EmitMovMemFromReg(destSlot, Rax);
        }

        /// <summary>Search $strArg in $pathSeg starting at $strNum; result position
        /// (or -1) lands in $strNum2. Inner index uses $strJ so callers' chunk
        /// state ($pathStart) survives the search.</summary>
        private void EmitStringIndexOfSearch()
        {
            string loopPos = NewLocalLabel("str-search-pos");
            string innerLoop = NewLocalLabel("str-search-inner");
            string nextPos = NewLocalLabel("str-search-next");
            string found = NewLocalLabel("str-search-found");
            string notFound = NewLocalLabel("str-search-notfound");
            string done = NewLocalLabel("str-search-done");
            string fromOk = NewLocalLabel("str-search-from-ok");
            int segSlot = SlotOffset("$pathSeg");
            int lenSlot = SlotOffset("$pathSegLen");
            int jSlot = SlotOffset("$strJ");

            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(StrSearchLenSlot, Rcx);
            // clamp from to >= 0
            EmitMovRegFromMem(Rax, StrNumSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, fromOk);                 // jge fromOk
            EmitXor32(Rax);
            EmitMovMemFromReg(StrNumSlot, Rax);
            MarkLocalLabel(fromOk);

            MarkLocalLabel(loopPos);
            EmitMovRegFromMem(Rax, StrNumSlot);        // pos
            EmitMovMemFromReg(SlotOffset("$pathIdx"), Rax);
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitMovRegFromMem(Rdx, StrSearchLenSlot);
            EmitRegReg(0x29, Rcx, Rdx);                // maxPos = len - searchLen
            EmitRegReg(0x39, Rax, Rcx);                // cmp pos, maxPos
            EmitJccLocal(0xF, notFound);               // jg notFound (signed: maxPos<0 when search longer than receiver)
            EmitXor32(Rax);
            EmitMovMemFromReg(jSlot, Rax);             // j = 0
            MarkLocalLabel(innerLoop);
            EmitMovRegFromMem(Rax, jSlot);
            EmitMovRegFromMem(Rcx, StrSearchLenSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, found);                  // jae found (j == searchLen)
            EmitMovRegFromMem(Rax, segSlot);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathIdx"));
            EmitMovRegFromMem(Rdx, jSlot);
            EmitRegReg(0x01, Rcx, Rdx);                // rcx = pos + j
            EmitLoadCharWord(Rdx, Rax, Rcx);           // dx = seg[pos+j]
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMem(Rcx, jSlot);
            EmitLoadCharWord(R8, Rax, Rcx);            // r8w = search[j]
            Emit(0x66, Rex(w: false, b: true), 0x39, ModRm(3, Rdx, R8)); // cmp dx, r8w
            EmitJccLocal(0x5, nextPos);                // jne nextPos
            EmitIncSlot("$strJ");
            EmitJmp(innerLoop);
            MarkLocalLabel(nextPos);
            EmitIncSlot("$pathIdx");
            EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
            EmitMovMemFromReg(StrNumSlot, Rax);
            EmitJmp(loopPos);
            MarkLocalLabel(found);
            EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
            EmitMovMemFromReg(StrNum2Slot, Rax);
            EmitJmp(done);
            MarkLocalLabel(notFound);
            EmitMovRegImm64(Rax, -1);
            EmitMovMemFromReg(StrNum2Slot, Rax);
            MarkLocalLabel(done);
        }

        /// <summary>Emit trim-char tests on remapped dx: jumps to yesLabel when dx
        /// is a trim character, falls through otherwise.</summary>
        private void EmitJumpIfTrimChar(string yesLabel)
        {
            foreach (int code in new[] { 0x20, 0x09, 0x0A, 0x0B, 0x0C, 0x0D })
            {
                Emit(0x66, 0x83, 0xFA, (byte)code);      // cmp dx, imm8
                EmitJccLocal(0x4, yesLabel);             // je yes
            }
            Emit(0x66, 0x81, 0xFA, 0xA0, 0x00);          // cmp dx, 0x00A0
            EmitJccLocal(0x4, yesLabel);
            Emit(0x66, 0x81, 0xFA, 0xFF, 0xFE);          // cmp dx, 0xFEFF
            EmitJccLocal(0x4, yesLabel);
        }

        private void EmitStringMethodCall(IrInstruction instruction, string method)
        {
            IrOperand obj = instruction.Left!.Value;
            switch (method)
            {
                case "slice": EmitStrSlice(instruction, obj, substringMode: false); break;
                case "substring": EmitStrSlice(instruction, obj, substringMode: true); break;
                case "charAt": EmitStrCharAt(instruction, obj, atMode: false); break;
                case "at": EmitStrCharAt(instruction, obj, atMode: true); break;
                case "charCodeAt": EmitStrCharCodeAt(instruction, obj); break;
                case "indexOf": EmitStrSearch(instruction, obj, kind: "indexOf"); break;
                case "includes": EmitStrSearch(instruction, obj, kind: "includes"); break;
                case "startsWith": EmitStrSearch(instruction, obj, kind: "startsWith"); break;
                case "endsWith": EmitStrSearch(instruction, obj, kind: "endsWith"); break;
                case "split": EmitStrSplit(instruction, obj); break;
                case "trim": EmitStrTrim(instruction, obj, trimStart: true, trimEnd: true); break;
                case "trimStart": EmitStrTrim(instruction, obj, trimStart: true, trimEnd: false); break;
                case "trimEnd": EmitStrTrim(instruction, obj, trimStart: false, trimEnd: true); break;
                case "toUpperCase": EmitStrCase(instruction, obj, upper: true); break;
                case "toLowerCase": EmitStrCase(instruction, obj, upper: false); break;
                case "replace": EmitStrReplace(instruction, obj, all: false); break;
                case "replaceAll": EmitStrReplace(instruction, obj, all: true); break;
                case "repeat": EmitStrRepeat(instruction, obj); break;
                case "padStart": EmitStrPad(instruction, obj, padStart: true); break;
                case "padEnd": EmitStrPad(instruction, obj, padStart: false); break;
                case "concat": EmitStrConcat(instruction, obj); break;
                default: throw Unsupported($"string method '{method}'", instruction);
            }
        }

        private void EmitStrSlice(IrInstruction instruction, IrOperand obj, bool substringMode)
        {
            EmitStringSetup(obj, OperationName(instruction));
            EmitArgNumberToSlot(instruction, 0, StrNumSlot);
            EmitNormalizeBound(StrNumSlot, SlotOffset("$pathStart"), substringMode);
            if (instruction.Arguments.Count > 1)
                EmitArgNumberToSlot(instruction, 1, StrNum2Slot);
            else
            {
                EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
                EmitMovMemFromReg(StrNum2Slot, Rax);
            }
            EmitNormalizeBound(StrNum2Slot, SlotOffset("$pathEnd"), substringMode);
            if (substringMode)
            {
                string noSwap = NewLocalLabel("str-substring-noswap");
                EmitMovRegFromMem(Rax, SlotOffset("$pathStart"));
                EmitMovRegFromMem(Rcx, SlotOffset("$pathEnd"));
                EmitRegReg(0x39, Rax, Rcx);              // cmp start, end
                EmitJccLocal(0x6, noSwap);               // jbe noswap
                EmitMovMemFromReg(StrArgSlot, Rax);      // tmp = start
                EmitMovRegFromMem(Rax, SlotOffset("$pathEnd"));
                EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
                EmitMovRegFromMem(Rax, StrArgSlot);
                EmitMovMemFromReg(SlotOffset("$pathEnd"), Rax);
                MarkLocalLabel(noSwap);
            }
            EmitMovRegFromMem(Rax, SlotOffset("$pathEnd"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathStart"));
            EmitRegReg(0x29, Rax, Rcx);                  // eff = end - start
            string effOk = NewLocalLabel("str-slice-eff-ok");
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, effOk);                    // jge effOk
            EmitXor32(Rax);
            MarkLocalLabel(effOk);
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitAllocPathResult(instruction);
            EmitCopyPathSlice();
        }

        private void EmitStrCharAt(IrInstruction instruction, IrOperand obj, bool atMode)
        {
            EmitStringSetup(obj, OperationName(instruction));
            EmitArgNumberToSlot(instruction, 0, StrNumSlot);
            string doneLabel = NewLocalLabel("str-charat-done");
            string inRangeLabel = NewLocalLabel("str-charat-inrange");
            string oobLabel = NewLocalLabel("str-charat-oob");
            if (atMode)
            {
                string nonNeg = NewLocalLabel("str-at-nonneg");
                EmitMovRegFromMem(Rax, StrNumSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0xD, nonNeg);               // jge nonNeg
                EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
                EmitRegReg(0x01, Rax, Rcx);              // idx += len
                EmitMovMemFromReg(StrNumSlot, Rax);
                MarkLocalLabel(nonNeg);
            }
            EmitMovRegFromMem(Rax, StrNumSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xC, oobLabel);                 // jl oob
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, oobLabel);                 // jae oob
            EmitJmp(inRangeLabel);
            MarkLocalLabel(oobLabel);
            if (atMode)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset(instruction.Result!), Rax); // undefined
            }
            else
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
                EmitAllocPathResult(instruction);
            }
            EmitJmp(doneLabel);
            MarkLocalLabel(inRangeLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitAllocPathResult(instruction);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rcx, StrNumSlot);
            EmitLoadCharWord(Rdx, Rax, Rcx);
            EmitMovRegFromMem(Rax, SlotOffset("$pathBase"));
            Emit(0x66, Rex(w: false), 0x89, ModRm(2, Rdx, Rax));
            EmitInt32(16);                               // mov [rax+16], dx
            MarkLocalLabel(doneLabel);
        }

        private void EmitStrCharCodeAt(IrInstruction instruction, IrOperand obj)
        {
            EmitStringSetup(obj, OperationName(instruction));
            EmitArgNumberToSlot(instruction, 0, StrNumSlot);
            string oobLabel = NewLocalLabel("str-cc-oob");
            string doneLabel = NewLocalLabel("str-cc-done");
            EmitMovRegFromMem(Rax, StrNumSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xC, oobLabel);                 // jl oob
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, oobLabel);                 // jae oob
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rcx, StrNumSlot);
            EmitLoadCharWord(Rax, Rax, Rcx);             // zero-extended code unit
            EmitMovMemFromReg(SlotOffset(instruction.Result!), Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(oobLabel);
            EmitMovRegImm64(Rax, unchecked((long)0x7FF8000000000000)); // NaN
            EmitMovMemFromReg(SlotOffset(instruction.Result!), Rax);
            MarkLocalLabel(doneLabel);
        }

        private void EmitStrSearch(IrInstruction instruction, IrOperand obj, string kind)
        {
            EmitStringSetup(obj, OperationName(instruction));
            int resultSlot = SlotOffset(instruction.Result!);
            if (instruction.Arguments.Count == 0)
                throw Unsupported($"string method '{kind}' requires a search argument", instruction);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            string yesLabel = NewLocalLabel("str-search-yes");
            string doneLabel = NewLocalLabel("str-search-kind-done");
            if (kind == "endsWith")
            {
                // from = (arg1 ?? len) - searchLen, clamped at 0, saved in $strBits.
                EmitArgNumberToSlot(instruction, 1, StrNumSlot);
                if (instruction.Arguments.Count < 2)
                {
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
                    EmitMovMemFromReg(StrNumSlot, Rax);
                }
                EmitMovRegFromMem(Rax, StrArgSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 0);
                EmitMovRegFromMem(Rax, StrNumSlot);
                EmitRegReg(0x29, Rax, Rcx);              // from = endPos - searchLen
                EmitMovMemFromReg(StrNumSlot, Rax);
                EmitRegReg(0x85, Rax, Rax);
                string clampOk = NewLocalLabel("str-endswith-from-ok");
                EmitJccLocal(0xD, clampOk);              // jge clampOk
                EmitXor32(Rax);
                EmitMovMemFromReg(StrNumSlot, Rax);
                MarkLocalLabel(clampOk);
            }
            else
            {
                EmitArgNumberToSlot(instruction, 1, StrNumSlot);
            }
            // Save the from position (search mutates $strNum).
            EmitMovRegFromMem(Rax, StrNumSlot);
            EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
            EmitStringIndexOfSearch();
            EmitMovRegFromMem(Rax, StrNum2Slot);
            if (kind == "indexOf")
            {
                EmitMovMemFromReg(resultSlot, Rax);
                return;
            }
            if (kind == "includes")
            {
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0xD, yesLabel);             // jge yes
                EmitXor32(Rax);
                EmitMovMemFromReg(resultSlot, Rax);
                EmitJmp(doneLabel);
                MarkLocalLabel(yesLabel);
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(resultSlot, Rax);
                MarkLocalLabel(doneLabel);
                return;
            }
            // startsWith / endsWith: found position must equal the saved from.
            EmitMovRegFromMem(Rcx, SlotOffset("$strBits"));
            EmitRegReg(0x39, Rax, Rcx);                  // cmp found, from
            EmitJccLocal(0x4, yesLabel);                 // je yes
            EmitXor32(Rax);
            EmitMovMemFromReg(resultSlot, Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(yesLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(resultSlot, Rax);
            MarkLocalLabel(doneLabel);
        }

        private void EmitStrSplit(IrInstruction instruction, IrOperand obj)
        {
            EmitStringSetup(obj, OperationName(instruction));
            if (instruction.Arguments.Count == 0)
                throw Unsupported("string method 'split' requires a separator argument", instruction);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(StrSearchLenSlot, Rcx);
            // Limit into $strBits (absent -> INT_MAX, explicit 0 -> 0 elements).
            if (instruction.Arguments.Count > 1)
            {
                EmitLoadNumberAsInt64(instruction.Arguments[1].Operand, OperationName(instruction));
                EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
            }
            else
            {
                EmitMovRegImm64(Rax, int.MaxValue);
                EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
            }
            EmitStrSplitCount(instruction);
            EmitStrSplitFill(instruction);
        }

        private void EmitStrSplitCount(IrInstruction instruction)
        {
            string doneLabel = NewLocalLabel("str-split-count-done");
            string loopLabel = NewLocalLabel("str-split-count-loop");
            string emptySepLabel = NewLocalLabel("str-split-count-empty");
            // limit == 0 -> empty array
            EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
            EmitRegReg(0x85, Rax, Rax);
            string nonzeroLabel = NewLocalLabel("str-split-count-nonzero-real");
            EmitJccLocal(0x5, nonzeroLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(nonzeroLabel);
            EmitMovRegFromMem(Rcx, StrSearchLenSlot);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, emptySepLabel);            // je emptySep
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathIdx"), Rax); // scan pos
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$pathTotal"));
            EmitMovRegFromMem(Rcx, SlotOffset("$strBits"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                // jae done (limit reached)
            EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
            EmitMovMemFromReg(StrNumSlot, Rax);
            EmitStringIndexOfSearch();
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xC, doneLabel);                // jl done (not found)
            EmitIncSlot("$pathTotal");
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitMovRegFromMem(Rcx, StrSearchLenSlot);
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$pathIdx"), Rax);
            EmitJmp(loopLabel);
            MarkLocalLabel(emptySepLabel);
            // count = min(len, limit)
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$strBits"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x6, doneLabel);                // jbe done
            EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            MarkLocalLabel(doneLabel);
        }

        private void EmitStrSplitFill(IrInstruction instruction)
        {
            string doneLabel = NewLocalLabel("str-split-fill-done");
            string loopLabel = NewLocalLabel("str-split-fill-loop");
            string emptySepLabel = NewLocalLabel("str-split-fill-empty");
            string tailLabel = NewLocalLabel("str-split-fill-tail");
            int resultsSlot = SlotOffset("$allResults");
            EmitMovRegFromMem(Rdx, SlotOffset("$pathTotal"));
            EmitRegReg(0x01, Rdx, Rdx);
            EmitRegReg(0x01, Rdx, Rdx);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x81, 0xC2); EmitInt32(144);  // +16 header + 16 spare slots
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(resultsSlot, Rax);
            if (instruction.Result is not null)
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathTotal"));
            EmitMovMemDispFromReg(0, Rax, Rcx);      // header[0] = count
            Emit(0x48, 0x83, 0xC1, 0x10);            // rcx = count+16 (capacity)
            EmitMovMemDispFromReg(8, Rax, Rcx);      // header[8] = capacity (array marker)
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$allIndex"), Rax); // elemIdx = 0
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax); // segStart = 0
            EmitMovRegFromMem(Rcx, StrSearchLenSlot);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, emptySepLabel);            // je emptySep
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$allIndex"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathTotal"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                // jae done
            EmitMovRegFromMem(Rax, SlotOffset("$pathStart"));
            EmitMovMemFromReg(StrNumSlot, Rax);
            EmitStringIndexOfSearch();
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xC, tailLabel);                // jl tail
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathStart"));
            EmitRegReg(0x29, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
            EmitStrAllocElementAndStore();
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitMovRegFromMem(Rcx, StrSearchLenSlot);
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
            EmitIncSlot("$allIndex");
            EmitJmp(loopLabel);
            MarkLocalLabel(tailLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$allIndex"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathTotal"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                // jae done
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathStart"));
            EmitRegReg(0x29, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
            EmitStrAllocElementAndStore();
            EmitJmp(doneLabel);
            MarkLocalLabel(emptySepLabel);
            string charLoop = NewLocalLabel("str-split-char-loop");
            MarkLocalLabel(charLoop);
            EmitMovRegFromMem(Rax, SlotOffset("$allIndex"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathTotal"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                // jae done
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$allIndex"));
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
            EmitStrAllocElementAndStore();
            EmitIncSlot("$allIndex");
            EmitJmp(charLoop);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Allocate a string element from $pathSeg[$pathStart..+$pathEff)
        /// and store it into results[$allIndex].</summary>
        private void EmitStrAllocElementAndStore()
        {
            EmitMovRegFromMem(Rdx, SlotOffset("$pathEff"));
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$allElem"), Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathEff"));
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);
            EmitMovRegFromMem(Rax, SlotOffset("$allElem"));
            Emit(0x48, 0x83, 0xC0, 0x10);
            EmitMovMemFromReg(SlotOffset("$pathDst"), Rax);
            EmitCopyPathSlice();
            EmitMovRegFromMem(Rax, SlotOffset("$allResults"));
            EmitMovRegFromMem(Rcx, SlotOffset("$allIndex"));
            EmitMovRegFromMem(Rdx, SlotOffset("$allElem"));
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
        }

        private void EmitStrTrim(IrInstruction instruction, IrOperand obj, bool trimStart, bool trimEnd)
        {
            EmitStringSetup(obj, OperationName(instruction));
            int startSlot = SlotOffset("$pathStart");
            int endSlot = SlotOffset("$pathEnd");
            EmitXor32(Rax);
            EmitMovMemFromReg(startSlot, Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovMemFromReg(endSlot, Rax);
            if (trimStart)
            {
                string loop = NewLocalLabel("str-trim-start-loop");
                string advance = NewLocalLabel("str-trim-start-advance");
                string done = NewLocalLabel("str-trim-start-done");
                MarkLocalLabel(loop);
                EmitMovRegFromMem(Rax, startSlot);
                EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, done);                 // jae done
                EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                EmitMovRegFromMem(Rcx, startSlot);
                EmitLoadCharWord(Rdx, Rax, Rcx);
                EmitJumpIfTrimChar(advance);
                EmitJmp(done);
                MarkLocalLabel(advance);
                EmitIncSlot("$pathStart");
                EmitJmp(loop);
                MarkLocalLabel(done);
            }
            if (trimEnd)
            {
                string loop = NewLocalLabel("str-trim-end-loop");
                string advance = NewLocalLabel("str-trim-end-advance");
                string done = NewLocalLabel("str-trim-end-done");
                MarkLocalLabel(loop);
                EmitMovRegFromMem(Rax, endSlot);
                EmitMovRegFromMem(Rcx, startSlot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x6, done);                 // jbe done (end <= start)
                EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                EmitMovRegFromMem(Rcx, endSlot);
                Emit(0x48, 0xFF, 0xC9);                  // dec rcx (end-1)
                EmitLoadCharWord(Rdx, Rax, Rcx);
                EmitJumpIfTrimChar(advance);
                EmitJmp(done);
                MarkLocalLabel(advance);
                EmitDecSlot("$pathEnd");
                EmitJmp(loop);
                MarkLocalLabel(done);
            }
            EmitMovRegFromMem(Rax, endSlot);
            EmitMovRegFromMem(Rcx, startSlot);
            EmitRegReg(0x29, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitAllocPathResult(instruction);
            EmitCopyPathSlice();
        }

        private void EmitStrCase(IrInstruction instruction, IrOperand obj, bool upper)
        {
            EmitStringSetup(obj, OperationName(instruction));
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitAllocPathResult(instruction);
            string loop = NewLocalLabel("str-case-loop");
            string done = NewLocalLabel("str-case-done");
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathIdx"), Rax);
            MarkLocalLabel(loop);
            EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, done);                     // jae done
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathIdx"));
            EmitLoadCharWord(Rdx, Rax, Rcx);
            string noConv = NewLocalLabel("str-case-noconv");
            if (upper)
            {
                Emit(0x66, 0x83, 0xFA, (byte)'a');       // cmp dx, 'a'
                EmitJccLocal(0x2, noConv);               // jb noconv
                Emit(0x66, 0x83, 0xFA, (byte)'z');       // cmp dx, 'z'
                EmitJccLocal(0x7, noConv);               // ja noconv
                Emit(0x66, 0x83, 0xEA, 32);              // sub dx, 32
            }
            else
            {
                Emit(0x66, 0x83, 0xFA, (byte)'A');       // cmp dx, 'A'
                EmitJccLocal(0x2, noConv);               // jb noconv
                Emit(0x66, 0x83, 0xFA, (byte)'Z');       // cmp dx, 'Z'
                EmitJccLocal(0x7, noConv);               // ja noconv
                Emit(0x66, 0x83, 0xC2, 32);              // add dx, 32
            }
            MarkLocalLabel(noConv);
            EmitMovRegFromMem(Rax, SlotOffset("$pathBase"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathIdx"));
            EmitStoreCharWord(Rdx, Rax, Rcx);
            EmitIncSlot("$pathIdx");
            EmitJmp(loop);
            MarkLocalLabel(done);
        }

        private void EmitStrReplace(IrInstruction instruction, IrOperand obj, bool all)
        {
            EmitStringSetup(obj, OperationName(instruction));
            if (instruction.Arguments.Count < 2)
                throw Unsupported($"string method '{(all ? "replaceAll" : "replace")}' requires search and replacement arguments", instruction);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrReplSlot, Rax);
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(StrSearchLenSlot, Rcx);
            EmitMovRegFromMem(Rax, StrReplSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(SlotOffset("$strBits"), Rcx); // replLen
            if (!all)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(StrNumSlot, Rax);
                EmitStringIndexOfSearch();
                string foundLabel = NewLocalLabel("str-replace-found");
                string posReady = NewLocalLabel("str-replace-pos-ready");
                EmitMovRegFromMem(Rax, StrNum2Slot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0xD, foundLabel);           // jge found
                EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
                EmitMovMemFromReg(StrNum2Slot, Rax);     // pos = len (append nothing)
                EmitXor32(Rax);
                EmitMovMemFromReg(StrSearchLenSlot, Rax); // searchLen := 0 for total math
                EmitJmp(posReady);
                MarkLocalLabel(foundLabel);
                MarkLocalLabel(posReady);
                EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
                EmitMovRegFromMem(Rcx, StrSearchLenSlot);
                EmitRegReg(0x29, Rax, Rcx);
                EmitMovRegFromMem(Rcx, SlotOffset("$strBits"));
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
                EmitAllocPathResult(instruction);
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
                EmitMovRegFromMem(Rax, StrNum2Slot);
                EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
                EmitCopyPathSlice();
                EmitAdvancePathDst();
                EmitMovRegFromMem(Rax, StrReplSlot);
                EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
                EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
                EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
                EmitCopyPathSlice();
                EmitAdvancePathDst();
                LoadIntOperand(obj, Rax, OperationName(instruction));
                EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                EmitMovRegFromMem(Rax, StrNum2Slot);
                EmitMovRegFromMem(Rcx, StrSearchLenSlot);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
                EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
                EmitMovRegFromMem(Rcx, SlotOffset("$pathStart"));
                EmitRegReg(0x29, Rax, Rcx);
                EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
                EmitCopyPathSlice();
                return;
            }
            // replaceAll: empty-search insertion is handled by the generic loop
            // (search matches at the scan position every time, advancing by one
            // char per copy in the fill tail via searchLen==0 step below).
            string countDone = NewLocalLabel("str-replaceall-count-done");
            string countLoop = NewLocalLabel("str-replaceall-count-loop");
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$allIndex"), Rax); // count = 0
            EmitMovMemFromReg(StrNumSlot, Rax);              // scan pos = 0
            MarkLocalLabel(countLoop);
            EmitStringIndexOfSearch();
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xC, countDone);                // jl countDone
            EmitIncSlot("$allIndex");
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitMovRegFromMem(Rcx, StrSearchLenSlot);
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovMemFromReg(StrNumSlot, Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x6, countLoop);                // jbe countLoop (scan still in range)
            EmitJmp(countDone);
            MarkLocalLabel(countDone);
            // total = len + count * (replLen - searchLen)
            EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
            EmitMovRegFromMem(Rcx, StrSearchLenSlot);
            EmitRegReg(0x29, Rax, Rcx);
            EmitMovRegFromMem(Rdx, SlotOffset("$allIndex"));
            Emit(0x48, 0x0F, 0xAF, ModRm(3, Rax, Rdx));  // imul rax, rdx
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitAllocPathResult(instruction);
            string fillLoop = NewLocalLabel("str-replaceall-fill-loop");
            string tailLabel = NewLocalLabel("str-replaceall-tail");
            EmitXor32(Rax);
            EmitMovMemFromReg(StrNumSlot, Rax);          // scan pos = 0
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax); // chunk start = 0
            MarkLocalLabel(fillLoop);
            EmitStringIndexOfSearch();
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xC, tailLabel);                // jl tail
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathStart"));
            EmitRegReg(0x29, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
            EmitCopyPathSlice();
            EmitAdvancePathDst();
            EmitMovRegFromMem(Rax, StrReplSlot);
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
            EmitCopyPathSlice();
            EmitAdvancePathDst();
            LoadIntOperand(obj, Rax, OperationName(instruction));
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitMovRegFromMem(Rcx, StrSearchLenSlot);
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovMemFromReg(StrNumSlot, Rax);
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
            // Empty search: advance one extra character to guarantee progress.
            EmitMovRegFromMem(Rcx, StrSearchLenSlot);
            EmitRegReg(0x85, Rcx, Rcx);
            string stepOk = NewLocalLabel("str-replaceall-step-real");
            EmitJccLocal(0x5, stepOk);
            EmitIncSlot("$pathStart");
            EmitMovRegFromMem(Rax, SlotOffset("$pathStart"));
            EmitMovMemFromReg(StrNumSlot, Rax);
            MarkLocalLabel(stepOk);
            EmitJmp(fillLoop);
            MarkLocalLabel(tailLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathStart"));
            EmitRegReg(0x29, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
            EmitCopyPathSlice();
        }

        private void EmitStrRepeat(IrInstruction instruction, IrOperand obj)
        {
            EmitStringSetup(obj, OperationName(instruction));
            EmitArgNumberToSlot(instruction, 0, StrNumSlot);
            string trapLabel = NewLocalLabel("str-repeat-trap");
            string loopLabel = NewLocalLabel("str-repeat-loop");
            string doneLabel = NewLocalLabel("str-repeat-done");
            EmitMovRegFromMem(Rax, StrNumSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xC, trapLabel);                // jl trap (negative count)
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovRegFromMem(Rdx, StrNumSlot);
            Emit(0x48, 0x0F, 0xAF, ModRm(3, Rax, Rdx));  // imul rax, rdx
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitAllocPathResult(instruction);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathIdx"), Rax);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
            EmitMovRegFromMem(Rcx, StrNumSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                // jae done
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
            EmitCopyPathSlice();
            EmitAdvancePathDst();
            EmitIncSlot("$pathIdx");
            EmitJmp(loopLabel);
            MarkLocalLabel(trapLabel);
            Emit(0x0F, 0x0B);                            // ud2 (RangeError analogue)
            MarkLocalLabel(doneLabel);
        }

        private void EmitStrPad(IrInstruction instruction, IrOperand obj, bool padStart)
        {
            EmitStringSetup(obj, OperationName(instruction));
            EmitArgNumberToSlot(instruction, 0, StrNumSlot); // maxLen
            if (instruction.Arguments.Count > 1)
            {
                LoadIntOperand(instruction.Arguments[1].Operand, Rax, OperationName(instruction));
                EmitMovMemFromReg(StrArgSlot, Rax);
            }
            else
            {
                EmitLeaString(Rax, internStringBlob(" "));
                EmitMovMemFromReg(StrArgSlot, Rax);
            }
            string originalLabel = NewLocalLabel("str-pad-original");
            string needPadLabel = NewLocalLabel("str-pad-needpad");
            string doneLabel = NewLocalLabel("str-pad-done");
            string padLoop = NewLocalLabel("str-pad-loop");
            string padDone = NewLocalLabel("str-pad-paddone");
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovRegFromMem(Rcx, StrNumSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, originalLabel);            // jae original (len >= maxLen)
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, originalLabel);            // je original (empty pad)
            EmitJmp(needPadLabel);
            MarkLocalLabel(originalLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovMemFromReg(SlotOffset(instruction.Result!), Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(needPadLabel);
            EmitMovRegFromMem(Rax, StrNumSlot);          // total = maxLen
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitAllocPathResult(instruction);
            EmitMovRegFromMem(Rax, StrNumSlot);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x29, Rax, Rcx);
            EmitMovMemFromReg(StrNum2Slot, Rax);         // needed
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathIdx"), Rax); // pad i = 0
            if (padStart)
            {
                MarkLocalLabel(padLoop);
                EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
                EmitMovRegFromMem(Rcx, StrNum2Slot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, padDone);              // jae padDone
                EmitMovRegFromMem(Rax, StrArgSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 0);      // rcx = padLen
                EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
                Emit(0x48, 0x99);                        // cqo
                Emit(0x48, 0xF7, 0xF9);                  // idiv rcx -> rdx remainder
                EmitMovRegFromMem(Rax, StrArgSlot);
                EmitLoadCharWord(Rcx, Rax, Rdx);         // char = pad[rem]
                EmitMovRegFromMem(Rax, SlotOffset("$pathBase"));
                EmitMovRegFromMem(R8, SlotOffset("$pathIdx"));
                EmitStoreCharWord(Rcx, Rax, R8);
                EmitIncSlot("$pathIdx");
                EmitJmp(padLoop);
                MarkLocalLabel(padDone);
                // dst = base+16+needed*2, then copy source
                EmitMovRegFromMem(Rax, SlotOffset("$pathBase"));
                EmitMovRegFromMem(Rcx, StrNum2Slot);
                EmitRegReg(0x01, Rcx, Rcx);
                EmitRegReg(0x01, Rax, Rcx);
                Emit(0x48, 0x83, 0xC0, 0x10);            // add rax, 16
                EmitMovMemFromReg(SlotOffset("$pathDst"), Rax);
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
                EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
                EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
                EmitCopyPathSlice();
            }
            else
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
                EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
                EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
                EmitCopyPathSlice();
                EmitAdvancePathDst();
                MarkLocalLabel(padLoop);
                EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
                EmitMovRegFromMem(Rcx, StrNum2Slot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, padDone);              // jae padDone
                EmitMovRegFromMem(Rax, StrArgSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 0);
                EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
                Emit(0x48, 0x99);                        // cqo
                Emit(0x48, 0xF7, 0xF9);                  // idiv rcx
                EmitMovRegFromMem(Rax, StrArgSlot);
                EmitLoadCharWord(Rcx, Rax, Rdx);
                EmitMovRegFromMem(Rax, SlotOffset("$pathDst"));
                Emit(0x66, Rex(w: false), 0x89, ModRm(2, Rcx, Rax));
                EmitInt32(0);                            // mov [rax], cx
                Emit(0x48, 0x83, 0xC0, 0x02);            // add rax, 2
                EmitMovMemFromReg(SlotOffset("$pathDst"), Rax);
                EmitIncSlot("$pathIdx");
                EmitJmp(padLoop);
                MarkLocalLabel(padDone);
            }
            MarkLocalLabel(doneLabel);
        }

        private void EmitStrConcat(IrInstruction instruction, IrOperand obj)
        {
            EmitStringSetup(obj, OperationName(instruction));
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            for (int i = 0; i < instruction.Arguments.Count; i++)
            {
                EmitConvertToString(instruction.Arguments[i].Operand, StrArgSlot, instruction);
                EmitMovRegFromMem(Rax, SlotOffset("$pathTotal"));
                EmitMovRegFromMem(Rcx, StrArgSlot);
                EmitMovRegFromMemDisp(Rcx, Rcx, 0);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            }
            EmitAllocPathResult(instruction);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
            EmitCopyPathSlice();
            EmitAdvancePathDst();
            for (int i = 0; i < instruction.Arguments.Count; i++)
            {
                EmitConvertToString(instruction.Arguments[i].Operand, StrArgSlot, instruction);
                EmitMovRegFromMem(Rax, StrArgSlot);
                EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
                EmitMovRegFromMem(Rax, StrArgSlot);
                EmitMovRegFromMemDisp(Rax, Rax, 0);
                EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
                EmitCopyPathSlice();
                EmitAdvancePathDst();
            }
        }


    }
}
