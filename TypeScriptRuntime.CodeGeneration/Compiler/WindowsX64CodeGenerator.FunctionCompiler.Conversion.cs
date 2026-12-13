// <summary>
// WindowsX64CodeGenerator.FunctionCompiler.Conversion.cs — value-to-string formatting
//
// Part of the FunctionCompiler partial class: EmitConvertToString and
// the int64/double formatters behind it (plus console.log). The
// untyped-parameter taint dispatch (runtime shape check with a raised
// heap floor) lives here — see IsTainted in the core file.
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
        /// <summary>Convert any operand to a runtime string, storing the pointer in destSlot.
        /// Strings pass through; booleans/null/undefined become their literals; numbers
        /// format as decimal (doubles via integer/fraction digit extraction to 17
        /// significant digits with trailing-zero trim, matching JS Number::toString
        /// for ordinary magnitudes; no CRT calls).</summary>
        private void EmitConvertToString(IrOperand operand, int destSlot, IrInstruction instruction)
        {
            if (IsStringOperand(operand))
            {
                LoadIntOperand(operand, Rax, OperationName(instruction));
                EmitMovMemFromReg(destSlot, Rax);
                return;
            }
            if (operand.Constant is { Kind: IrConstantKind.Null })
            {
                EmitLeaString(Rax, internStringBlob("null"));
                EmitMovMemFromReg(destSlot, Rax);
                return;
            }
            if (operand.Constant is { Kind: IrConstantKind.Undefined })
            {
                EmitLeaString(Rax, internStringBlob("undefined"));
                EmitMovMemFromReg(destSlot, Rax);
                return;
            }
            // Runtime-layout recovery: values that lost their static string
            // layout (await continuations, catch bindings, captured vars)
            // pass through when actually string-shaped. Unknown-typed and
            // untyped-parameter-derived (tainted) operands only: typed
            // numerics must never be dereferenced as pointers.
            if (OperandType(operand) == NumType.Unknown || IsTainted(operand))
            {
                string notStrLabel = NewLocalLabel("tostr-notstring");
                string shapeDoneLabel = NewLocalLabel("tostr-shaped");
                LoadIntOperand(operand, Rax, OperationName(instruction));
                // Tainted (untyped-param) values may be ordinary integers up
                // to any magnitude: only dereference at true heap addresses
                // (PE arena chunks VA can sit anywhere above ~1MB; chunk
                // lengths and ports stay far below).
                if (IsTainted(operand)) EmitJumpIfNotStringShaped(notStrLabel, linuxMode ? 0x400000 : 0x100000);
                else EmitJumpIfNotStringShaped(notStrLabel);
                EmitMovMemFromReg(destSlot, Rax);
                EmitJmp(shapeDoneLabel);
                MarkLocalLabel(notStrLabel);
                if (OperandType(operand) == NumType.Bool)
                {
                    string falseLabel = NewLocalLabel("tostr-false");
                    string boolDoneLabel = NewLocalLabel("tostr-bool-done");
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, falseLabel);          // je false
                    EmitLeaString(Rax, internStringBlob("true"));
                    EmitMovMemFromReg(destSlot, Rax);
                    EmitJmp(boolDoneLabel);
                    MarkLocalLabel(falseLabel);
                    EmitLeaString(Rax, internStringBlob("false"));
                    EmitMovMemFromReg(destSlot, Rax);
                    MarkLocalLabel(boolDoneLabel);
                    EmitJmp(shapeDoneLabel);
                }
                if (IsFloatOperand(operand))
                    EmitFormatDoubleToBuffer(operand);
                else
                    EmitFormatInt64ToBuffer(operand);
                EmitAsciiBufferToRuntimeString(destSlot);
                MarkLocalLabel(shapeDoneLabel);
                return;
            }
            if (OperandType(operand) == NumType.Bool)
            {
                string falseLabel = NewLocalLabel("tostr-false");
                string doneLabel = NewLocalLabel("tostr-bool-done");
                LoadIntOperand(operand, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, falseLabel);          // je false
                EmitLeaString(Rax, internStringBlob("true"));
                EmitMovMemFromReg(destSlot, Rax);
                EmitJmp(doneLabel);
                MarkLocalLabel(falseLabel);
                EmitLeaString(Rax, internStringBlob("false"));
                EmitMovMemFromReg(destSlot, Rax);
                MarkLocalLabel(doneLabel);
                return;
            }
            if (IsFloatOperand(operand))
                EmitFormatDoubleToBuffer(operand);
            else
                EmitFormatInt64ToBuffer(operand);
            EmitAsciiBufferToRuntimeString(destSlot);
        }

        private void EmitAllocAsciiBuffer()
        {
            EmitXor32(Rcx);
            EmitMovRegImm64(Rdx, 64);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$utf8Buf"), Rax);
        }

        private void EmitFormatInt64ToBuffer(IrOperand operand)
        {
            string posLabel = NewLocalLabel("fmt-pos");
            string digitsLabel = NewLocalLabel("fmt-digits");
            string negDoneLabel = NewLocalLabel("fmt-neg-done");
            EmitAllocAsciiBuffer();
            LoadIntOperand(operand, Rax, "$nodeToString");
            EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, posLabel);              // jge pos
            Emit(0x48, 0xF7, 0xD8);                   // neg rax
            EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$strNum2"), Rax); // negative flag
            EmitJmp(digitsLabel);
            MarkLocalLabel(posLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$strNum2"), Rax);
            MarkLocalLabel(digitsLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
            EmitMovMemFromReg(SlotOffset("$strNum"), Rax); // remaining value (quotient carries here)
            EmitMovRegImm64(R8, 63);                  // write cursor
            string loopLabel = NewLocalLabel("fmt-loop-again");
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$strNum")); // remaining value
            Emit(0x48, 0x31, 0xD2);                   // xor rdx, rdx
            EmitMovRegImm64(Rcx, 10);
            Emit(0x48, 0xF7, 0xF1);                   // div rcx -> rax=quotient, rdx=remainder
            EmitMovMemFromReg(SlotOffset("$strNum"), Rax);  // quotient
            Emit(0x48, 0x83, 0xC2, 0x30);             // add rdx, '0'
            EmitMovRegFromMem(Rax, SlotOffset("$utf8Buf"));
            EmitStoreByteAtIndex(Rax, R8, Rdx);
            Emit(0x49, 0xFF, 0xC8);                   // dec r8
            EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, loopLabel);             // jne loop
            EmitMovRegFromMem(Rax, SlotOffset("$strNum2"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, negDoneLabel);          // je done (not negative)
            Emit(0x49, 0xFF, 0xC8);                   // dec r8
            EmitMovRegFromMem(Rax, SlotOffset("$utf8Buf"));
            EmitMovRegImm64(Rdx, '-');
            EmitStoreByteAtIndex(Rax, R8, Rdx);
            MarkLocalLabel(negDoneLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$utf8Buf"));
            EmitRegReg(0x01, Rax, R8);                // rax = buf + pos
            Emit(0x48, 0xFF, 0xC0);                   // inc rax (cursor sits below the first digit)
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitMovRegImm64(Rax, 63);
            EmitRegReg(0x29, Rax, R8);                // len = 63 - pos (cursor sits below last digit)
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
        }

        /// <summary>Format a double into $utf8Buf (ASCII) with $pathSeg/$pathTotal set:
        /// sign, integer part via repeated div-by-10, then up to 17 significant
        /// fraction digits with trailing zeros trimmed (no CRT calls).</summary>
        private void EmitFormatDoubleToBuffer(IrOperand operand)
        {
            string nonNegLabel = NewLocalLabel("fmt-dbl-nonneg");
            string candDoneLabel = NewLocalLabel("fmt-dbl-cand-done");
            string naiveLabel = NewLocalLabel("fmt-dbl-naive");
            string expLabel = NewLocalLabel("fmt-dbl-exp");
            string intDoneLabel = NewLocalLabel("fmt-dbl-intdone");
            string fracLoopLabel = NewLocalLabel("fmt-dbl-fracloop");
            string fracDoneLabel = NewLocalLabel("fmt-dbl-fracdone");
            string trimLoopLabel = NewLocalLabel("fmt-dbl-trimloop");
            string trimDoneLabel = NewLocalLabel("fmt-dbl-trimdone");
            int bufSlot = SlotOffset("$utf8Buf");
            int cursorNegSlot = SlotOffset("$strNum2");

            EmitAllocAsciiBuffer();
            EmitXor32(Rax);
            EmitMovMemFromReg(cursorNegSlot, Rax); // negative flag defaults to 0
            LoadFloatOperand(operand, 0, "$nodeToString");
            Emit(0x66, Rex(w: true), 0x0F, 0x7E, ModRm(3, 0, Rax)); // movq rax, xmm0 (original bits)
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);          // round-trip reference
            // negativity check: comisd xmm0, xmm1(=0); jb negative
            Emit(0x66, 0x0F, 0x57, 0xC9);              // xorpd xmm1, xmm1 (zero)
            Emit(0x66, 0x0F, 0x2F, 0xC1);              // comisd xmm0, xmm1
            string negJumpLabel = NewLocalLabel("fmt-dbl-negative");
            EmitJccLocal(0x2, negJumpLabel); // jb negative
            EmitJmp(nonNegLabel);
            MarkLocalLabel(negJumpLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(cursorNegSlot, Rax);
            EmitMovRegImm64(Rax, long.MinValue);
            EmitMovqXmmFromReg(1, Rax);
            Emit(0x66, 0x0F, 0x57, 0xC1);              // xorpd xmm0, xmm1 (flip sign)
            MarkLocalLabel(nonNegLabel);
            // intPart (uint64) -> $strBits; frac bits -> $dynValue
            Emit(0xF2, 0x48, 0x0F, 0x2C, ModRm(3, 0, Rax));  // cvttsd2si rax, xmm0
            EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
            Emit(0xF2, 0x48, 0x0F, 0x2A, ModRm(3, 1, Rax));  // cvtsi2sd xmm1, rax
            Emit(0xF2, 0x0F, 0x5C, 0xC1);              // subsd xmm0, xmm1
            Emit(0x66, Rex(w: true), 0x0F, 0x7E, ModRm(3, 0, Rax)); // movq rax, xmm0
            EmitMovMemFromReg(SlotOffset("$dynValue"), Rax);

            EmitMovRegFromMem(Rax, cursorNegSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, intDoneLabel);           // je intDone (skip sign+digits via flag below)
            // (sign char written in the digit phase below using $strNum2)
            MarkLocalLabel(intDoneLabel);

            // Shortest-round-trip candidate attempt (residual cleanup): for
            // precisions 15..17 build a rounded candidate via scaled-integer
            // fraction digits and keep the first that strtod parses back to the
            // identical bits; otherwise fall through to the naive 17-digit path.
            {
                string precLoopLabel = NewLocalLabel("fmt-dbl-prec-loop");
                string precFailLabel = NewLocalLabel("fmt-dbl-prec-fail");
                string candMatchLabel = NewLocalLabel("fmt-dbl-cand-match");
                string powLoopLabel = NewLocalLabel("fmt-dbl-pow-loop");
                string powDoneLabel = NewLocalLabel("fmt-dbl-pow-done");
                string skipSignLabel = NewLocalLabel("fmt-dbl-cand-sign");
                string skipFracLabel = NewLocalLabel("fmt-dbl-cand-nofrac");
                string fracExtractLabel = NewLocalLabel("fmt-dbl-cand-fracextract");
                string trimLoopLabel2 = NewLocalLabel("fmt-dbl-cand-trim");
                string trimDoneLabel2 = NewLocalLabel("fmt-dbl-cand-trimdone");
                string fracCopyLabel = NewLocalLabel("fmt-dbl-cand-fraccopy");
                string fracCopyDoneLabel = NewLocalLabel("fmt-dbl-cand-fraccopydone");
                string intExtractLabel = NewLocalLabel("fmt-dbl-cand-intextract");
                int intDigitsSlot = ArrTmp2Slot;
                int fracScaleSlot = ArrTmpSlot;

                // Gates: zero and huge/tiny magnitudes keep the naive path
                // (exponential notation handled separately below the naive path).
                string candGoLabel = NewLocalLabel("fmt-dbl-cand-go");
                EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x5, candGoLabel);        // jne go (intPart > 0)
                EmitMovRegFromMem(Rax, SlotOffset("$dynValue"));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x5, candGoLabel);        // jne go (frac > 0)
                EmitJmp(naiveLabel);                   // zero â†’ naive ("0" / "-0" handling)
                MarkLocalLabel(candGoLabel);
                // absX exact from saved bits (sign masked); range gates divert
                // out-of-int64 / tiny / huge magnitudes to the exponential block.
                EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
                EmitMovRegImm64(Rcx, long.MaxValue);
                Emit(0x48, 0x23, 0xC1);                // and rax, rcx (clear sign)
                EmitMovqXmmFromReg(0, Rax);            // xmm0 = absX
                EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(1e21));
                EmitMovqXmmFromReg(1, Rax);
                Emit(0x66, 0x0F, 0x2F, 0xC1);          // comisd xmm0, xmm1
                EmitJccLocal(0x3, expLabel);           // jae exp (>= 1e21)
                EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(9223372036854775808.0));
                EmitMovqXmmFromReg(1, Rax);
                Emit(0x66, 0x0F, 0x2F, 0xC1);          // comisd xmm0, xmm1
                EmitJccLocal(0x3, expLabel);           // jae exp (>= 2^63: plain form inside)
                EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(1e-6));
                EmitMovqXmmFromReg(1, Rax);
                Emit(0x66, 0x0F, 0x2F, 0xC1);          // comisd xmm0, xmm1
                EmitJccLocal(0x2, expLabel);           // jb exp (< 1e-6)
                EmitMovRegImm64(Rax, 1000000000000000L);
                EmitMovMemFromReg(SlotOffset("$strSearchLen"), Rax); // 10^15 bound (reused as pow10)
                EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
                EmitMovRegFromMem(Rcx, SlotOffset("$strSearchLen"));
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, naiveLabel);         // jae naive (intPart >= 1e15)

                // Extract intPart digits backward into temp ($concatL); count them.
                EmitXor32(Rcx);
                EmitMovRegImm64(Rdx, 64);
                Emit(0x41, 0xB8); EmitInt32(0x3000);
                Emit(0x41, 0xB9); EmitInt32(0x40);
                EmitCallVirtualAllocRaw();
                EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
                EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
                EmitMovMemFromReg(SlotOffset("$strNum"), Rax);
                EmitMovRegImm64(R9, 63);
                MarkLocalLabel(intExtractLabel);
                EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
                Emit(0x48, 0x31, 0xD2);                // xor rdx, rdx
                EmitMovRegImm64(Rcx, 10);
                Emit(0x48, 0xF7, 0xF1);                // div rcx
                EmitMovMemFromReg(SlotOffset("$strNum"), Rax);
                Emit(0x48, 0x83, 0xC2, 0x30);          // add rdx, '0'
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitStoreByteAtIndex(Rax, R9, Rdx);
                Emit(0x49, 0xFF, 0xC9);                // dec r9
                EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x5, intExtractLabel);    // jne extract
                EmitMovRegImm64(Rax, 63);
                EmitRegReg(0x29, Rax, R9);             // intDigits = 63 - r9
                EmitMovMemFromReg(intDigitsSlot, Rax);
                EmitMovRegImm64(Rax, 15);
                EmitMovMemFromReg(SlotOffset("$strJ"), Rax); // prec = 15

                MarkLocalLabel(precLoopLabel);
                // fracScaleExp = prec - intDigits
                EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
                EmitMovRegFromMem(Rcx, intDigitsSlot);
                EmitRegReg(0x29, Rax, Rcx);
                EmitMovMemFromReg(fracScaleSlot, Rax);
                // pow10int + scale double in xmm1
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(SlotOffset("$strSearchLen"), Rax);
                EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(1.0));
                EmitMovqXmmFromReg(1, Rax);
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax); // counter
                MarkLocalLabel(powLoopLabel);
                EmitMovRegFromMem(Rax, SlotOffset("$fsErr"));
                EmitMovRegFromMem(Rcx, fracScaleSlot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, powDoneLabel);       // jae powDone
                EmitMovRegFromMem(Rax, SlotOffset("$strSearchLen"));
                EmitMovRegImm64(Rcx, 10);
                EmitImul(Rax, Rcx);
                EmitMovMemFromReg(SlotOffset("$strSearchLen"), Rax);
                EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(10.0));
                EmitMovqXmmFromReg(2, Rax);
                Emit(0xF2, 0x0F, 0x59, 0xCA);          // mulsd xmm1, xmm2
                EmitIncSlot("$fsErr");
                EmitJmp(powLoopLabel);
                MarkLocalLabel(powDoneLabel);
                // scaledInt = trunc(frac * scale + 0.5)
                EmitMovRegFromMem(Rax, SlotOffset("$dynValue"));
                EmitMovqXmmFromReg(0, Rax);
                Emit(0xF2, 0x0F, 0x59, 0xC1);          // mulsd xmm0, xmm1
                EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(0.5));
                EmitMovqXmmFromReg(1, Rax);
                Emit(0xF2, 0x0F, 0x58, 0xC1);          // addsd xmm0, xmm1
                Emit(0xF2, 0x48, 0x0F, 0x2C, ModRm(3, 0, Rax)); // cvttsd2si rax, xmm0
                EmitMovMemFromReg(SlotOffset("$strNum"), Rax);
                EmitMovRegFromMem(Rcx, SlotOffset("$strSearchLen"));
                EmitRegReg(0x39, Rax, Rcx);            // cmp scaled, pow10
                EmitJccLocal(0x3, precFailLabel);      // jae precFail (carry)
                // Build candidate in $utf8Buf at cursor r8.
                EmitXor32(R8);
                EmitMovRegFromMem(Rax, cursorNegSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, skipSignLabel);      // je skipSign
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovRegImm64(Rdx, '-');
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);                // inc r8
                MarkLocalLabel(skipSignLabel);
                // copy intPart digits from temp (reset cursor: frac extraction
                // of the previous precision iteration leaves r9 at -1)
                EmitMovRegImm64(Rax, 63);
                EmitMovRegFromMem(Rcx, intDigitsSlot);
                EmitRegReg(0x29, Rax, Rcx);            // 63 - intDigits
                EmitRegReg(0x89, R9, Rax);             // mov r9, rax
                string intCopyLoop = NewLocalLabel("fmt-dbl-cand-intcopy");
                string intCopyDone = NewLocalLabel("fmt-dbl-cand-intcopydone");
                MarkLocalLabel(intCopyLoop);
                Emit(0x4D, 0x83, 0xF9, 0x3F);          // cmp r9, 63
                EmitJccLocal(0x3, intCopyDone);        // jae done
                Emit(0x49, 0xFF, 0xC1);                // inc r9
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitLoadByteAtIndex(Rdx, Rax, R9);
                EmitMovRegFromMem(Rax, bufSlot);
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);                // inc r8
                EmitJmp(intCopyLoop);
                MarkLocalLabel(intCopyDone);
                // fraction digits when scaledInt != 0
                EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, skipFracLabel);      // je skipFrac (scaled == 0)
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovRegImm64(Rdx, '.');
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);                // inc r8
                // extract exactly fracScaleExp digits (zero-padded) into temp[0..n)
                EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax); // remaining
                EmitMovRegFromMem(R9, fracScaleSlot);
                Emit(0x49, 0xFF, 0xC9);                // dec r9 (last frac index)
                MarkLocalLabel(fracExtractLabel);
                EmitMovRegFromMem(Rax, SlotOffset("$fsErr"));
                Emit(0x48, 0x31, 0xD2);                // xor rdx, rdx
                EmitMovRegImm64(Rcx, 10);
                Emit(0x48, 0xF7, 0xF1);                // div rcx
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax);
                Emit(0x48, 0x83, 0xC2, 0x30);          // add rdx, '0'
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitStoreByteAtIndex(Rax, R9, Rdx);
                Emit(0x49, 0xFF, 0xC9);                // dec r9
                Emit(0x49, 0x83, 0xF9, 0x00);          // cmp r9, 0
                EmitJccLocal(0xD, fracExtractLabel);   // jge extract
                // trim trailing zeros: effLen in $arrTmp (fracScaleExp slot)
                MarkLocalLabel(trimLoopLabel2);
                EmitMovRegFromMem(Rax, fracScaleSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, trimDoneLabel2);     // je trimDone
                EmitMovRegFromMem(Rcx, fracScaleSlot);
                Emit(0x48, 0xFF, 0xC9);                // dec rcx (last index)
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitLoadByteAtIndex(Rdx, Rax, Rcx);
                Emit(0x80, 0xFA, (byte)'0');           // cmp dl, '0'
                EmitJccLocal(0x5, trimDoneLabel2);     // jne trimDone
                EmitDecSlot("$arrTmp");
                EmitJmp(trimLoopLabel2);
                MarkLocalLabel(trimDoneLabel2);
                // copy temp[0..effLen) to buf
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax); // copy index
                MarkLocalLabel(fracCopyLabel);
                EmitMovRegFromMem(Rax, SlotOffset("$fsErr"));
                EmitMovRegFromMem(Rcx, fracScaleSlot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, fracCopyDoneLabel);  // jae copyDone
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitMovRegFromMem(Rcx, SlotOffset("$fsErr"));
                EmitLoadByteAtIndex(Rdx, Rax, Rcx);
                EmitMovRegFromMem(Rax, bufSlot);
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);                // inc r8
                EmitIncSlot("$fsErr");
                EmitJmp(fracCopyLabel);
                MarkLocalLabel(fracCopyDoneLabel);
                MarkLocalLabel(skipFracLabel);
                // NUL-terminate and record candidate length
                EmitMovRegFromMem(Rax, bufSlot);
                EmitXor32(Rdx);
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                EmitRegReg(0x89, Rax, R8);
                EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
                // strtod(candidate, NULL) == original bits?
                EmitMovRegFromMem(Rcx, bufSlot);
                EmitXor32(Rdx);
                Emit(0x48, 0x83, 0xEC, 0x20);
                EmitBinderCall("strtod");
                Emit(0x48, 0x83, 0xC4, 0x20);
                Emit(0x66, Rex(w: true), 0x0F, 0x7E, ModRm(3, 0, Rax)); // movq rax, xmm0
                EmitMovRegFromMem(Rcx, SlotOffset("$fsSize"));
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x4, candMatchLabel);     // je match
                EmitJmp(precFailLabel);
                MarkLocalLabel(precFailLabel);
                EmitIncSlot("$strJ");
                EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
                EmitMovRegImm64(Rcx, 18);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x2, precLoopLabel);      // jb precLoop (prec < 18)
                EmitJmp(naiveLabel);
                MarkLocalLabel(candMatchLabel);
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                EmitJmp(candDoneLabel);
            }
            MarkLocalLabel(naiveLabel);

            // Extract intPart digits backward into a temp buffer ($concatL).
            EmitXor32(Rcx);
            EmitMovRegImm64(Rdx, 64);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            EmitMovRegImm64(R9, 63);                   // temp cursor
            string digitLoopLabel = NewLocalLabel("fmt-dbl-digitloop");
            string digitDoneLabel = NewLocalLabel("fmt-dbl-digitdone");
            EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
            EmitMovMemFromReg(SlotOffset("$strNum"), Rax); // remaining
            MarkLocalLabel(digitLoopLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
            Emit(0x48, 0x31, 0xD2);                    // xor rdx, rdx
            EmitMovRegImm64(Rcx, 10);
            Emit(0x48, 0xF7, 0xF1);                    // div rcx
            EmitMovMemFromReg(SlotOffset("$strNum"), Rax); // quotient
            Emit(0x48, 0x83, 0xC2, 0x30);              // add rdx, '0'
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitStoreByteAtIndex(Rax, R9, Rdx);
            Emit(0x49, 0xFF, 0xC9);                    // dec r9
            EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, digitLoopLabel);         // jne digitLoop
            // Copy temp digits [r9+1, 64) to main buffer at cursor r8 (after '-').
            // r8 is zeroed here, after the VirtualAlloc above (volatile arg reg).
            EmitXor32(R8);
            EmitMovRegFromMem(Rax, cursorNegSlot);
            EmitRegReg(0x85, Rax, Rax);
            string noMinusLabel = NewLocalLabel("fmt-dbl-nominus-real");
            EmitJccLocal(0x4, noMinusLabel);             // je noMinus (not negative)
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovRegImm64(Rdx, '-');
            EmitStoreByteAtIndex(Rax, R8, Rdx);
            Emit(0x49, 0xFF, 0xC0);                    // inc r8
            MarkLocalLabel(noMinusLabel);
            string copyLoopLabel = NewLocalLabel("fmt-dbl-copyloop");
            string copyDoneLabel = NewLocalLabel("fmt-dbl-copydone");
            MarkLocalLabel(copyLoopLabel);
            Emit(0x4D, 0x83, 0xF9, 0x3F);              // cmp r9, 63
            EmitJccLocal(0x3, copyDoneLabel);          // jae copyDone
            Emit(0x49, 0xFF, 0xC1);                    // inc r9 (first digit index)
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitLoadByteAtIndex(Rdx, Rax, R9);
            EmitMovRegFromMem(Rax, bufSlot);
            EmitStoreByteAtIndex(Rax, R8, Rdx);
            Emit(0x49, 0xFF, 0xC0);                    // inc r8
            EmitJmp(copyLoopLabel);
            MarkLocalLabel(copyDoneLabel);
            // Significant digits so far = cursor - (neg?1:0), tracked in $strJ.
            // A zero integer part's '0' is not significant (0.3000...04 needs
            // all 17 fraction digits).
            EmitRegReg(0x89, Rax, R8);
            EmitMovRegFromMem(Rcx, cursorNegSlot);
            EmitRegReg(0x29, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$strJ"), Rax);
            string sigDecLabel = NewLocalLabel("fmt-dbl-signonzero");
            EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, sigDecLabel);            // jne nonzero (keep count)
            EmitDecSlot("$strJ");
            MarkLocalLabel(sigDecLabel);
            // Dot position defaults to the cursor (trim loop then no-ops).
            EmitMovMemFromReg(SlotOffset("$strArg"), Rax);
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            // Fraction loop (max 17 significant digits total).
            EmitMovRegFromMem(Rax, SlotOffset("$dynValue"));
            EmitMovqXmmFromReg(0, Rax);                // xmm0 = frac
            Emit(0x66, 0x0F, 0x57, 0xC9);              // xorpd xmm1, xmm1 (zero)
            Emit(0x66, 0x0F, 0x2F, 0xC1);              // comisd xmm0, xmm1
            EmitJccLocal(0x4, fracDoneLabel);          // je fracDone (frac == 0)
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovRegImm64(Rdx, '.');
            EmitStoreByteAtIndex(Rax, R8, Rdx);
            Emit(0x49, 0xFF, 0xC0);                    // inc r8
            EmitRegReg(0x89, Rax, R8);
            Emit(0x48, 0xFF, 0xC8);                    // dec rax (dot index)
            EmitMovMemFromReg(SlotOffset("$strArg"), Rax); // dot position for trimming
            MarkLocalLabel(fracLoopLabel);
            // while frac != 0 and sig < 17: digit = trunc(frac*10)
            EmitMovRegFromMem(Rax, SlotOffset("$dynValue"));
            EmitMovqXmmFromReg(0, Rax);
            Emit(0x66, 0x0F, 0x57, 0xC9);              // xorpd xmm1, xmm1 (zero)
            Emit(0x66, 0x0F, 0x2F, 0xC1);              // comisd xmm0, xmm1
            EmitJccLocal(0x4, trimLoopLabel);          // je trimDone-ish (frac == 0)
            EmitMovRegImm64(Rax, unchecked((long)0x4024000000000000)); // 10.0 bits
            EmitMovqXmmFromReg(1, Rax);
            Emit(0xF2, 0x0F, 0x59, 0xC1);              // mulsd xmm0, xmm1
            Emit(0xF2, 0x48, 0x0F, 0x2C, ModRm(3, 0, Rax));  // cvttsd2si rax, xmm0
            EmitMovMemFromReg(SlotOffset("$strNum"), Rax); // digit
            Emit(0x48, 0x83, 0xC0, 0x30);              // add rax, '0'
            EmitMovRegFromMem(Rdx, bufSlot);
            EmitStoreByteAtIndex(Rdx, R8, Rax);
            Emit(0x49, 0xFF, 0xC0);                    // inc r8
            // frac -= digit
            EmitMovRegFromMem(Rax, SlotOffset("$dynValue"));
            EmitMovqXmmFromReg(0, Rax);
            EmitMovRegImm64(Rax, unchecked((long)0x4024000000000000));
            EmitMovqXmmFromReg(1, Rax);
            Emit(0xF2, 0x0F, 0x59, 0xC1);              // mulsd xmm0, xmm1 (frac*10 again)
            EmitMovRegFromMem(Rax, SlotOffset("$strNum")); // digit
            Emit(0xF2, 0x48, 0x0F, 0x2A, ModRm(3, 1, Rax));  // cvtsi2sd xmm1, rax
            Emit(0xF2, 0x0F, 0x5C, 0xC1);              // subsd xmm0, xmm1
            Emit(0x66, Rex(w: true), 0x0F, 0x7E, ModRm(3, 0, Rax)); // movq rax, xmm0
            EmitMovMemFromReg(SlotOffset("$dynValue"), Rax);
            EmitIncSlot("$strJ");
            EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
            EmitMovRegImm64(Rcx, 17);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x2, fracLoopLabel);          // jb fracLoop (sig < 17)
            EmitJmp(trimLoopLabel);
            MarkLocalLabel(fracDoneLabel);
            // Trim trailing zeros in the fraction (only when a dot was written).
            MarkLocalLabel(trimLoopLabel);
            EmitRegReg(0x89, Rax, R8);
            EmitMovRegFromMem(Rcx, SlotOffset("$strArg"));
            Emit(0x48, 0xFF, 0xC1);                    // inc rcx (dotPos+1 bound)
            EmitRegReg(0x39, Rax, Rcx);                // cmp cursor, bound
            EmitJccLocal(0x6, trimDoneLabel);          // jbe trimDone
            EmitMovRegFromMem(Rax, bufSlot);
            EmitRegReg(0x89, Rcx, R8);
            Emit(0x48, 0xFF, 0xC9);                    // dec rcx (last char index)
            EmitLoadByteAtIndex(Rdx, Rax, Rcx);
            Emit(0x80, 0xFA, (byte)'0');               // cmp dl, '0'
            EmitJccLocal(0x5, trimDoneLabel);          // jne trimDone
            Emit(0x49, 0xFF, 0xC8);                    // dec r8
            EmitJmp(trimLoopLabel);
            MarkLocalLabel(trimDoneLabel);
            // len = cursor (r8), seg = buf
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitRegReg(0x89, Rax, R8);
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitJmp(candDoneLabel);

            // Exponential / large-integer formatting (residual cleanup): JS uses
            // exponential notation for |x| >= 1e21 or 0 < |x| < 1e-6, plain digits
            // below 1e21. Mantissa scaled into [1,10); candidates at 15..17
            // significant digits are strtod-verified like the decimal path.
            MarkLocalLabel(expLabel);
            {
                string scaleUpLabel = NewLocalLabel("fmt-exp-up");
                string scaleDownCheckLabel = NewLocalLabel("fmt-exp-downcheck");
                string scaleDownLabel = NewLocalLabel("fmt-exp-down");
                string scaleDoneLabel = NewLocalLabel("fmt-exp-scaledone");
                string expModeLabel = NewLocalLabel("fmt-exp-mode");
                string precInitLabel = NewLocalLabel("fmt-exp-precinit");
                string precLoopExpLabel = NewLocalLabel("fmt-exp-prec-loop");
                string precFailExpLabel = NewLocalLabel("fmt-exp-prec-fail");
                string powLoopExpLabel = NewLocalLabel("fmt-exp-pow-loop");
                string powDoneExpLabel = NewLocalLabel("fmt-exp-pow-done");
                string skipSignExpLabel = NewLocalLabel("fmt-exp-sign");
                string plainPadLoopLabel = NewLocalLabel("fmt-exp-pad-loop");
                string plainPadDoneLabel = NewLocalLabel("fmt-exp-pad-done");
                string fracExtractExpLabel = NewLocalLabel("fmt-exp-fracextract");
                string trimLoopExpLabel = NewLocalLabel("fmt-exp-trim");
                string trimDoneExpLabel = NewLocalLabel("fmt-exp-trimdone");
                string fracCopyExpLabel = NewLocalLabel("fmt-exp-fraccopy");
                string fracCopyDoneExpLabel = NewLocalLabel("fmt-exp-fraccopydone");
                string skipFracExpLabel = NewLocalLabel("fmt-exp-nofrac");
                string expExtractLabel = NewLocalLabel("fmt-exp-expdigits");
                string expCopyLoopLabel = NewLocalLabel("fmt-exp-expcopy");
                string expCopyDoneLabel = NewLocalLabel("fmt-exp-expcopydone");
                string expBuildDoneLabel = NewLocalLabel("fmt-exp-builddone");
                string buildDoneCommonLabel = NewLocalLabel("fmt-exp-buildcommon");
                string afterExtractExpLabel = NewLocalLabel("fmt-exp-afterextract");
                string buildCandExpLabel = NewLocalLabel("fmt-exp-buildcand");
                string matchExpLabel = NewLocalLabel("fmt-exp-match");
                int expSlot = ArrTmp2Slot;
                int plainFlagSlot = SlotOffset("$fsErr");
                int powCounterSlot = SlotOffset("$pathWritten");
                int remainingSlot = SlotOffset("$allIndex");

                EmitXor32(Rax);
                EmitMovMemFromReg(expSlot, Rax);         // exp = 0
                MarkLocalLabel(scaleUpLabel);
                EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(10.0));
                EmitMovqXmmFromReg(1, Rax);
                Emit(0x66, 0x0F, 0x2F, 0xC1);            // comisd xmm0, xmm1 (m vs 10)
                EmitJccLocal(0x2, scaleDownCheckLabel);  // jb downCheck (m < 10)
                Emit(0xF2, 0x0F, 0x5E, 0xC1);            // divsd xmm0, xmm1
                EmitIncSlot("$arrTmp2");
                EmitJmp(scaleUpLabel);
                MarkLocalLabel(scaleDownCheckLabel);
                EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(1.0));
                EmitMovqXmmFromReg(1, Rax);
                Emit(0x66, 0x0F, 0x2F, 0xC1);            // comisd xmm0, xmm1 (m vs 1)
                EmitJccLocal(0x3, scaleDoneLabel);       // jae done (m >= 1)
                MarkLocalLabel(scaleDownLabel);
                EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(10.0));
                EmitMovqXmmFromReg(1, Rax);
                Emit(0xF2, 0x0F, 0x59, 0xC1);            // mulsd xmm0, xmm1
                EmitDecSlot("$arrTmp2");
                EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(1.0));
                EmitMovqXmmFromReg(1, Rax);
                Emit(0x66, 0x0F, 0x2F, 0xC1);            // comisd xmm0, xmm1
                EmitJccLocal(0x2, scaleDownLabel);       // jb down (m < 1)
                MarkLocalLabel(scaleDoneLabel);
                // mantissa intPart â†’ $strBits, frac bits â†’ $dynValue
                Emit(0xF2, 0x48, 0x0F, 0x2C, ModRm(3, 0, Rax));
                EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
                Emit(0xF2, 0x48, 0x0F, 0x2A, ModRm(3, 1, Rax));
                Emit(0xF2, 0x0F, 0x5C, 0xC1);            // subsd xmm0, xmm1
                Emit(0x66, Rex(w: true), 0x0F, 0x7E, ModRm(3, 0, Rax));
                EmitMovMemFromReg(SlotOffset("$dynValue"), Rax);
                // temp digit buffer
                EmitXor32(Rcx);
                EmitMovRegImm64(Rdx, 64);
                Emit(0x41, 0xB8); EmitInt32(0x3000);
                Emit(0x41, 0xB9); EmitInt32(0x40);
                EmitCallVirtualAllocRaw();
                EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
                // plainMode = (0 <= exp < 21) into $fsErr
                EmitMovRegFromMem(Rax, expSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x8, expModeLabel);         // js expMode (exp < 0)
                EmitMovRegImm64(Rcx, 21);
                EmitRegReg(0x39, Rax, Rcx);              // cmp exp, 21
                EmitJccLocal(0x3, expModeLabel);         // jae expMode
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(plainFlagSlot, Rax);
                EmitJmp(precInitLabel);
                MarkLocalLabel(expModeLabel);
                EmitXor32(Rax);
                EmitMovMemFromReg(plainFlagSlot, Rax);
                MarkLocalLabel(precInitLabel);
                // Exponential candidates search from precision 1 (JS shortest
                // forms like 5e-324); plain integers start at 15.
                string prec15Label = NewLocalLabel("fmt-exp-prec15");
                string precSetLabel = NewLocalLabel("fmt-exp-precset");
                EmitMovRegFromMem(Rax, plainFlagSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x5, prec15Label);          // jne prec15 (plain mode)
                EmitMovRegImm64(Rax, 1);
                EmitJmp(precSetLabel);
                MarkLocalLabel(prec15Label);
                EmitMovRegImm64(Rax, 15);
                MarkLocalLabel(precSetLabel);
                EmitMovMemFromReg(SlotOffset("$strJ"), Rax); // prec

                MarkLocalLabel(precLoopExpLabel);
                // Correctly-rounded candidate digits from snprintf("%.*e")
                // (residual cleanup: repeated float scaling mis-rounded
                // extreme magnitudes). Parse digits/exponent back into the
                // slots the layout builder below consumes: $strBits (first
                // digit), temp frac digits, $strNum (scaled frac), expSlot.
                {
                    string parseLoopLabel = NewLocalLabel("fmt-exp-parse-loop");
                    string dotSkipLabel = NewLocalLabel("fmt-exp-parse-dot");
                    string expParseLabel = NewLocalLabel("fmt-exp-parse-exp");
                    string notNegLabel = NewLocalLabel("fmt-exp-parse-notneg");
                    string signDoneLabel = NewLocalLabel("fmt-exp-parse-signdone");
                    string expLoopLabel = NewLocalLabel("fmt-exp-parse-exploop");
                    string expDoneLabel = NewLocalLabel("fmt-exp-parse-expdone");
                    string storeExpLabel = NewLocalLabel("fmt-exp-parse-storeexp");
                    // width = prec - 1 (downstream trim semantics)
                    EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
                    Emit(0x48, 0xFF, 0xC8);                  // dec rax
                    EmitMovMemFromReg(ArrTmpSlot, Rax);
                    // fmt bytes "%.*e\0" at $concatL+40
                    EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                    EmitMovRegImm64(Rcx, 40);
                    EmitMovRegImm64(Rdx, '%');
                    EmitStoreByteAtIndex(Rax, Rcx, Rdx);
                    Emit(0x48, 0xFF, 0xC1);                  // inc rcx
                    EmitMovRegImm64(Rdx, '.');
                    EmitStoreByteAtIndex(Rax, Rcx, Rdx);
                    Emit(0x48, 0xFF, 0xC1);
                    EmitMovRegImm64(Rdx, '*');
                    EmitStoreByteAtIndex(Rax, Rcx, Rdx);
                    Emit(0x48, 0xFF, 0xC1);
                    EmitMovRegImm64(Rdx, 'e');
                    EmitStoreByteAtIndex(Rax, Rcx, Rdx);
                    Emit(0x48, 0xFF, 0xC1);
                    EmitXor32(Rdx);
                    EmitStoreByteAtIndex(Rax, Rcx, Rdx);
                    // snprintf(buf, 64, "%.*e", prec-1, absValue)
                    EmitMovRegFromMem(Rcx, SlotOffset("$concatL"));
                    EmitMovRegImm64(Rdx, 64);
                    EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                    Emit(0x48, 0x83, 0xC0, 0x28);            // add rax, 40 (fmt)
                    EmitRegReg(0x89, R8, Rax);              // mov r8, rax
                    EmitMovRegFromMem(R9, SlotOffset("$strJ"));
                    Emit(0x49, 0x83, 0xE9, 0x01);            // sub r9, 1
                    EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
                    EmitMovRegImm64(R11, long.MaxValue);
                    Emit(0x49, 0x23, 0xC3);                 // and rax, r11 (abs bits; 0x23 dest is reg field)
                    EmitSubRsp(48);
                    EmitMovMemFromReg(32, Rax);             // stack arg5 = value
                    EmitXor32(Rax);
                    EmitMovMemFromReg(40, Rax);             // arg6 pad
                    EmitBinderCall("snprintf");
                    EmitAddRsp(48);
                    // cursor=0, writePos=0, scaled=0
                    EmitXor32(Rax);
                    EmitMovMemFromReg(powCounterSlot, Rax);
                    EmitMovMemFromReg(remainingSlot, Rax);
                    EmitMovMemFromReg(SlotOffset("$strNum"), Rax);
                    // first digit -> $strBits
                    EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                    EmitXor32(Rcx);
                    EmitLoadByteAtIndex(Rdx, Rax, Rcx);
                    Emit(0x48, 0x83, 0xEA, 0x30);            // sub rdx, '0'
                    EmitMovMemFromReg(SlotOffset("$strBits"), Rdx);
                    EmitMovRegImm64(Rax, 1);
                    EmitMovMemFromReg(powCounterSlot, Rax); // cursor = 1
                    MarkLocalLabel(parseLoopLabel);
                    EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                    EmitMovRegFromMem(Rcx, powCounterSlot);
                    EmitLoadByteAtIndex(Rdx, Rax, Rcx);     // dl = buf[cursor]
                    Emit(0x80, 0xFA, (byte)'e');             // cmp dl, 'e'
                    EmitJccEqualLocal(expParseLabel);
                    Emit(0x80, 0xFA, (byte)'.');             // cmp dl, '.'
                    EmitJccEqualLocal(dotSkipLabel);
                    EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                    EmitMovRegFromMem(Rcx, remainingSlot);
                    EmitStoreByteAtIndex(Rax, Rcx, Rdx);    // temp[writePos] = dl
                    Emit(0x48, 0x83, 0xEA, 0x30);            // sub rdx, '0'
                    EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
                    EmitMovRegImm64(Rcx, 10);
                    EmitImul(Rax, Rcx);
                    EmitRegReg(0x01, Rax, Rdx);             // scaled = scaled*10 + digit
                    EmitMovMemFromReg(SlotOffset("$strNum"), Rax);
                    EmitIncSlot("$allIndex");
                    EmitIncSlot("$pathWritten");
                    EmitJmp(parseLoopLabel);
                    MarkLocalLabel(dotSkipLabel);
                    EmitIncSlot("$pathWritten");
                    EmitJmp(parseLoopLabel);
                    MarkLocalLabel(expParseLabel);
                    EmitIncSlot("$pathWritten");            // skip 'e'
                    EmitXor32(Rax);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax); // expNeg = 0
                    EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                    EmitMovRegFromMem(Rcx, powCounterSlot);
                    EmitLoadByteAtIndex(Rdx, Rax, Rcx);
                    Emit(0x80, 0xFA, (byte)'-');             // cmp dl, '-'
                    EmitJccLocal(0x5, notNegLabel);         // jne notNeg
                    EmitMovRegImm64(Rax, 1);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    EmitIncSlot("$pathWritten");
                    EmitJmp(signDoneLabel);
                    MarkLocalLabel(notNegLabel);
                    Emit(0x80, 0xFA, (byte)'+');             // cmp dl, '+'
                    EmitJccLocal(0x5, signDoneLabel);       // jne signDone
                    EmitIncSlot("$pathWritten");
                    MarkLocalLabel(signDoneLabel);
                    EmitXor32(Rax);
                    EmitMovMemFromReg(remainingSlot, Rax);  // expVal = 0 (writePos done)
                    MarkLocalLabel(expLoopLabel);
                    EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                    EmitMovRegFromMem(Rcx, powCounterSlot);
                    EmitLoadByteAtIndex(Rdx, Rax, Rcx);
                    Emit(0x80, 0xFA, (byte)'0');             // cmp dl, '0'
                    EmitJccLocal(0x2, expDoneLabel);        // jb expDone
                    Emit(0x80, 0xFA, (byte)'9');             // cmp dl, '9'
                    EmitJccLocal(0x7, expDoneLabel);        // ja expDone
                    Emit(0x48, 0x83, 0xEA, 0x30);            // sub rdx, '0'
                    EmitMovRegFromMem(Rax, remainingSlot);
                    EmitMovRegImm64(Rcx, 10);
                    EmitImul(Rax, Rcx);
                    EmitRegReg(0x01, Rax, Rdx);
                    EmitMovMemFromReg(remainingSlot, Rax);
                    EmitIncSlot("$pathWritten");
                    EmitJmp(expLoopLabel);
                    MarkLocalLabel(expDoneLabel);
                    EmitMovRegFromMem(Rax, remainingSlot);
                    EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
                    EmitRegReg(0x85, Rcx, Rcx);
                    EmitJccLocal(0x4, storeExpLabel);       // je storeExp (positive)
                    Emit(0x48, 0xF7, 0xD8);                  // neg rax
                    MarkLocalLabel(storeExpLabel);
                    EmitMovMemFromReg(expSlot, Rax);
                    EmitJmp(buildCandExpLabel);
                }
                // Build candidate at r8 cursor.
                MarkLocalLabel(buildCandExpLabel);
                EmitXor32(R8);
                EmitMovRegFromMem(Rax, cursorNegSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, skipSignExpLabel);     // je skipSign
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovRegImm64(Rdx, '-');
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);                  // inc r8
                MarkLocalLabel(skipSignExpLabel);
                EmitMovRegFromMem(Rax, SlotOffset("$strBits")); // mantissa int digit
                Emit(0x48, 0x83, 0xC0, 0x30);            // add rax, '0'
                EmitMovMemFromReg(ArrElemSlot, Rax); // char park (neg flag slot $strNum2 stays live)
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovRegFromMem(Rdx, ArrElemSlot);
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);                  // inc r8
                // (sign already written; $strNum2 clobbered above is harmless now)
                // Extract frac digits (width = fracScaleExp) into temp[0..n).
                EmitMovRegFromMem(Rax, ArrTmpSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, afterExtractExpLabel); // je skip (width 0: nothing to extract)
                EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
                EmitMovMemFromReg(remainingSlot, Rax);
                EmitMovRegFromMem(R9, ArrTmpSlot);
                Emit(0x49, 0xFF, 0xC9);                  // dec r9
                MarkLocalLabel(fracExtractExpLabel);
                EmitMovRegFromMem(Rax, remainingSlot);
                Emit(0x48, 0x31, 0xD2);                  // xor rdx, rdx
                EmitMovRegImm64(Rcx, 10);
                Emit(0x48, 0xF7, 0xF1);                  // div rcx
                EmitMovMemFromReg(remainingSlot, Rax);
                Emit(0x48, 0x83, 0xC2, 0x30);            // add rdx, '0'
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitStoreByteAtIndex(Rax, R9, Rdx);
                Emit(0x49, 0xFF, 0xC9);                  // dec r9
                Emit(0x49, 0x83, 0xF9, 0x00);            // cmp r9, 0
                EmitJccLocal(0xD, fracExtractExpLabel); // jge extract
                MarkLocalLabel(afterExtractExpLabel);
                EmitMovRegFromMem(Rax, plainFlagSlot);
                EmitRegReg(0x85, Rax, Rax);
                string plainModeLabel = NewLocalLabel("fmt-exp-plain");
                EmitJccLocal(0x5, plainModeLabel);       // jne plainMode
                // Exponential form: optional '.' + trimmed frac digits.
                EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, skipFracExpLabel);     // je skipFrac (scaled == 0)
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovRegImm64(Rdx, '.');
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);
                MarkLocalLabel(trimLoopExpLabel);
                EmitMovRegFromMem(Rax, ArrTmpSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, trimDoneExpLabel);     // je trimDone
                EmitMovRegFromMem(Rcx, ArrTmpSlot);
                Emit(0x48, 0xFF, 0xC9);                  // dec rcx
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitLoadByteAtIndex(Rdx, Rax, Rcx);
                Emit(0x80, 0xFA, (byte)'0');             // cmp dl, '0'
                EmitJccLocal(0x5, trimDoneExpLabel);     // jne trimDone
                EmitDecSlot("$arrTmp");
                EmitJmp(trimLoopExpLabel);
                MarkLocalLabel(trimDoneExpLabel);
                EmitXor32(Rax);
                EmitMovMemFromReg(remainingSlot, Rax);
                MarkLocalLabel(fracCopyExpLabel);
                EmitMovRegFromMem(Rax, remainingSlot);
                EmitMovRegFromMem(Rcx, ArrTmpSlot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, fracCopyDoneExpLabel); // jae copyDone
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitMovRegFromMem(Rcx, remainingSlot);
                EmitLoadByteAtIndex(Rdx, Rax, Rcx);
                EmitMovRegFromMem(Rax, bufSlot);
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);
                EmitIncSlot("$allIndex");
                EmitJmp(fracCopyExpLabel);
                MarkLocalLabel(fracCopyDoneExpLabel);
                MarkLocalLabel(skipFracExpLabel);
                // 'e' + exponent sign + digits
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovRegImm64(Rdx, 'e');
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);
                EmitMovRegFromMem(Rax, expSlot);
                EmitRegReg(0x85, Rax, Rax);
                string expPosLabel = NewLocalLabel("fmt-exp-pos");
                EmitJccLocal(0xD, expPosLabel);          // jge pos ('+')
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovRegImm64(Rdx, '-');
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);
                EmitMovRegFromMem(Rax, expSlot);
                Emit(0x48, 0xF7, 0xD8);                  // neg rax
                EmitJmp(expBuildDoneLabel);
                MarkLocalLabel(expPosLabel);
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovRegImm64(Rdx, '+');
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);
                EmitMovRegFromMem(Rax, expSlot);
                MarkLocalLabel(expBuildDoneLabel);
                EmitMovMemFromReg(remainingSlot, Rax);   // |exp|
                EmitMovRegImm64(R9, 63);
                MarkLocalLabel(expExtractLabel);
                EmitMovRegFromMem(Rax, remainingSlot);
                Emit(0x48, 0x31, 0xD2);
                EmitMovRegImm64(Rcx, 10);
                Emit(0x48, 0xF7, 0xF1);                  // div rcx
                EmitMovMemFromReg(remainingSlot, Rax);
                Emit(0x48, 0x83, 0xC2, 0x30);
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitStoreByteAtIndex(Rax, R9, Rdx);
                Emit(0x49, 0xFF, 0xC9);                  // dec r9
                EmitMovRegFromMem(Rax, remainingSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x5, expExtractLabel);      // jne extract
                MarkLocalLabel(expCopyLoopLabel);
                Emit(0x4D, 0x83, 0xF9, 0x3F);            // cmp r9, 63
                EmitJccLocal(0x3, expCopyDoneLabel);     // jae done
                Emit(0x49, 0xFF, 0xC1);                  // inc r9
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitLoadByteAtIndex(Rdx, Rax, R9);
                EmitMovRegFromMem(Rax, bufSlot);
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);
                EmitJmp(expCopyLoopLabel);
                MarkLocalLabel(expCopyDoneLabel);
                EmitJmp(buildDoneCommonLabel);
                MarkLocalLabel(plainModeLabel);
                // Plain form: all frac digits (no dot), then zero-pad to exp+1 digits.
                EmitXor32(Rax);
                EmitMovMemFromReg(remainingSlot, Rax);
                string plainCopyLoopLabel = NewLocalLabel("fmt-exp-plaincopy");
                string plainCopyDoneLabel = NewLocalLabel("fmt-exp-plaincopydone");
                MarkLocalLabel(plainCopyLoopLabel);
                EmitMovRegFromMem(Rax, remainingSlot);
                EmitMovRegFromMem(Rcx, ArrTmpSlot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, plainCopyDoneLabel);   // jae copyDone
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitMovRegFromMem(Rcx, remainingSlot);
                EmitLoadByteAtIndex(Rdx, Rax, Rcx);
                EmitMovRegFromMem(Rax, bufSlot);
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);
                EmitIncSlot("$allIndex");
                EmitJmp(plainCopyLoopLabel);
                MarkLocalLabel(plainCopyDoneLabel);
                // target cursor = exp + 1 + negFlag (sign char already counted in r8)
                EmitMovRegFromMem(Rax, expSlot);
                EmitMovRegFromMem(Rcx, cursorNegSlot);
                EmitRegReg(0x01, Rax, Rcx);
                Emit(0x48, 0xFF, 0xC0);                  // inc rax (exp+1+neg)
                EmitMovMemFromReg(SlotOffset("$strSearchLen"), Rax);
                MarkLocalLabel(plainPadLoopLabel);
                EmitRegReg(0x89, Rax, R8);               // mov rax, r8 (cursor)
                EmitMovRegFromMem(Rcx, SlotOffset("$strSearchLen"));
                EmitRegReg(0x39, Rax, Rcx);              // cmp cursor, target
                EmitJccLocal(0x3, plainPadDoneLabel);    // jae padDone
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovRegImm64(Rdx, '0');
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);
                EmitJmp(plainPadLoopLabel);
                MarkLocalLabel(plainPadDoneLabel);
                MarkLocalLabel(buildDoneCommonLabel);
                // NUL-terminate, record length, verify round-trip via strtod.
                EmitMovRegFromMem(Rax, bufSlot);
                EmitXor32(Rdx);
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                EmitRegReg(0x89, Rax, R8);
                EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
                EmitMovRegFromMem(Rcx, bufSlot);
                EmitXor32(Rdx);
                Emit(0x48, 0x83, 0xEC, 0x20);
                EmitBinderCall("strtod");
                Emit(0x48, 0x83, 0xC4, 0x20);
                Emit(0x66, Rex(w: true), 0x0F, 0x7E, ModRm(3, 0, Rax)); // movq rax, xmm0
                EmitMovRegFromMem(Rcx, SlotOffset("$fsSize"));
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x4, matchExpLabel);        // je match
                EmitJmp(precFailExpLabel);
                MarkLocalLabel(matchExpLabel);
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                EmitJmp(candDoneLabel);
                MarkLocalLabel(precFailExpLabel);
                EmitIncSlot("$strJ");
                EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
                EmitMovRegImm64(Rcx, 18);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x2, precLoopExpLabel);     // jb precLoop (prec < 18)
                // Fallback: last built candidate (prec17, or prec16 on carry) stands.
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            }
            MarkLocalLabel(candDoneLabel);
        }


        /// <summary>Convert ASCII bytes at $pathSeg[0..$pathTotal) to a runtime
        /// string stored in destSlot.</summary>
        private void EmitAsciiBufferToRuntimeString(int destSlot)
        {
            EmitMovRegFromMem(Rdx, SlotOffset("$pathTotal"));
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12);             // add rdx, 18
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$pathBase"), Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathTotal"));
            EmitMovMemDispFromReg(0, Rax, Rcx);       // header[0] = chars
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);       // header[8] = bytes
            // MultiByteToWideChar(65001, 0, ascii, len, wide+16, len)
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(R9, SlotOffset("$pathTotal"));
            EmitMovRegFromMem(Rax, SlotOffset("$pathBase"));
            Emit(0x48, 0x83, 0xC0, 0x10);             // add rax, 16
            EmitMovRegFromMem(R10, SlotOffset("$pathTotal"));
            EmitSubRsp(48);
            EmitMovMemFromReg(32, Rax);
            EmitMovMemFromReg(40, R10);
            EmitBinderCall("MultiByteToWideChar");
            EmitAddRsp(48);
            EmitMovRegFromMem(Rax, SlotOffset("$pathBase"));
            EmitMovMemFromReg(destSlot, Rax);
        }

        /// <summary>
        /// console.log(string) via GetStdHandle + WideCharToMultiByte (UTF-8) +
        /// WriteFile, then a newline â€” the path that works for real consoles
        /// and redirected pipes alike (TR-022).
        /// </summary>
        private void EmitConsoleLog(IrInstruction instruction, bool stderr = false, bool newline = true, bool returnTrue = false)
        {
            if (instruction.Arguments.Count == 0)
                throw Unsupported("$nodeConsoleLog (no arguments)", instruction);
            // Handle in $fsHandle: per-argument conversion uses $concatL as a
            // scratch temp (double formatter), which must not destroy it.
            int handleSlot = SlotOffset("$fsHandle");
            int bufSlot = SlotOffset("$utf8Buf");
            int writtenSlot = SlotOffset("$utf8Len");

            // handle = GetStdHandle(STD_OUTPUT_HANDLE = -11 / STD_ERROR_HANDLE = -12)
            EmitMovRegImm64(Rcx, stderr ? -12 : -11);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetStdHandle");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovMemFromReg(handleSlot, Rax);

            for (int argIndex = 0; argIndex < instruction.Arguments.Count; argIndex++)
            {
            IrOperand arg = instruction.Arguments[argIndex].Operand;
            if (!IsStringOperand(arg))
            {
                // Non-string values convert via ToString first (TR-038).
                EmitConvertToString(arg, SlotOffset("$concatR"), instruction);
                arg = IrOperand.Variable("$concatR");
            }
            if (argIndex > 0)
            {
                // Separator: WriteFile(handle, " "+16, 1, &written, NULL)
                EmitLeaString(Rax, internStringBlob(" "));
                EmitRegReg(0x89, Rdx, Rax);
                Emit(0x48, 0x83, 0xC2, 0x10);
                EmitMovRegImm64(R8, 1);
                EmitMovRegFromMem(Rcx, handleSlot);
                EmitLeaRegRspDisp(R9, writtenSlot);
                EmitSubRsp(48);
                EmitXor32(Rax);
                EmitMovMemFromReg(32, Rax);
                EmitBinderCall("WriteFile");
                EmitAddRsp(48);
            }

            // capacity = len*4 + 4 in rdx; buffer = VirtualAlloc(0, capacity, ...)
            LoadIntOperand(arg, Rax, "$nodeConsoleLog");
            EmitMovRegFromMemDisp(Rdx, Rax, 0); // rdx = char length
            EmitRegReg(0x01, Rdx, Rdx);         // rdx *= 2
            EmitRegReg(0x01, Rdx, Rdx);         // rdx *= 4
            Emit(0x48, 0x83, 0xC2, 0x04);       // add rdx, 4
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();          // rax = buffer
            EmitMovMemFromReg(bufSlot, Rax);

            // bytesWritten = WideCharToMultiByte(65001, 0, str+16, len, buf, capacity, NULL, NULL)
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            LoadIntOperand(arg, R8, "$nodeConsoleLog");
            EmitMovRegFromMemDisp(R9, R8, 0);   // r9 = char length
            Emit(0x49, 0x83, 0xC0, 0x10);       // add r8, 16 (data offset; REX.W+B)
            EmitMovRegFromMem(Rax, bufSlot);    // rax = dst buffer (stack arg 5)
            // capacity = len*4+4 recomputed into r10 from r9 before the call:
            EmitRegReg(0x89, R10, R9);          // mov r10, r9
            EmitRegReg(0x01, R10, R10);
            EmitRegReg(0x01, R10, R10);
            Emit(0x49, 0x83, 0xC2, 0x04);       // add r10, 4
            EmitSubRsp(80);
            EmitMovMemFromReg(32, Rax);         // stack arg5 = dst buffer
            EmitMovMemFromReg(40, R10);         // stack arg6 = capacity
            EmitXor32(Rax);
            EmitMovMemFromReg(48, Rax);         // stack arg7 = NULL
            EmitMovMemFromReg(56, Rax);         // stack arg8 = NULL
            EmitBinderCall("WideCharToMultiByte");
            EmitAddRsp(80);
            // rax = byte count written (DWORD zero-extended by the callee)

            // WriteFile(handle, buf, byteCount, &written, NULL)
            EmitRegReg(0x89, R8, Rax);          // mov r8, rax (bytes to write)
            EmitMovRegFromMem(Rdx, bufSlot);
            EmitMovRegFromMem(Rcx, handleSlot);
            EmitLeaRegRspDisp(R9, writtenSlot);
            EmitSubRsp(48);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);         // stack arg5 = overlapped NULL
            EmitBinderCall("WriteFile");
            EmitAddRsp(48);
            }

            if (newline)
            {
                // Newline: WriteFile(handle, "\n"+16, 1, &written, NULL)
                EmitLeaString(Rax, internStringBlob(DecodeJsString("\\n")));
                EmitRegReg(0x89, Rdx, Rax);
                Emit(0x48, 0x83, 0xC2, 0x10);       // add rdx, 16
                EmitMovRegImm64(R8, 1);
                EmitMovRegFromMem(Rcx, handleSlot);
                EmitLeaRegRspDisp(R9, writtenSlot);
                EmitSubRsp(48);
                EmitXor32(Rax);
                EmitMovMemFromReg(32, Rax);
                EmitBinderCall("WriteFile");
                EmitAddRsp(48);
            }

            if (instruction.Result is not null)
            {
                // console.* returns undefined; stream writes return true.
                if (returnTrue) EmitMovRegImm64(Rax, 1);
                else EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>Ambient fs sequences (TR-023): runtime strings are UTF-16LE with a
        /// 16-byte header, so Win32 wide APIs take path+16 directly. Sync/promises
        /// failures trap (ud2, the unhandled-throw equivalent); the callback read
        /// reports failure through the $fsErr slot instead.</summary>
        // ---------- path module (TR-024, win32 semantics) ----------
        // Both '/' and '\\' are separators; join normalizes output separators
        // to '\\', dirname/basename preserve interior characters (Node win32).

    }
}
