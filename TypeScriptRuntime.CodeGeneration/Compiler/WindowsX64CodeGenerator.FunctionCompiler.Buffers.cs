// <summary>
// WindowsX64CodeGenerator.FunctionCompiler.Buffers.cs — Buffer support
//
// Part of the FunctionCompiler partial class: Buffer.alloc/from (utf8,
// hex, base64, byte arrays), byte-length queries, isBuffer, and
// toString(enc) conversions. Buffer layout: header[0]=byte length,
// header[8]=BufferMagic, payload at +16 (see Objects).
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
        private void EmitBufferCall(IrInstruction instruction, string target)
        {
            switch (target)
            {
                case "$nodeBufferFrom": EmitBufferFrom(instruction); break;
                case "$nodeBufferByteLength": EmitBufferByteLength(instruction); break;
                case "$nodeBufferIsBuffer": EmitBufferIsBuffer(instruction); break;
                case "$nodeBufferAlloc": EmitBufferAlloc(instruction); break;
                default: throw Unsupported(target, instruction);
            }
        }

        /// <summary>Allocate a buffer-shaped block of [lenSlot] bytes into
        /// resultSlot (header[0] = length, header[8] = magic, payload zeroed).</summary>
        private void EmitAllocBufferSized(int lenSlot, int resultSlot)
        {
            EmitMovRegFromMem(Rdx, lenSlot);
            Emit(0x48, 0x83, 0xC2, 0x10); // add rdx, 16
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(resultSlot, Rax);
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitMovRegImm64(Rcx, BufferMagic);
            EmitMovMemDispFromReg(8, Rax, Rcx);
        }

        private void EmitBufferFrom(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            string trapLabel = NewLocalLabel("buf-from-trap");
            string notStringLabel = NewLocalLabel("buf-from-notstring");
            string doneLabel = NewLocalLabel("buf-from-done");
            EmitJumpIfNotStringShaped(notStringLabel);
            switch (BufferEncodingOf(instruction))
            {
                case "hex": EmitBufferFromHex(resultSlot); break;
                case "base64": EmitBufferFromBase64(resultSlot); break;
                default: EmitBufferFromUtf8(resultSlot); break;
            }
            EmitJmp(doneLabel);
            // Array input (residual cleanup): copy each element's low byte.
            MarkLocalLabel(notStringLabel);
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitJumpIfNotHeapShaped(trapLabel);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(StrNum2Slot, Rcx); // element count
            EmitAllocBufferSized(StrNum2Slot, resultSlot);
            EmitXor32(Rax);
            EmitMovMemFromReg(StrNumSlot, Rax); // i = 0
            string loopLabel = NewLocalLabel("buf-from-arr-loop");
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMem(Rcx, StrNumSlot);
            EmitMovRegFromMemDisp(Rdx, Rax, 0);
            EmitRegReg(0x39, Rcx, Rdx); // cmp i, count
            EmitJccLocal(0x3, doneLabel); // jae done
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMem(Rcx, StrNumSlot);
            Emit(0x0F, 0xB6, 0x94, 0xC8); EmitInt32(16); // movzx edx, byte [rax+rcx*8+16]
            EmitMovRegFromMem(Rax, resultSlot);
            Emit(0x88, 0x94, 0x08); EmitInt32(16);       // mov [rax+rcx+16], dl
            EmitIncSlot("$strNum");
            EmitJmp(loopLabel);
            MarkLocalLabel(trapLabel);
            Emit(0x0F, 0x0B); // ud2: Buffer.from on a non-string/non-array value
            MarkLocalLabel(doneLabel);
        }

        private void EmitBufferFromUtf8(int resultSlot)
        {
            // required = WideCharToMultiByte(65001, 0, src+16, chars, NULL, 0, NULL, NULL)
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(R9, Rax, 0);
            EmitMovRegFromMem(R8, StrArgSlot);
            Emit(0x49, 0x83, 0xC0, 0x10); // add r8, 16
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitSubRsp(80);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);
            EmitMovMemFromReg(40, Rax);
            EmitMovMemFromReg(48, Rax);
            EmitMovMemFromReg(56, Rax);
            EmitBinderCall("WideCharToMultiByte");
            EmitAddRsp(80);
            Emit(0x89, 0xC0); // mov eax, eax
            EmitMovMemFromReg(StrNum2Slot, Rax); // byteLen
            EmitAllocBufferSized(StrNum2Slot, resultSlot);
            // bytes = WideCharToMultiByte(65001, 0, src+16, chars, buf+16, byteLen, NULL, NULL)
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(R9, Rax, 0);
            EmitMovRegFromMem(R8, StrArgSlot);
            Emit(0x49, 0x83, 0xC0, 0x10);
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitMovRegFromMem(R10, resultSlot);
            Emit(0x49, 0x83, 0xC2, 0x10); // add r10, 16
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitSubRsp(80);
            EmitMovMemFromReg(32, R10);
            EmitMovMemFromReg(40, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(48, Rax);
            EmitMovMemFromReg(56, Rax);
            EmitBinderCall("WideCharToMultiByte");
            EmitAddRsp(80);
        }

        /// <summary>Shared loop head for hex/base64 decoding: jumps to done
        /// when i ($strNum) reaches the source char length.</summary>
        private void EmitBufferDecodeLoopHead(string doneLabel)
        {
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovRegFromMem(Rdx, StrNumSlot);
            EmitRegReg(0x39, Rdx, Rcx); // cmp i, charLen
            EmitJccLocal(0x3, doneLabel); // jae done
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMem(Rcx, StrNumSlot);
            EmitLoadCharWord(Rdx, Rax, Rcx); // dx = src[i]
        }

        private void EmitBufferFromHex(int resultSlot)
        {
            // Over-allocate charLen bytes; headers shrink to the written count.
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(SlotOffset("$pathIdx"), Rcx);
            EmitAllocBufferSized(SlotOffset("$pathIdx"), resultSlot);
            EmitXor32(Rax);
            EmitMovMemFromReg(StrNumSlot, Rax);   // i = 0
            EmitMovMemFromReg(StrNum2Slot, Rax);  // written = 0
            EmitMovMemFromReg(ArrTmpSlot, Rax);   // pending nibble = 0
            EmitMovMemFromReg(ArrTmp2Slot, Rax);  // hasNibble = 0
            string loopLabel = NewLocalLabel("buf-hex-loop");
            string doneLabel = NewLocalLabel("buf-hex-done");
            string skipLabel = NewLocalLabel("buf-hex-skip");
            string digitLabel = NewLocalLabel("buf-hex-digit");
            string upperLabel = NewLocalLabel("buf-hex-upper");
            string lowerLabel = NewLocalLabel("buf-hex-lower");
            string haveLabel = NewLocalLabel("buf-hex-have");
            string havePendingLabel = NewLocalLabel("buf-hex-pending");
            string nextLabel = NewLocalLabel("buf-hex-next");
            MarkLocalLabel(loopLabel);
            EmitBufferDecodeLoopHead(doneLabel);
            Emit(0x66, 0x83, 0xFA, 0x30); EmitJccLocal(0x2, skipLabel);   // cmp dx,'0'; jb skip
            Emit(0x66, 0x83, 0xFA, 0x39); EmitJccLocal(0x6, digitLabel);  // cmp dx,'9'; jbe digit
            Emit(0x66, 0x83, 0xFA, 0x41); EmitJccLocal(0x2, skipLabel);   // cmp dx,'A'; jb skip
            Emit(0x66, 0x83, 0xFA, 0x46); EmitJccLocal(0x6, upperLabel);  // cmp dx,'F'; jbe upper
            Emit(0x66, 0x83, 0xFA, 0x61); EmitJccLocal(0x2, skipLabel);   // cmp dx,'a'; jb skip
            Emit(0x66, 0x83, 0xFA, 0x66); EmitJccLocal(0x6, lowerLabel);  // cmp dx,'f'; jbe lower
            EmitJmp(skipLabel);
            MarkLocalLabel(digitLabel);
            Emit(0x66, 0x83, 0xEA, 0x30); EmitJmp(haveLabel);             // sub dx, '0'
            MarkLocalLabel(upperLabel);
            Emit(0x66, 0x83, 0xEA, 0x37); EmitJmp(haveLabel);             // sub dx, 55
            MarkLocalLabel(lowerLabel);
            Emit(0x66, 0x83, 0xEA, 0x57);                                  // sub dx, 87
            MarkLocalLabel(haveLabel);
            EmitMovRegFromMem(Rax, ArrTmp2Slot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, havePendingLabel);                          // jne havePending
            EmitMovMemFromReg(ArrTmpSlot, Rdx);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(ArrTmp2Slot, Rax);
            EmitJmp(nextLabel);
            MarkLocalLabel(havePendingLabel);
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            Emit(0x48, 0xC1, 0xE0, 0x04);                                 // shl rax, 4
            EmitRegReg(0x09, Rax, Rdx);                                   // or rax, rdx
            EmitRegReg(0x89, Rdx, Rax);                                   // mov rdx, rax
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, StrNum2Slot);
            Emit(0x88, 0x94, 0x08); EmitInt32(16);                        // mov [rax+rcx+16], dl
            EmitIncSlot("$strNum2");
            EmitXor32(Rax);
            EmitMovMemFromReg(ArrTmp2Slot, Rax);
            EmitJmp(nextLabel);
            MarkLocalLabel(skipLabel);
            MarkLocalLabel(nextLabel);
            EmitIncSlot("$strNum");
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, StrNum2Slot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitMovRegImm64(Rcx, BufferMagic);
            EmitMovMemDispFromReg(8, Rax, Rcx);
        }

        private void EmitBufferFromBase64(int resultSlot)
        {
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(SlotOffset("$pathIdx"), Rcx);
            EmitAllocBufferSized(SlotOffset("$pathIdx"), resultSlot);
            EmitXor32(Rax);
            EmitMovMemFromReg(StrNumSlot, Rax);   // i = 0
            EmitMovMemFromReg(StrNum2Slot, Rax);  // written = 0
            EmitMovMemFromReg(ArrTmpSlot, Rax);   // acc = 0
            EmitMovMemFromReg(ArrTmp2Slot, Rax);  // bits = 0
            string loopLabel = NewLocalLabel("buf-b64-loop");
            string doneLabel = NewLocalLabel("buf-b64-done");
            string skipLabel = NewLocalLabel("buf-b64-skip");
            string plusLabel = NewLocalLabel("buf-b64-plus");
            string slashLabel = NewLocalLabel("buf-b64-slash");
            string digitLabel = NewLocalLabel("buf-b64-digit");
            string upperLabel = NewLocalLabel("buf-b64-upper");
            string lowerLabel = NewLocalLabel("buf-b64-lower");
            string haveLabel = NewLocalLabel("buf-b64-have");
            string nextLabel = NewLocalLabel("buf-b64-next");
            MarkLocalLabel(loopLabel);
            EmitBufferDecodeLoopHead(doneLabel);
            Emit(0x66, 0x83, 0xFA, 0x2B); EmitJccLocal(0x4, plusLabel);   // cmp dx,'+'; je plus
            Emit(0x66, 0x83, 0xFA, 0x2F); EmitJccLocal(0x4, slashLabel);  // cmp dx,'/'; je slash
            Emit(0x66, 0x83, 0xFA, 0x30); EmitJccLocal(0x2, skipLabel);   // cmp dx,'0'; jb skip
            Emit(0x66, 0x83, 0xFA, 0x39); EmitJccLocal(0x6, digitLabel);  // cmp dx,'9'; jbe digit
            Emit(0x66, 0x83, 0xFA, 0x41); EmitJccLocal(0x2, skipLabel);   // cmp dx,'A'; jb skip (incl '=')
            Emit(0x66, 0x83, 0xFA, 0x5A); EmitJccLocal(0x6, upperLabel);  // cmp dx,'Z'; jbe upper
            Emit(0x66, 0x83, 0xFA, 0x61); EmitJccLocal(0x2, skipLabel);   // cmp dx,'a'; jb skip
            Emit(0x66, 0x83, 0xFA, 0x7A); EmitJccLocal(0x6, lowerLabel);  // cmp dx,'z'; jbe lower
            EmitJmp(skipLabel);
            MarkLocalLabel(plusLabel);
            Emit(0x66, 0xBA, 0x3E, 0x00); EmitJmp(haveLabel);             // mov dx, 62
            MarkLocalLabel(slashLabel);
            Emit(0x66, 0xBA, 0x3F, 0x00); EmitJmp(haveLabel);             // mov dx, 63
            MarkLocalLabel(digitLabel);
            Emit(0x66, 0x83, 0xC2, 0x04); EmitJmp(haveLabel);             // add dx, 4
            MarkLocalLabel(upperLabel);
            Emit(0x66, 0x83, 0xEA, 0x41); EmitJmp(haveLabel);             // sub dx, 'A'
            MarkLocalLabel(lowerLabel);
            Emit(0x66, 0x83, 0xEA, 0x47);                                  // sub dx, 71
            MarkLocalLabel(haveLabel);
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            Emit(0x48, 0xC1, 0xE0, 0x06);                                 // shl rax, 6
            EmitRegReg(0x09, Rax, Rdx);                                   // or rax, rdx
            EmitMovMemFromReg(ArrTmpSlot, Rax);
            EmitMovRegFromMem(Rax, ArrTmp2Slot);
            Emit(0x48, 0x83, 0xC0, 0x06);                                 // add rax, 6 (bits)
            EmitMovMemFromReg(ArrTmp2Slot, Rax);
            Emit(0x48, 0x83, 0xF8, 0x08);
            EmitJccLocal(0x2, nextLabel);                                 // jb next (bits < 8)
            Emit(0x48, 0x83, 0xE8, 0x08);                                 // sub rax, 8
            EmitMovMemFromReg(ArrTmp2Slot, Rax);
            EmitRegReg(0x89, Rcx, Rax);                                   // mov rcx, rax (bits)
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            Emit(0x48, 0xD3, 0xE8);                                       // shr rax, cl
            Emit(0x48, 0x25); EmitInt32(0xFF);                            // and rax, 0xFF
            EmitRegReg(0x89, Rdx, Rax);                                   // mov rdx, rax
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, StrNum2Slot);
            Emit(0x88, 0x94, 0x08); EmitInt32(16);                        // mov [rax+rcx+16], dl
            EmitIncSlot("$strNum2");
            MarkLocalLabel(skipLabel);
            MarkLocalLabel(nextLabel);
            EmitIncSlot("$strNum");
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, StrNum2Slot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitMovRegImm64(Rcx, BufferMagic);
            EmitMovMemDispFromReg(8, Rax, Rcx);
        }

        private void EmitBufferByteLength(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(R9, Rax, 0);
            EmitMovRegFromMem(R8, StrArgSlot);
            Emit(0x49, 0x83, 0xC0, 0x10);
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitSubRsp(80);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);
            EmitMovMemFromReg(40, Rax);
            EmitMovMemFromReg(48, Rax);
            EmitMovMemFromReg(56, Rax);
            EmitBinderCall("WideCharToMultiByte");
            EmitAddRsp(80);
            Emit(0x89, 0xC0);
            EmitMovMemFromReg(resultSlot, Rax);
        }

        private void EmitBufferAlloc(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            string okLabel = NewLocalLabel("buf-alloc-ok");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, okLabel); // jge ok
            EmitXor32(Rax);
            MarkLocalLabel(okLabel);
            EmitMovMemFromReg(StrNum2Slot, Rax);
            EmitAllocBufferSized(StrNum2Slot, resultSlot);
        }

        private void EmitBufferIsBuffer(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            string zeroLabel = NewLocalLabel("buf-isbuf-zero");
            string doneLabel = NewLocalLabel("buf-isbuf-done");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitRegReg(0x89, Rcx, Rax);
            Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
            EmitJccLocal(0x5, zeroLabel); // jne zero (unaligned)
            EmitMovRegImm64(Rdx, 0x10000);
            EmitRegReg(0x39, Rax, Rdx);
            EmitJccLocal(0x2, zeroLabel); // jb zero (below heap range)
            EmitMovRegFromMemDisp(Rcx, Rax, 8);
            EmitMovRegImm64(Rdx, BufferMagic);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, zeroLabel); // jne zero (header8 != buffer magic)
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(resultSlot, Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(zeroLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(resultSlot, Rax);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Buffer.prototype.toString(enc) dispatch target (TR-043),
        /// reached from the method-call fallback for buffer-shaped receivers.
        /// The result register already holds the method result slot.</summary>
        private void EmitBufferToString(IrInstruction instruction, IrOperand obj)
        {
            if (instruction.Result is null) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            LoadIntOperand(obj, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            switch (BufferEncodingOf(instruction))
            {
                case "hex": EmitBufferToHex(resultSlot); break;
                case "base64": EmitBufferToBase64(resultSlot); break;
                default: EmitBufferToUtf8String(resultSlot); break;
            }
        }

        private void EmitBufferToUtf8String(int resultSlot)
        {
            // wide = VirtualAlloc(byteLen*2 + 18); chars = MultiByteToWideChar(...)
            EmitMovRegFromMem(Rdx, StrArgSlot);
            EmitMovRegFromMemDisp(Rdx, Rdx, 0);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12); // add rdx, 18
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(resultSlot, Rax);
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, StrArgSlot);
            Emit(0x49, 0x83, 0xC0, 0x10); // add r8, 16
            EmitMovRegFromMem(R9, StrArgSlot);
            EmitMovRegFromMemDisp(R9, R9, 0);
            EmitMovRegFromMem(Rax, resultSlot);
            Emit(0x48, 0x83, 0xC0, 0x10); // add rax, 16
            EmitMovRegFromMem(R10, StrArgSlot);
            EmitMovRegFromMemDisp(R10, R10, 0);
            EmitSubRsp(48);
            EmitMovMemFromReg(32, Rax);
            EmitMovMemFromReg(40, R10);
            EmitBinderCall("MultiByteToWideChar");
            EmitAddRsp(48);
            Emit(0x89, 0xC0);             // mov eax, eax (char count)
            EmitRegReg(0x89, Rdx, Rax);   // rdx = chars
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovMemDispFromReg(0, Rax, Rdx);
            EmitRegReg(0x01, Rdx, Rdx);
            EmitMovMemDispFromReg(8, Rax, Rdx);
        }

        private void EmitBufferToHex(int resultSlot)
        {
            // chars = byteLen*2 in $arrTmp2; byteLen in $strNum2
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(StrNum2Slot, Rcx);
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemFromReg(ArrTmp2Slot, Rcx); // outChars
            // alloc string: total = 16 + outChars*2 + 2
            EmitMovRegFromMem(Rdx, ArrTmp2Slot);
            Emit(0x48, 0xC1, 0xE2, 0x01); // shl rdx, 1
            Emit(0x48, 0x83, 0xC2, 0x12); // add rdx, 18
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(resultSlot, Rax);
            EmitMovRegFromMem(Rcx, ArrTmp2Slot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);
            EmitXor32(Rax);
            EmitMovMemFromReg(StrNumSlot, Rax); // i = 0
            string loopLabel = NewLocalLabel("buf-tohex-loop");
            string doneLabel = NewLocalLabel("buf-tohex-done");
            string hiDigitLabel = NewLocalLabel("buf-tohex-hidigit");
            string hiDoneLabel = NewLocalLabel("buf-tohex-hidone");
            string loDigitLabel = NewLocalLabel("buf-tohex-lodigit");
            string loDoneLabel = NewLocalLabel("buf-tohex-lodone");
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMem(Rcx, StrNumSlot);
            EmitMovRegFromMemDisp(Rdx, Rax, 0);
            EmitRegReg(0x39, Rcx, Rdx); // cmp i, byteLen... (rcx already i? reload below)
            EmitMovRegFromMem(Rcx, StrNumSlot);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x3, doneLabel); // jae done
            // byte -> $arrTmp
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMem(Rcx, StrNumSlot);
            Emit(0x0F, 0xB6, 0x94, 0x08); EmitInt32(16); // movzx edx, byte [rax+rcx+16]
            EmitMovMemFromReg(ArrTmpSlot, Rdx);
            // hi nibble char in r8
            EmitRegReg(0x89, R8, Rdx);
            Emit(0x49, 0xC1, 0xE8, 0x04); // shr r8, 4
            Emit(0x49, 0x83, 0xF8, 0x09); // cmp r8, 9
            EmitJccLocal(0x6, hiDigitLabel); // jbe hiDigit
            Emit(0x49, 0x83, 0xC0, 0x57); // add r8, 0x57
            EmitJmp(hiDoneLabel);
            MarkLocalLabel(hiDigitLabel);
            Emit(0x49, 0x83, 0xC0, 0x30); // add r8, 0x30
            MarkLocalLabel(hiDoneLabel);
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, StrNumSlot);
            Emit(0x48, 0xC1, 0xE1, 0x01); // shl rcx, 1
            EmitStoreCharWord(R8, Rax, Rcx);
            // lo nibble char in r8
            EmitMovRegFromMem(R8, ArrTmpSlot);
            Emit(0x49, 0x83, 0xE0, 0x0F); // and r8, 15
            Emit(0x49, 0x83, 0xF8, 0x09);
            EmitJccLocal(0x6, loDigitLabel);
            Emit(0x49, 0x83, 0xC0, 0x57);
            EmitJmp(loDoneLabel);
            MarkLocalLabel(loDigitLabel);
            Emit(0x49, 0x83, 0xC0, 0x30);
            MarkLocalLabel(loDoneLabel);
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, StrNumSlot);
            Emit(0x48, 0xC1, 0xE1, 0x01); // shl rcx, 1
            Emit(0x48, 0x83, 0xC1, 0x01); // inc rcx
            EmitStoreCharWord(R8, Rax, Rcx);
            EmitIncSlot("$strNum");
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Emit one base64 alphabet char for the 6-bit value in rax
        /// (0..63) at ($arrRes), advancing the out index.</summary>
        private void EmitBufferBase64StoreChar(int resultSlot, string outSlotName)
        {
            string upperLabel = NewLocalLabel("buf-b64e-upper");
            string lowerLabel = NewLocalLabel("buf-b64e-lower");
            string digitLabel = NewLocalLabel("buf-b64e-digit");
            string plusLabel = NewLocalLabel("buf-b64e-plus");
            string slashLabel = NewLocalLabel("buf-b64e-slash");
            string storeLabel = NewLocalLabel("buf-b64e-store");
            EmitRegReg(0x89, Rdx, Rax); // mov rdx, rax
            Emit(0x48, 0x83, 0xFA, 0x1A); EmitJccLocal(0x2, upperLabel); // cmp rdx,26; jb upper
            Emit(0x48, 0x83, 0xFA, 0x34); EmitJccLocal(0x2, lowerLabel); // cmp rdx,52; jb lower
            Emit(0x48, 0x83, 0xFA, 0x3E); EmitJccLocal(0x2, digitLabel); // cmp rdx,62; jb digit
            Emit(0x48, 0x83, 0xFA, 0x3F); EmitJccLocal(0x4, slashLabel); // cmp rdx,63; je slash
            EmitJmp(plusLabel);
            MarkLocalLabel(upperLabel);
            Emit(0x48, 0x83, 0xC2, 0x41); EmitJmp(storeLabel); // add rdx, 'A'
            MarkLocalLabel(lowerLabel);
            Emit(0x48, 0x83, 0xC2, 0x47); EmitJmp(storeLabel); // add rdx, 71
            MarkLocalLabel(digitLabel);
            Emit(0x48, 0x83, 0xEA, 0x34); // sub rdx, 52
            Emit(0x48, 0x83, 0xC2, 0x30); EmitJmp(storeLabel); // add rdx, '0'
            MarkLocalLabel(plusLabel);
            EmitMovRegImm64(Rdx, 0x2B); EmitJmp(storeLabel); // '+'
            MarkLocalLabel(slashLabel);
            EmitMovRegImm64(Rdx, 0x2F); // '/'
            MarkLocalLabel(storeLabel);
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, SlotOffset(outSlotName));
            EmitStoreCharWord(Rdx, Rax, Rcx);
            EmitIncSlot(outSlotName);
        }

        private void EmitBufferToBase64(int resultSlot)
        {
            int outLenSlot = SlotOffset("$pathIdx");
            // outLen = ((byteLen+2)/3)*4
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 0);
            Emit(0x48, 0x83, 0xC0, 0x02); // add rax, 2
            EmitXor32(Rdx);
            EmitMovRegImm64(Rcx, 3);
            Emit(0x48, 0xF7, 0xF1);       // div rcx
            Emit(0x48, 0xC1, 0xE0, 0x02); // shl rax, 2
            EmitMovMemFromReg(outLenSlot, Rax);
            // alloc string: total = 16 + outLen*2 + 2
            EmitMovRegFromMem(Rdx, outLenSlot);
            Emit(0x48, 0xC1, 0xE2, 0x01);
            Emit(0x48, 0x83, 0xC2, 0x12);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(resultSlot, Rax);
            EmitMovRegFromMem(Rcx, outLenSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);
            EmitXor32(Rax);
            EmitMovMemFromReg(StrNumSlot, Rax);  // i = 0
            EmitMovMemFromReg(ArrTmpSlot, Rax);  // acc = 0
            EmitMovMemFromReg(ArrTmp2Slot, Rax); // bits = 0
            EmitMovMemFromReg(ArrResSlot, Rax);  // out = 0
            string loopLabel = NewLocalLabel("buf-b64e-loop");
            string emitLoopLabel = NewLocalLabel("buf-b64e-emit");
            string emitDoneLabel = NewLocalLabel("buf-b64e-emitdone");
            string finishLabel = NewLocalLabel("buf-b64e-finish");
            string padLoopLabel = NewLocalLabel("buf-b64e-padloop");
            string padDoneLabel = NewLocalLabel("buf-b64e-paddone");
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rdx, Rax, 0);
            EmitMovRegFromMem(Rcx, StrNumSlot);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x3, finishLabel); // jae finish
            // acc = (acc << 8) | byte[i]
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMem(Rcx, StrNumSlot);
            Emit(0x0F, 0xB6, 0x94, 0x08); EmitInt32(16); // movzx edx, byte [rax+rcx+16]
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            Emit(0x48, 0xC1, 0xE0, 0x08); // shl rax, 8
            EmitRegReg(0x09, Rax, Rdx);
            EmitMovMemFromReg(ArrTmpSlot, Rax);
            EmitMovRegFromMem(Rax, ArrTmp2Slot);
            Emit(0x48, 0x83, 0xC0, 0x08); // add rax, 8 (bits)
            EmitMovMemFromReg(ArrTmp2Slot, Rax);
            MarkLocalLabel(emitLoopLabel);
            EmitMovRegFromMem(Rax, ArrTmp2Slot);
            Emit(0x48, 0x83, 0xF8, 0x06); // cmp rax, 6
            EmitJccLocal(0x2, emitDoneLabel); // jb emitDone
            Emit(0x48, 0x83, 0xE8, 0x06); // sub rax, 6 (bits)
            EmitMovMemFromReg(ArrTmp2Slot, Rax);
            EmitRegReg(0x89, Rcx, Rax); // mov rcx, rax (bits)
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            Emit(0x48, 0xD3, 0xE8);     // shr rax, cl
            Emit(0x48, 0x83, 0xE0, 0x3F); // and rax, 63
            EmitBufferBase64StoreChar(resultSlot, "$arrRes");
            EmitJmp(emitLoopLabel);
            MarkLocalLabel(emitDoneLabel);
            EmitIncSlot("$strNum");
            EmitJmp(loopLabel);
            MarkLocalLabel(finishLabel);
            // leftover bits -> one final char
            EmitMovRegFromMem(Rax, ArrTmp2Slot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, padLoopLabel); // je padLoop (bits == 0)
            EmitMovRegImm64(Rcx, 6);
            EmitMovRegFromMem(Rax, ArrTmp2Slot);
            EmitRegReg(0x29, Rcx, Rax); // sub rcx, rax (6 - bits)
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            Emit(0x48, 0xD3, 0xE0);     // shl rax, cl
            Emit(0x48, 0x83, 0xE0, 0x3F); // and rax, 63
            EmitBufferBase64StoreChar(resultSlot, "$arrRes");
            MarkLocalLabel(padLoopLabel);
            EmitMovRegFromMem(Rax, ArrResSlot);
            Emit(0x48, 0x83, 0xE0, 0x03); // and rax, 3
            EmitJccLocal(0x4, padDoneLabel); // je padDone
            EmitMovRegImm64(Rdx, 0x3D); // '='
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, ArrResSlot);
            EmitStoreCharWord(Rdx, Rax, Rcx);
            EmitIncSlot("$arrRes");
            EmitJmp(padLoopLabel);
            MarkLocalLabel(padDoneLabel);
        }

    }
}
