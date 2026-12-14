// <summary>
// WindowsX64CodeGenerator.FunctionCompiler.FsStreams.cs — fs API & streams
//
// Part of the FunctionCompiler partial class: the fs-primitives provider
// (TR-060 — raw syscall-shaped ops behind stdlib/fs.ts; negative-errno
// failure contract, no Node policy), error-object construction shared
// with tls, and the generic dyn-stream kernel (createReadStream/
// createWriteStream objects, pump, pipe) shared with stdio streams.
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
        /// <summary>fs-primitives dispatch (TR-060): raw syscall-shaped ops
        /// behind stdlib/fs.ts. Uniform contract: success returns the op
        /// value; failure returns -(Win32 errno) and never throws — error
        /// shaping (code/message/path/syscall) is TypeScript's job.</summary>
        private void EmitFsPrimCall(IrInstruction instruction, string target)
        {
            switch (target)
            {
                case "$nodeFspOpen": EmitFspOpen(instruction); break;
                case "$nodeFspReadInto": EmitFspReadInto(instruction); break;
                case "$nodeFspWrite": EmitFspWrite(instruction); break;
                case "$nodeFspClose": EmitFspClose(instruction); break;
                case "$nodeFspStat": EmitFspStat(instruction); break;
                case "$nodeFspReaddir": EmitFspReaddir(instruction); break;
                case "$nodeFspMkdir": EmitFspMkdir(instruction); break;
                case "$nodeFspRemove": EmitFspRemove(instruction); break;
                case "$nodeFspExists": EmitFspExists(instruction); break;
                case "$nodeFspCreateReadStream": EmitFsCreateReadStream(instruction); break;
                case "$nodeFspCreateWriteStream": EmitFsCreateWriteStream(instruction); break;
                default: throw Unsupported(target, instruction);
            }
        }

        private int FspResultSlot(IrInstruction instruction, int argCount)
        {
            if (instruction.Result is null || instruction.Arguments.Count != argCount) throw Unsupported(instruction);
            return SlotOffset(instruction.Result);
        }

        /// <summary>Failure tail for prim ops: result = -(GetLastError()).
        /// Emit immediately after the failing binder call.</summary>
        private void EmitFspFailErrno(int resultSlot)
        {
            EmitSubRsp(32);
            EmitBinderCall("GetLastError");
            EmitAddRsp(32);
            Emit(0x89, 0xC0);                      // mov eax, eax (zero-extend DWORD)
            Emit(0x48, 0xF7, 0xD8);                // neg rax
            EmitMovMemFromReg(resultSlot, Rax);
        }

        /// <summary>open(path, mode): mode 0 = read existing, 1 = write
        /// truncate, 2 = append. Returns handle, or -errno on failure.</summary>
        private void EmitFspOpen(IrInstruction instruction)
        {
            int resultSlot = FspResultSlot(instruction, 2);
            IrOperand path = instruction.Arguments[0].Operand;
            int modeSlot = SlotOffset("$fsSize");
            string readLabel = NewLocalLabel("fsp-open-read");
            string writeLabel = NewLocalLabel("fsp-open-write");
            string appendLabel = NewLocalLabel("fsp-open-append");
            string openedLabel = NewLocalLabel("fsp-opened");
            string doneLabel = NewLocalLabel("fsp-open-done");
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(modeSlot, Rax);
            EmitCmpRegImm8ForHttp(Rax, 1);
            EmitJccLocal(0x4, writeLabel);         // je write
            EmitCmpRegImm8ForHttp(Rax, 2);
            EmitJccLocal(0x4, appendLabel);        // je append
            EmitJmp(readLabel);
            MarkLocalLabel(readLabel);
            EmitCreateFileWCall(path, unchecked((long)0x80000000), shareMode: 1, disposition: 3);
            EmitJmp(openedLabel);
            MarkLocalLabel(writeLabel);
            EmitCreateFileWCall(path, 0x40000000, shareMode: 0, disposition: 2);
            EmitJmp(openedLabel);
            MarkLocalLabel(appendLabel);
            EmitCreateFileWCall(path, 0x0004, shareMode: 1, disposition: 4);
            MarkLocalLabel(openedLabel);
            Emit(0x48, 0x83, 0xF8, 0xFF);          // cmp rax, -1 (INVALID_HANDLE_VALUE)
            string okLabel = NewLocalLabel("fsp-open-ok");
            EmitJccLocal(0x5, okLabel);            // jne ok
            EmitFspFailErrno(resultSlot);
            EmitJmp(doneLabel);
            MarkLocalLabel(okLabel);
            EmitMovMemFromReg(resultSlot, Rax);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Park (handle, buffer, offset, length) args and verify
        /// the buffer carries BufferMagic; on mismatch park -87 and jump
        /// to doneLabel. Returns the scratch slots via out params.</summary>
        private void EmitFspParkBufferArgs(IrInstruction instruction, int resultSlot, string okLabel, string doneLabel,
            out int handleSlot, out int bufSlot, out int lenSlot)
        {
            handleSlot = SlotOffset("$fsHandle");
            bufSlot = SlotOffset("$pathSeg");
            lenSlot = SlotOffset("$arrLen");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(handleSlot, Rax);
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(bufSlot, Rax);
            LoadIntOperand(instruction.Arguments[3].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(lenSlot, Rax);
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 8);
            EmitMovRegImm64(Rdx, BufferMagic);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x4, okLabel);            // je ok (Buffer magic)
            EmitMovRegImm64(Rax, -87);
            EmitMovMemFromReg(resultSlot, Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(okLabel);
        }

        /// <summary>readInto(handle, buffer, offset, length) → bytes read
        /// (0 at EOF), or -errno.</summary>
        private void EmitFspReadInto(IrInstruction instruction)
        {
            int resultSlot = FspResultSlot(instruction, 4);
            int writtenSlot = SlotOffset("$utf8Len");
            string okBuf = NewLocalLabel("fsp-read-okbuf");
            string okLabel = NewLocalLabel("fsp-read-ok");
            string doneLabel = NewLocalLabel("fsp-read-done");
            EmitFspParkBufferArgs(instruction, resultSlot, okBuf, doneLabel,
                out int handleSlot, out int bufSlot, out int lenSlot);
            // ReadFile(handle, buf+16+offset, length, &written, NULL)
            EmitMovRegFromMem(Rcx, handleSlot);
            EmitMovRegFromMem(Rdx, bufSlot);
            Emit(0x48, 0x83, 0xC2, 0x10);          // +16 header
            LoadIntOperand(instruction.Arguments[2].Operand, Rax, OperationName(instruction));
            EmitRegReg(0x01, Rdx, Rax);            // + offset
            EmitMovRegFromMem(R8, lenSlot);
            EmitLeaRegRspDisp(R9, writtenSlot);
            EmitSubRsp(48);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);            // overlapped NULL
            EmitBinderCall("ReadFile");
            EmitAddRsp(48);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, okLabel);            // jne ok (BOOL != 0)
            EmitFspFailErrno(resultSlot);
            EmitJmp(doneLabel);
            MarkLocalLabel(okLabel);
            EmitMovRegFromMem(Rax, writtenSlot);
            Emit(0x89, 0xC0);                      // mov eax, eax (DWORD count)
            EmitMovMemFromReg(resultSlot, Rax);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>write(handle, buffer, offset, length) → bytes written
        /// (short writes allowed; caller loops), or -errno.</summary>
        private void EmitFspWrite(IrInstruction instruction)
        {
            int resultSlot = FspResultSlot(instruction, 4);
            int writtenSlot = SlotOffset("$utf8Len");
            string okBuf = NewLocalLabel("fsp-write-okbuf");
            string okLabel = NewLocalLabel("fsp-write-ok");
            string doneLabel = NewLocalLabel("fsp-write-done");
            EmitFspParkBufferArgs(instruction, resultSlot, okBuf, doneLabel,
                out int handleSlot, out int bufSlot, out int lenSlot);
            // WriteFile(handle, buf+16+offset, length, &written, NULL)
            EmitMovRegFromMem(Rcx, handleSlot);
            EmitMovRegFromMem(Rdx, bufSlot);
            Emit(0x48, 0x83, 0xC2, 0x10);          // +16 header
            LoadIntOperand(instruction.Arguments[2].Operand, Rax, OperationName(instruction));
            EmitRegReg(0x01, Rdx, Rax);            // + offset
            EmitMovRegFromMem(R8, lenSlot);
            EmitLeaRegRspDisp(R9, writtenSlot);
            EmitSubRsp(48);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);            // overlapped NULL
            EmitBinderCall("WriteFile");
            EmitAddRsp(48);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, okLabel);            // jne ok
            EmitFspFailErrno(resultSlot);
            EmitJmp(doneLabel);
            MarkLocalLabel(okLabel);
            EmitMovRegFromMem(Rax, writtenSlot);
            Emit(0x89, 0xC0);                      // mov eax, eax (DWORD count)
            EmitMovMemFromReg(resultSlot, Rax);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>close(handle) → 1.</summary>
        private void EmitFspClose(IrInstruction instruction)
        {
            int resultSlot = FspResultSlot(instruction, 1);
            int handleSlot = SlotOffset("$fsHandle");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(handleSlot, Rax);
            EmitCloseFsHandle(handleSlot);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(resultSlot, Rax);
        }

        /// <summary>stat(path) → {size, attrs, mtLo, mtHi} dyn object
        /// (raw WIN32_FILE_ATTRIBUTE_DATA fields), or -errno.</summary>
        private void EmitFspStat(IrInstruction instruction)
        {
            int resultSlot = FspResultSlot(instruction, 1);
            IrOperand path = instruction.Arguments[0].Operand;
            int bufSlot = SlotOffset("$utf8Buf");
            int tmpSlot = SlotOffset("$fsSize");
            string errLabel = NewLocalLabel("fsp-stat-error");
            string doneLabel = NewLocalLabel("fsp-stat-done");
            EmitMovRegImm64(Rdx, 64);
            EmitFsAllocScratch(bufSlot);
            LoadIntOperand(path, Rcx, OperationName(instruction));
            Emit(0x48, 0x83, 0xC1, 0x10);          // path+16
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, bufSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetFileAttributesExW");
            EmitAddRsp(32);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, errLabel);           // je error (BOOL == 0)
            EmitAllocRaw(0, 0, 32);
            EmitMovMemFromReg(resultSlot, Rax);
            // attrs (dword @+0)
            EmitMovRegFromMem(Rdx, bufSlot);
            Emit(0x8B, 0x02);                      // mov eax, [rdx]
            EmitMovMemFromReg(tmpSlot, Rax);
            EmitFsDynStore(resultSlot, "attrs", tmpSlot);
            // size = low | high<<32 (@+32 low, @+28 high)
            EmitMovRegFromMem(Rdx, bufSlot);
            Emit(0x8B, 0x82); EmitInt32(32);       // mov eax, [rdx+32]
            Emit(0x8B, 0x92); EmitInt32(28);       // mov edx, [rdx+28]
            Emit(0x48, 0xC1, 0xE2, 0x20);          // shl rdx, 32
            EmitRegReg(0x09, Rax, Rdx);            // or rax, rdx
            EmitMovMemFromReg(tmpSlot, Rax);
            EmitFsDynStore(resultSlot, "size", tmpSlot);
            // ftLastWriteTime low @+20, high @+24
            EmitMovRegFromMem(Rdx, bufSlot);
            Emit(0x8B, 0x82); EmitInt32(20);
            EmitMovMemFromReg(tmpSlot, Rax);
            EmitFsDynStore(resultSlot, "mtLo", tmpSlot);
            EmitMovRegFromMem(Rdx, bufSlot);
            Emit(0x8B, 0x82); EmitInt32(24);
            EmitMovMemFromReg(tmpSlot, Rax);
            EmitFsDynStore(resultSlot, "mtHi", tmpSlot);
            EmitJmp(doneLabel);
            MarkLocalLabel(errLabel);
            EmitFspFailErrno(resultSlot);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>readdir(path) → string[] of entry names ("." / ".."
        /// skipped), or -errno. Two-pass count+fill like the former
        /// EmitFsReaddir; empty-dir vs missing-dir disambiguation is the
        /// caller's (stat) job in TS.</summary>
        private void EmitFspReaddir(IrInstruction instruction)
        {
            int resultSlot = FspResultSlot(instruction, 1);
            IrOperand path = instruction.Arguments[0].Operand;
            int findSlot = SlotOffset("$utf8Buf");
            int patternSlot = SlotOffset("$pathDst");
            int handleSlot = SlotOffset("$fsHandle");
            int countSlot = StrNum2Slot;
            int fillSlot = StrNumSlot;
            int lenSlot = ArrLenSlot;
            int nameSlot = ArrResSlot;
            string errorLabel = NewLocalLabel("fsp-readdir-error");
            string doneLabel = NewLocalLabel("fsp-readdir-done");
            string countLoopLabel = NewLocalLabel("fsp-readdir-countloop");
            string countItLabel = NewLocalLabel("fsp-readdir-countit");
            string countNextLabel = NewLocalLabel("fsp-readdir-countnext");
            string fillLoopLabel = NewLocalLabel("fsp-readdir-fillloop");
            string fillItLabel = NewLocalLabel("fsp-readdir-fillit");
            string fillNextLabel = NewLocalLabel("fsp-readdir-fillnext");
            string fillDoneLabel = NewLocalLabel("fsp-readdir-filldone");

            LoadIntOperand(path, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            EmitMovRegImm64(Rdx, 1024);
            EmitFsAllocScratch(findSlot);
            EmitMovRegFromMem(Rdx, StrArgSlot);
            EmitMovRegFromMemDisp(Rdx, Rdx, 0);    // charLen
            Emit(0x48, 0xC1, 0xE2, 0x01);          // shl rdx, 1
            Emit(0x48, 0x83, 0xC2, 0x08);          // add rdx, 8
            EmitFsAllocScratch(patternSlot);
            EmitMovRegFromMem(Rsi, StrArgSlot);
            Emit(0x48, 0x83, 0xC6, 0x10);          // add rsi, 16
            EmitMovRegFromMem(Rdi, patternSlot);
            EmitMovRegFromMem(Rcx, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rcx, 0);
            Emit(0x48, 0xC1, 0xE1, 0x01);          // shl rcx, 1 (bytes)
            Emit(0xF3, 0xA4);                      // rep movsb
            EmitMovRegFromMem(Rax, patternSlot);
            EmitMovRegFromMem(Rcx, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rcx, 0);
            Emit(0x48, 0xC1, 0xE1, 0x01);          // rcx = byte offset
            Emit(0x66, 0xC7, 0x04, 0x08, 0x5C, 0x00);        // mov word [rax+rcx], '\\'
            Emit(0x66, 0xC7, 0x44, 0x08, 0x02, 0x2A, 0x00);  // mov word [rax+rcx+2], '*'
            Emit(0x66, 0xC7, 0x44, 0x08, 0x04, 0x00, 0x00);  // mov word [rax+rcx+4], 0
            EmitFsFindFirst(patternSlot, findSlot, handleSlot);
            Emit(0x48, 0x83, 0xF8, 0xFF);          // cmp rax, -1
            EmitJccLocal(0x4, errorLabel);         // je error (INVALID_HANDLE_VALUE)
            EmitXor32(Rax);
            EmitMovMemFromReg(countSlot, Rax);
            MarkLocalLabel(countLoopLabel);
            EmitMovRegFromMem(Rdx, findSlot);
            EmitFsJumpIfRealName(countItLabel, countNextLabel);
            MarkLocalLabel(countItLabel);
            EmitIncSlot("$strNum2");
            MarkLocalLabel(countNextLabel);
            EmitFsFindNext(handleSlot, findSlot);
            Emit(0x85, 0xC0);                      // test eax, eax
            EmitJccLocal(0x5, countLoopLabel);     // jne countLoop
            EmitFsFindClose(handleSlot);
            EmitMovRegFromMem(Rdx, countSlot);
            Emit(0x48, 0xC1, 0xE2, 0x03);          // shl rdx, 3
            Emit(0x48, 0x81, 0xC2); EmitInt32(144);  // +16 header + 16 spare slots
            EmitFsAllocScratch(resultSlot);
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, countSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            Emit(0x48, 0x83, 0xC1, 0x10);          // rcx = count+16 (capacity)
            EmitMovMemDispFromReg(8, Rax, Rcx);    // header[8] = capacity (array marker)
            EmitXor32(Rax);
            EmitMovMemFromReg(fillSlot, Rax);
            EmitFsFindFirst(patternSlot, findSlot, handleSlot);
            Emit(0x48, 0x83, 0xF8, 0xFF);
            EmitJccLocal(0x4, fillDoneLabel);      // je fillDone (raced empty)
            MarkLocalLabel(fillLoopLabel);
            EmitMovRegFromMem(Rdx, findSlot);
            EmitFsJumpIfRealName(fillItLabel, fillNextLabel);
            MarkLocalLabel(fillItLabel);
            EmitMovRegFromMem(Rax, findSlot);
            Emit(0x48, 0x83, 0xC0, 0x2C);          // add rax, 44 (cFileName)
            EmitFsWcsLen(lenSlot);
            EmitMovRegFromMem(Rdx, lenSlot);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12);          // add rdx, 18
            EmitFsAllocScratch(nameSlot);
            EmitMovRegFromMem(Rax, nameSlot);
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);
            EmitMovRegFromMem(Rsi, findSlot);
            Emit(0x48, 0x83, 0xC6, 0x2C);          // add rsi, 44
            EmitMovRegFromMem(Rdi, nameSlot);
            Emit(0x48, 0x83, 0xC7, 0x10);          // add rdi, 16
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitRegReg(0x01, Rcx, Rcx);
            Emit(0xF3, 0xA4);                      // rep movsb
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, fillSlot);
            EmitMovRegFromMem(Rdx, nameSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
            EmitIncSlot("$strNum");
            MarkLocalLabel(fillNextLabel);
            EmitFsFindNext(handleSlot, findSlot);
            Emit(0x85, 0xC0);
            EmitJccLocal(0x5, fillLoopLabel);
            MarkLocalLabel(fillDoneLabel);
            EmitFsFindClose(handleSlot);
            EmitJmp(doneLabel);
            MarkLocalLabel(errorLabel);
            EmitFspFailErrno(resultSlot);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>mkdir(path) → 1, or -errno. Single level only;
        /// recursion is TypeScript's job.</summary>
        private void EmitFspMkdir(IrInstruction instruction)
        {
            int resultSlot = FspResultSlot(instruction, 1);
            IrOperand path = instruction.Arguments[0].Operand;
            string doneLabel = NewLocalLabel("fsp-mkdir-done");
            string okLabel = NewLocalLabel("fsp-mkdir-ok");
            LoadIntOperand(path, Rcx, OperationName(instruction));
            Emit(0x48, 0x83, 0xC1, 0x10);          // path+16
            EmitXor32(Rdx);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("CreateDirectoryW");
            EmitAddRsp(32);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, okLabel);            // jne ok (BOOL != 0)
            EmitFspFailErrno(resultSlot);
            EmitJmp(doneLabel);
            MarkLocalLabel(okLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(resultSlot, Rax);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>remove(path) → 1, or -errno. Decides file vs directory
        /// via GetFileAttributesW (DeleteFileW / RemoveDirectoryW).</summary>
        private void EmitFspRemove(IrInstruction instruction)
        {
            int resultSlot = FspResultSlot(instruction, 1);
            IrOperand path = instruction.Arguments[0].Operand;
            int pathSlot = StrArgSlot;
            string errLabel = NewLocalLabel("fsp-remove-error");
            string dirLabel = NewLocalLabel("fsp-remove-dir");
            string callDoneLabel = NewLocalLabel("fsp-remove-calldone");
            string doneLabel = NewLocalLabel("fsp-remove-done");
            LoadIntOperand(path, Rax, OperationName(instruction));
            EmitMovMemFromReg(pathSlot, Rax);
            EmitMovRegFromMem(Rcx, pathSlot);
            Emit(0x48, 0x83, 0xC1, 0x10);          // path+16
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetFileAttributesW");
            EmitAddRsp(32);
            Emit(0x83, 0xF8, 0xFF);                // cmp eax, INVALID_FILE_ATTRIBUTES
            EmitJccLocal(0x4, errLabel);           // je error
            Emit(0xA9); EmitInt32(0x10);           // test eax, FILE_ATTRIBUTE_DIRECTORY
            EmitJccLocal(0x5, dirLabel);           // jne dir
            EmitMovRegFromMem(Rcx, pathSlot);
            Emit(0x48, 0x83, 0xC1, 0x10);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("DeleteFileW");
            EmitAddRsp(32);
            EmitJmp(callDoneLabel);
            MarkLocalLabel(dirLabel);
            EmitMovRegFromMem(Rcx, pathSlot);
            Emit(0x48, 0x83, 0xC1, 0x10);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("RemoveDirectoryW");
            EmitAddRsp(32);
            MarkLocalLabel(callDoneLabel);
            EmitRegReg(0x85, Rax, Rax);
            string okLabel = NewLocalLabel("fsp-remove-ok");
            EmitJccLocal(0x5, okLabel);            // jne ok
            EmitFspFailErrno(resultSlot);
            EmitJmp(doneLabel);
            MarkLocalLabel(okLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(resultSlot, Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(errLabel);
            EmitFspFailErrno(resultSlot);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>exists(path) → 1/0 (never negative).</summary>
        private void EmitFspExists(IrInstruction instruction)
        {
            int resultSlot = FspResultSlot(instruction, 1);
            IrOperand path = instruction.Arguments[0].Operand;
            LoadIntOperand(path, Rcx, OperationName(instruction));
            Emit(0x48, 0x83, 0xC1, 0x10);          // path+16
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetFileAttributesW");
            EmitAddRsp(32);
            EmitXor32(R10);                        // result = 0 (before cmp)
            Emit(0x83, 0xF8, 0xFF);                // cmp eax, INVALID_FILE_ATTRIBUTES
            EmitSetcc(0x5, R10);                   // setne r10b
            EmitMovMemFromReg(resultSlot, R10);
        }

        /// <summary>Path/process emitters (PathProcess.cs) still require a
        /// statically string-typed operand; fs prims deliberately do not
        /// (their TS layer guards shapes and params are untyped).</summary>
        /// <summary>crypto-primitives.randomBytes(n) → Buffer, or null (0)
        /// on entropy-source failure (TR-061). The RNG provider handle is
        /// opened once and cached at blob+184 (NULL alg is rejected with
        /// STATUS_INVALID_HANDLE on current Windows — probe-verified).
        /// Linux maps to getrandom via thunks (NTSTATUS-shaped).</summary>
        private void EmitCryptoPrimRandomBytes(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int lenSlot = SlotOffset("$arrLen");
            int bufSlot = SlotOffset("$pathSeg");
            int handleSlot = SlotOffset("$fsHandle");
            string cachedLabel = NewLocalLabel("crypto-rand-cached");
            string haveHandleLabel = NewLocalLabel("crypto-rand-havehandle");
            string failLabel = NewLocalLabel("crypto-rand-fail");
            string okLabel = NewLocalLabel("crypto-rand-ok");
            string doneLabel = NewLocalLabel("crypto-rand-done");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(lenSlot, Rax);
            // Cached handle at blob+184?
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 184);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x5, cachedLabel);       // jne cached
            // BCryptOpenAlgorithmProvider(&handle, L"RNG", NULL, 0)
            EmitLeaRegRspDisp(Rcx, handleSlot);
            EmitLeaString(Rdx, internStringBlob("RNG"));
            Emit(0x48, 0x83, 0xC2, 0x10);          // wide payload (+16)
            EmitXor32(R8);
            EmitXor32(R9);
            EmitSubRsp(32);
            EmitBinderCall("BCryptOpenAlgorithmProvider");
            EmitAddRsp(32);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, failLabel);         // jne fail (NTSTATUS != 0)
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, handleSlot);
            EmitMovMemDispFromReg(184, Rax, Rcx); // cache handle at blob+184
            EmitJmp(haveHandleLabel);
            MarkLocalLabel(cachedLabel);
            EmitMovMemFromReg(handleSlot, Rcx);
            MarkLocalLabel(haveHandleLabel);
            EmitAllocBufferSized(lenSlot, bufSlot);
            EmitMovRegFromMem(Rcx, handleSlot);
            EmitMovRegFromMem(Rdx, bufSlot);
            Emit(0x48, 0x83, 0xC2, 0x10);          // pbBuffer = payload
            EmitMovRegFromMem(R8, lenSlot);       // cbBuffer
            EmitXor32(R9);                        // dwFlags = 0
            EmitSubRsp(32);
            EmitBinderCall("BCryptGenRandom");
            EmitAddRsp(32);
            EmitRegReg(0x85, Rax, Rax);           // NTSTATUS == 0?
            EmitJccLocal(0x4, okLabel);           // je ok
            EmitJmp(failLabel);
            MarkLocalLabel(okLabel);
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovMemFromReg(resultSlot, Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(failLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(resultSlot, Rax);   // null on failure
            MarkLocalLabel(doneLabel);
        }

        private IrOperand RequireFsStringOperand(IrInstruction instruction, int argIndex)
        {
            IrOperand operand = instruction.Arguments[argIndex].Operand;
            return IsStringOperand(operand)
                ? operand
                : throw Unsupported($"{OperationName(instruction)} argument {argIndex} (string required)", instruction);
        }

        /// <summary>Throw a catchable fs error string when rax == INVALID_HANDLE_VALUE
        /// (-1) instead of trapping, so sync fs failures behave like Node throws
        /// (TR-044: the thrown value is an Error object).</summary>
        private void EmitFsDynStore(int objSlot, string key, int valueSlot)
        {
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovMemFromReg(DynObjSlot, Rax);
            EmitLeaString(Rax, internStringBlob(key));
            EmitMovMemFromReg(DynKeySlot, Rax);
            EmitMovRegFromMem(Rax, valueSlot);
            EmitMovMemFromReg(DynValueSlot, Rax);
            EmitDynStore(mayBeString: false);
        }

        private void EmitFsDynStoreString(int objSlot, string key, string value)
        {
            EmitLeaString(Rax, internStringBlob(value));
            EmitMovMemFromReg(ArrTmpSlot, Rax);
            EmitFsDynStore(objSlot, key, ArrTmpSlot);
        }

        /// <summary>Build an fs Error object {name:'Error', message, code}
        /// into $fsErr (rax = pointer): failures are delivered as Error
        /// values in every form (TR-044).</summary>
        private void EmitFsErrorObject(string code, string message)
        {
            EmitAllocRaw(0, 0, 32);
            int errSlot = SlotOffset("$fsErr");
            EmitMovMemFromReg(errSlot, Rax);
            EmitFsDynStoreString(errSlot, "name", "Error");
            EmitFsDynStoreString(errSlot, "message", message);
            EmitFsDynStoreString(errSlot, "code", code);
            EmitMovRegFromMem(Rax, errSlot);
        }

        /// <summary>Throw the fs Error object built just now (sync forms).</summary>
        private void EmitFsThrowError() =>
            EmitThrowUnwind(new IrInstruction { Opcode = IrOpcode.Throw, Left = IrOperand.Variable("$fsErr") });

        /// <summary>Build a settled promise in $promPtr (state 1 fulfilled / 2 rejected,
        /// value from rcx) and store its pointer in resultOffset (fs.promises forms).</summary>
        private void EmitCreateFileWCall(IrOperand path, long access, long shareMode, long disposition)
        {
            LoadIntOperand(path, Rcx, "$nodeFs");
            Emit(0x48, 0x83, 0xC1, 0x10); // add rcx, 16 (skip string header)
            EmitMovRegImm64(Rdx, access);
            if (shareMode == 0) EmitXor32(R8);
            else EmitMovRegImm64(R8, shareMode);
            EmitXor32(R9);
            EmitMovRegImm64(R10, disposition);
            EmitSubRsp(64);
            EmitMovMemFromReg(32, R10);   // dwCreationDisposition
            EmitMovRegImm64(R10, 0x80);
            EmitMovMemFromReg(40, R10);   // dwFlagsAndAttributes = FILE_ATTRIBUTE_NORMAL
            EmitXor32(Rax);
            EmitMovMemFromReg(48, Rax);   // hTemplateFile = NULL
            EmitBinderCall("CreateFileW");
            EmitAddRsp(64);
        }

        private void EmitCloseFsHandle(int handleSlot)
        {
            EmitMovRegFromMem(Rcx, handleSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("CloseHandle");
            Emit(0x48, 0x83, 0xC4, 0x20);
        }

        private void EmitFsAllocScratch(int slot)
        {
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(slot, Rax);
        }

        private void EmitFsFindFirst(int patternSlot, int findSlot, int handleSlot)
        {
            EmitMovRegFromMem(Rcx, patternSlot);
            EmitMovRegFromMem(Rdx, findSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("FindFirstFileW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovMemFromReg(handleSlot, Rax);
        }

        private void EmitFsFindNext(int handleSlot, int findSlot)
        {
            EmitMovRegFromMem(Rcx, handleSlot);
            EmitMovRegFromMem(Rdx, findSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("FindNextFileW");
            Emit(0x48, 0x83, 0xC4, 0x20);
        }

        private void EmitFsFindClose(int handleSlot)
        {
            EmitMovRegFromMem(Rcx, handleSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("FindClose");
            Emit(0x48, 0x83, 0xC4, 0x20);
        }

        /// <summary>Jump to realLabel for a genuine entry name (rdx = find
        /// data ptr), to skipLabel for "." / ".." / empty names.</summary>
        private void EmitFsJumpIfRealName(string realLabel, string skipLabel)
        {
            Emit(0x66, 0x8B, 0x42, 0x2C);            // mov ax, [rdx+44] (cFileName)
            Emit(0x66, 0x83, 0xF8, 0x00);            // cmp ax, 0
            EmitJccLocal(0x4, skipLabel);            // je skip
            Emit(0x66, 0x83, 0xF8, 0x2E);            // cmp ax, '.'
            EmitJccLocal(0x5, realLabel);            // jne real
            Emit(0x66, 0x8B, 0x42, 0x2E);            // mov ax, [rdx+46]
            Emit(0x66, 0x83, 0xF8, 0x00);            // cmp ax, 0
            EmitJccLocal(0x4, skipLabel);            // je skip (".")
            Emit(0x66, 0x83, 0xF8, 0x2E);            // cmp ax, '.'
            EmitJccLocal(0x5, realLabel);            // jne real
            Emit(0x66, 0x8B, 0x42, 0x30);            // mov ax, [rdx+48]
            Emit(0x66, 0x83, 0xF8, 0x00);            // cmp ax, 0
            EmitJccLocal(0x5, realLabel);            // jne real (third char: not "..")
            EmitJmp(skipLabel);
        }

        /// <summary>wcslen of the wide string in rax into lenSlot.</summary>
        private void EmitFsWcsLen(int lenSlot)
        {
            string loopLabel = NewLocalLabel("fs-wcslen-loop");
            string doneLabel = NewLocalLabel("fs-wcslen-done");
            EmitXor32(Rcx);
            MarkLocalLabel(loopLabel);
            Emit(0x66, 0x8B, 0x14, 0x48);            // mov dx, [rax+rcx*2]
            Emit(0x66, 0x85, 0xD2);                  // test dx, dx
            EmitJccLocal(0x4, doneLabel);            // je done
            Emit(0x48, 0x83, 0xC1, 0x01);            // inc rcx
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
            EmitMovMemFromReg(lenSlot, Rcx);
        }

        private const long StreamMagic = 0x53545245414D3101;
        private const long WriteStreamMagic = 0x5753545245414D01;
        // http objects (TR-054): header[8] magics for server/request/response.

        private void EmitFsCreateReadStream(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 2) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            IrOperand path = instruction.Arguments[0].Operand;
            LoadIntOperand(path, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            EmitAllocRaw(0, StreamMagic, 32);
            EmitMovMemFromReg(resultSlot, Rax);
            EmitFsDynStore(resultSlot, "path", StrArgSlot);
            // Chunk mode: 1 = utf8 strings, 0 = Buffers (Node default).
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(resultSlot, "_encMode", SlotOffset("$fsSize"));
        }

        /// <summary>fs.createWriteStream(path): buffered writable stream
        /// (P3.16), header[8] = WriteStreamMagic. Bytes accumulate in a
        /// grow-by-copy buffer (_buf/_len dyn props) and flush on end().</summary>
        private void EmitFsCreateWriteStream(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            IrOperand path = instruction.Arguments[0].Operand;
            LoadIntOperand(path, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            EmitAllocRaw(0, WriteStreamMagic, 32);
            EmitMovMemFromReg(resultSlot, Rax);
            EmitFsDynStore(resultSlot, "path", StrArgSlot);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(resultSlot, "_len", SlotOffset("$fsSize"));
        }

        /// <summary>Append chunkSlot's bytes to the write stream in
        /// streamSlot (Buffer chunks raw; strings converted to UTF-8).</summary>
        private void EmitWriteStreamWriteCore(int streamSlot, int chunkSlot)
        {
            int srcPtrSlot = SlotOffset("$pathSeg");
            int srcLenSlot = SlotOffset("$fsSize");
            int oldLenSlot = SlotOffset("$strJ");
            int bufSlot = SlotOffset("$pathDst");
            int tmpSlot = SlotOffset("$arrTmp2");
            string isBufferLabel = NewLocalLabel("ws-write-buffer");
            string convertedLabel = NewLocalLabel("ws-write-converted");
            string doneLabel = NewLocalLabel("ws-write-done");
            // Buffer magic? -> raw bytes at +16 with length header[0].
            EmitMovRegFromMem(Rax, chunkSlot);
            EmitJumpIfNotHeapShaped(doneLabel);
            EmitMovRegFromMemDisp(Rcx, Rax, 8);
            EmitMovRegImm64(Rdx, BufferMagic);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x4, isBufferLabel); // je buffer
            // String: convert to UTF-8 into $utf8Buf (scratch).
            {
                int utf8BufSlot = SlotOffset("$utf8Buf");
                EmitMovRegFromMem(Rax, chunkSlot);
                EmitMovRegFromMemDisp(Rdx, Rax, 0);      // char length
                EmitMovMemFromReg(srcLenSlot, Rdx);      // temp: char count
                EmitRegReg(0x01, Rdx, Rdx);
                EmitRegReg(0x01, Rdx, Rdx);
                Emit(0x48, 0x83, 0xC2, 0x04);            // capacity = len*4+4
                EmitXor32(Rcx);
                Emit(0x41, 0xB8); EmitInt32(0x3000);
                Emit(0x41, 0xB9); EmitInt32(0x40);
                EmitCallVirtualAllocRaw();
                EmitMovMemFromReg(utf8BufSlot, Rax);
                EmitMovRegImm64(Rcx, 65001);
                EmitXor32(Rdx);
                EmitMovRegFromMem(R8, chunkSlot);
                EmitMovRegFromMemDisp(R9, R8, 0);
                Emit(0x49, 0x83, 0xC0, 0x10);            // add r8, 16
                EmitMovRegFromMem(Rax, utf8BufSlot);
                EmitMovRegFromMem(R10, srcLenSlot);
                EmitRegReg(0x01, R10, R10);
                EmitRegReg(0x01, R10, R10);
                Emit(0x49, 0x83, 0xC2, 0x04);            // capacity
                EmitSubRsp(80);
                EmitMovMemFromReg(32, Rax);
                EmitMovMemFromReg(40, R10);
                EmitXor32(Rax);
                EmitMovMemFromReg(48, Rax);
                EmitMovMemFromReg(56, Rax);
                EmitBinderCall("WideCharToMultiByte");
                EmitAddRsp(80);
                EmitMovMemFromReg(srcLenSlot, Rax);      // byte length
                EmitMovRegFromMem(Rax, utf8BufSlot);
                EmitMovMemFromReg(srcPtrSlot, Rax);
                EmitJmp(convertedLabel);
            }
            MarkLocalLabel(isBufferLabel);
            EmitMovRegFromMem(Rax, chunkSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);          // byte length
            EmitMovMemFromReg(srcLenSlot, Rcx);
            Emit(0x48, 0x83, 0xC0, 0x10);                // add rax, 16 (payload)
            EmitMovMemFromReg(srcPtrSlot, Rax);
            MarkLocalLabel(convertedLabel);
            // Append: newBuf = alloc(oldLen + srcLen + 16); copy old, copy new.
            EmitStreamLoadProp(streamSlot, "_len", oldLenSlot);
            EmitStreamLoadProp(streamSlot, "_buf", bufSlot);
            EmitMovRegFromMem(Rdx, oldLenSlot);
            EmitMovRegFromMem(Rcx, srcLenSlot);
            EmitRegReg(0x01, Rdx, Rcx);                  // rdx = total
            EmitMovMemFromReg(tmpSlot, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x10);                // add rdx, 16
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            int newBufSlot = SlotOffset("$pathBase");    // staging (unused by pump)
            EmitMovMemFromReg(newBufSlot, Rax);
            string skipOldLabel = NewLocalLabel("ws-write-skipold");
            EmitMovRegFromMem(Rax, oldLenSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, skipOldLabel);             // je skipold
            EmitMovRegFromMem(Rsi, bufSlot);
            EmitMovRegFromMem(Rdi, newBufSlot);
            EmitMovRegFromMem(Rcx, oldLenSlot);
            Emit(0xFC);                                  // cld
            Emit(0xF3, 0xA4);                            // rep movsb
            MarkLocalLabel(skipOldLabel);
            EmitMovRegFromMem(Rsi, srcPtrSlot);
            EmitMovRegFromMem(Rdi, newBufSlot);
            EmitMovRegFromMem(Rdx, oldLenSlot);
            Emit(0x48, 0x01, 0xD7);                      // add rdi, rdx
            EmitMovRegFromMem(Rcx, srcLenSlot);
            Emit(0xFC);                                  // cld
            Emit(0xF3, 0xA4);                            // rep movsb
            EmitFsDynStore(streamSlot, "_buf", newBufSlot);
            EmitFsDynStore(streamSlot, "_len", tmpSlot);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Flush the write stream in streamSlot to its path and
        /// mark it ended (idempotent). Best-effort like the rm walker.</summary>
        private void EmitWriteStreamEndCore(int streamSlot)
        {
            int tmpSlot = ArrTmp2Slot;
            string endDoneLabel = NewLocalLabel("ws-end-done");
            string skipWriteLabel = NewLocalLabel("ws-end-skipwrite");
            EmitStreamLoadProp(streamSlot, "_ended", tmpSlot);
            EmitMovRegFromMem(Rax, tmpSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccNotEqual(endDoneLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(tmpSlot, Rax);
            EmitFsDynStore(streamSlot, "_ended", tmpSlot);
            EmitStreamLoadProp(streamSlot, "path", StrArgSlot);
            EmitStreamLoadProp(streamSlot, "_buf", SlotOffset("$pathDst"));
            EmitStreamLoadProp(streamSlot, "_len", SlotOffset("$fsSize"));
            int handleSlot = SlotOffset("$fsHandle");
            EmitCreateFileWCall(IrOperand.Variable("$strArg"), unchecked((long)0x40000000), shareMode: 0, disposition: 2);
            Emit(0x48, 0x83, 0xF8, 0xFF); // cmp rax, -1
            EmitJccEqualLocal(endDoneLabel);
            EmitMovMemFromReg(handleSlot, Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, skipWriteLabel); // je skip (nothing buffered)
            EmitMovRegFromMem(Rcx, handleSlot);
            EmitMovRegFromMem(Rdx, SlotOffset("$pathDst"));
            EmitMovRegFromMem(R8, SlotOffset("$fsSize"));
            EmitLeaRegRspDisp(R9, SlotOffset("$utf8Len"));
            EmitSubRsp(48);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);
            EmitBinderCall("WriteFile");
            EmitAddRsp(48);
            MarkLocalLabel(skipWriteLabel);
            EmitCloseFsHandle(handleSlot);
            MarkLocalLabel(endDoneLabel);
        }

        private void EmitWriteStreamWrite(IrInstruction instruction, IrOperand objOperand)
        {
            int streamSlot = ArrObjSlot;
            int chunkSlot = ArrElemSlot;
            LoadIntOperand(objOperand, Rax, OperationName(instruction));
            EmitMovMemFromReg(streamSlot, Rax);
            if (instruction.Arguments.Count > 0)
                LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            else
                EmitXor32(Rax);
            EmitMovMemFromReg(chunkSlot, Rax);
            EmitWriteStreamWriteCore(streamSlot, chunkSlot);
            if (instruction.Result is not null)
            {
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        private void EmitWriteStreamEnd(IrInstruction instruction, IrOperand objOperand)
        {
            int streamSlot = ArrObjSlot;
            LoadIntOperand(objOperand, Rax, OperationName(instruction));
            EmitMovMemFromReg(streamSlot, Rax);
            EmitWriteStreamEndCore(streamSlot);
            if (instruction.Result is not null)
            {
                EmitMovRegFromMem(Rax, streamSlot);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>Load a dyn property of a stream object into valueSlot
        /// (0 when absent).</summary>
        private void EmitStreamLoadProp(int objSlot, string key, int valueSlot)
        {
            string missLabel = NewLocalLabel("stream-prop-miss");
            string doneLabel = NewLocalLabel("stream-prop-done");
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovMemFromReg(DynObjSlot, Rax);
            EmitLeaString(Rax, internStringBlob(key));
            EmitMovMemFromReg(DynKeySlot, Rax);
            EmitDynFindChain(mayBeString: false);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(missLabel);
            EmitMovRegFromMemDisp(Rcx, Rax, 24);
            EmitMovMemFromReg(valueSlot, Rcx);
            EmitJmp(doneLabel);
            MarkLocalLabel(missLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(valueSlot, Rax);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Invoke the closure in cbSlot with the value in argSlot
        /// (no-op when cbSlot is 0).</summary>
        private void EmitStreamInvokeCb(int cbSlot, int argSlot)
        {
            string skipLabel = NewLocalLabel("stream-cb-skip");
            EmitMovRegFromMem(Rax, cbSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(skipLabel);
            EmitMovRegFromMem(Rcx, argSlot);
            EmitMovRegFromMemDisp(R10, Rax, 24);
            EmitMovRegFromMemDisp(Rax, Rax, 16);
            EmitSubRsp(32);
            Emit(0xFF, 0xD0); // call rax
            EmitAddRsp(32);
            MarkLocalLabel(skipLabel);
        }

        private void EmitStreamEventChars(string expected, string badLabel)
        {
            for (int i = 0; i < expected.Length; i++)
            {
                EmitMovRegFromMem(Rax, StrArgSlot);
                EmitMovRegImm64(Rcx, i);
                EmitLoadCharWord(Rdx, Rax, Rcx);
                Emit(0x66, 0x83, 0xFA, (byte)expected[i]); // cmp dx, ch
                EmitJccLocal(0x5, badLabel);               // jne bad
            }
        }

        private void EmitStreamOn(IrInstruction instruction, IrOperand obj)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 2) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int streamSlot = ArrObjSlot;
            int cbSlot = ArrTmpSlot;
            int tmpSlot = ArrTmp2Slot;
            int chunkSlot = ArrResSlot;
            string checkDataLabel = NewLocalLabel("stream-ev-data-check");
            string checkEndLabel = NewLocalLabel("stream-ev-end-check");
            string checkErrorLabel = NewLocalLabel("stream-ev-error-check");
            string dataLabel = NewLocalLabel("stream-on-data");
            string endLabel = NewLocalLabel("stream-on-end");
            string errorLabel = NewLocalLabel("stream-on-error");
            string finishLabel = NewLocalLabel("stream-on-finish");

            LoadIntOperand(obj, Rax, OperationName(instruction));
            EmitMovMemFromReg(streamSlot, Rax);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax); // event string
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(cbSlot, Rax);
            // classify event by length, then characters
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovRegImm64(Rdx, 4);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(checkDataLabel);
            EmitMovRegImm64(Rdx, 3);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(checkEndLabel);
            EmitMovRegImm64(Rdx, 5);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(checkErrorLabel);
            EmitJmp(finishLabel);
            MarkLocalLabel(checkDataLabel);
            EmitStreamEventChars("data", finishLabel);
            EmitJmp(dataLabel);
            MarkLocalLabel(checkEndLabel);
            EmitStreamEventChars("end", finishLabel);
            EmitJmp(endLabel);
            MarkLocalLabel(checkErrorLabel);
            EmitStreamEventChars("error", finishLabel);
            EmitJmp(errorLabel);

            MarkLocalLabel(dataLabel);
            EmitFsDynStore(streamSlot, "_dataCb", cbSlot);
            EmitStreamPump(streamSlot, StreamSinkKind.DataCallback, destSlot: 0, finishLabel);

            MarkLocalLabel(endLabel);
            EmitFsDynStore(streamSlot, "_endCb", cbSlot);
            EmitStreamLoadProp(streamSlot, "_ended", tmpSlot);
            EmitMovRegFromMem(Rax, tmpSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(finishLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(tmpSlot, Rax); // undefined arg
            EmitStreamInvokeCb(cbSlot, tmpSlot);
            EmitJmp(finishLabel);

            MarkLocalLabel(errorLabel);
            EmitFsDynStore(streamSlot, "_errorCb", cbSlot);
            EmitStreamLoadProp(streamSlot, "_errorObj", tmpSlot);
            EmitMovRegFromMem(Rax, tmpSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(finishLabel);
            EmitStreamInvokeCb(cbSlot, tmpSlot);

            MarkLocalLabel(finishLabel);
            EmitMovRegFromMem(Rax, streamSlot);
            EmitMovMemFromReg(resultSlot, Rax);
        }

        /// <summary>Object.keys(obj): own enumerable keys as a string array â€”
        /// statically-known fixed fields first, then dynamic-map entries in
        /// insertion order. Non-objects yield an empty array
        /// (residual cleanup; also backs for-in desugaring).</summary>
        private enum StreamSinkKind { DataCallback, Stdout, Stderr, GenericDest }

        /// <summary>Shared read-stream pump (P3.11): reads the whole file,
        /// then delivers bounded chunks to the sink — 'data' callbacks,
        /// stdio handles, or a pipe destination's write method. Utf8 mode
        /// slices the converted string (32768 chars); default mode slices
        /// raw bytes into 64 KiB Buffers (Node semantics).</summary>
        private void EmitStreamPump(int streamSlot, StreamSinkKind sink, int destSlot, string finishLabel)
        {
            int tmpSlot = ArrTmp2Slot;
            int cbSlot = ArrTmpSlot;
            int chunkSlot = ArrResSlot;
            string pumpErrorLabel = NewLocalLabel("stream-pump-error");
            string stringPumpLabel = NewLocalLabel("stream-pump-string");
            string bufferPumpLabel = NewLocalLabel("stream-pump-buffer");
            string endHandlingLabel = NewLocalLabel("stream-pump-end");

            void EmitChunkSink(int pieceSlot, bool isBuffer)
            {
                switch (sink)
                {
                    case StreamSinkKind.DataCallback:
                        EmitStreamInvokeCb(cbSlot, pieceSlot);
                        break;
                    case StreamSinkKind.Stdout:
                    case StreamSinkKind.Stderr:
                        if (isBuffer)
                        {
                            int handleSlot = SlotOffset("$fsHandle");
                            int writtenSlot = SlotOffset("$utf8Len");
                            EmitMovRegImm64(Rcx, sink == StreamSinkKind.Stderr ? -12 : -11);
                            Emit(0x48, 0x83, 0xEC, 0x20);
                            EmitBinderCall("GetStdHandle");
                            Emit(0x48, 0x83, 0xC4, 0x20);
                            EmitMovMemFromReg(handleSlot, Rax);
                            EmitMovRegFromMem(Rcx, handleSlot);
                            EmitMovRegFromMem(Rdx, pieceSlot);
                            Emit(0x48, 0x83, 0xC2, 0x10); // add rdx, 16
                            EmitMovRegFromMem(R8, pieceSlot);
                            EmitMovRegFromMemDisp(R8, R8, 0); // byte length
                            EmitLeaRegRspDisp(R9, writtenSlot);
                            EmitSubRsp(48);
                            EmitXor32(Rax);
                            EmitMovMemFromReg(32, Rax);
                            EmitBinderCall("WriteFile");
                            EmitAddRsp(48);
                        }
                        else
                        {
                            EmitWriteStderrUtf16(pieceSlot, sink == StreamSinkKind.Stderr ? -12 : -11);
                        }
                        break;
                    case StreamSinkKind.GenericDest:
                        EmitStreamInvokeDestMethod(destSlot, "write", pieceSlot);
                        break;
                }
            }

            EmitStreamLoadProp(streamSlot, "_ended", tmpSlot);
            EmitMovRegFromMem(Rax, tmpSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccNotEqual(finishLabel);
            EmitStreamLoadProp(streamSlot, "_started", tmpSlot);
            EmitMovRegFromMem(Rax, tmpSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccNotEqual(finishLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(tmpSlot, Rax);
            EmitFsDynStore(streamSlot, "_started", tmpSlot);
            EmitStreamLoadProp(streamSlot, "path", StrArgSlot);
            {
                int handleSlot = SlotOffset("$fsHandle");
                int sizeSlot = SlotOffset("$fsSize");
                int bufSlot = SlotOffset("$utf8Buf");
                int writtenSlot = SlotOffset("$utf8Len");
                EmitCreateFileWCall(IrOperand.Variable("$strArg"), unchecked((long)0x80000000), shareMode: 1, disposition: 3);
                Emit(0x48, 0x83, 0xF8, 0xFF); // cmp rax, -1
                EmitJccEqualLocal(pumpErrorLabel);
                EmitMovMemFromReg(handleSlot, Rax);
                EmitMovRegFromMem(Rcx, handleSlot);
                EmitLeaRegRspDisp(Rdx, sizeSlot);
                Emit(0x48, 0x83, 0xEC, 0x20);
                EmitBinderCall("GetFileSizeEx");
                Emit(0x48, 0x83, 0xC4, 0x20);
                EmitMovRegFromMem(Rdx, sizeSlot);
                Emit(0x48, 0x83, 0xC2, 0x02); // add rdx, 2
                EmitXor32(Rcx);
                Emit(0x41, 0xB8); EmitInt32(0x3000);
                Emit(0x41, 0xB9); EmitInt32(0x40);
                EmitCallVirtualAllocRaw();
                EmitMovMemFromReg(bufSlot, Rax);
                EmitMovRegFromMem(Rcx, handleSlot);
                EmitMovRegFromMem(Rdx, bufSlot);
                EmitMovRegFromMem(R8, sizeSlot);
                EmitLeaRegRspDisp(R9, writtenSlot);
                EmitSubRsp(48);
                EmitXor32(Rax);
                EmitMovMemFromReg(32, Rax);
                EmitBinderCall("ReadFile");
                EmitAddRsp(48);
                EmitCloseFsHandle(handleSlot);
            }
            // Mode branch: _encMode 1 = utf8 string chunks, else Buffers.
            EmitStreamLoadProp(streamSlot, "_encMode", tmpSlot);
            EmitMovRegFromMem(Rax, tmpSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccNotEqual(stringPumpLabel);
            EmitJmp(bufferPumpLabel);
            MarkLocalLabel(stringPumpLabel);
            {
                int sizeSlot = SlotOffset("$fsSize");
                int bufSlot = SlotOffset("$utf8Buf");
                EmitMovRegFromMem(Rdx, sizeSlot);
                EmitRegReg(0x01, Rdx, Rdx);
                Emit(0x48, 0x83, 0xC2, 0x12); // add rdx, 18
                EmitXor32(Rcx);
                Emit(0x41, 0xB8); EmitInt32(0x3000);
                Emit(0x41, 0xB9); EmitInt32(0x40);
                EmitCallVirtualAllocRaw();
                EmitMovMemFromReg(chunkSlot, Rax);
                EmitMovRegImm64(Rcx, 65001);
                EmitXor32(Rdx);
                EmitMovRegFromMem(R8, bufSlot);
                EmitMovRegFromMem(R9, sizeSlot);
                EmitMovRegFromMem(Rax, chunkSlot);
                Emit(0x48, 0x83, 0xC0, 0x10); // add rax, 16
                EmitMovRegFromMem(R10, sizeSlot);
                EmitSubRsp(48);
                EmitMovMemFromReg(32, Rax);
                EmitMovMemFromReg(40, R10);
                EmitBinderCall("MultiByteToWideChar");
                EmitAddRsp(48);
                Emit(0x89, 0xC0);             // mov eax, eax (char count)
                EmitRegReg(0x89, Rdx, Rax);   // rdx = chars
                EmitMovRegFromMem(Rax, chunkSlot);
                EmitMovMemDispFromReg(0, Rax, Rdx);
                EmitRegReg(0x01, Rdx, Rdx);
                EmitMovMemDispFromReg(8, Rax, Rdx);
            }
            if (sink == StreamSinkKind.DataCallback)
                EmitStreamLoadProp(streamSlot, "_dataCb", cbSlot);
            {
                int pieceSlot = SlotOffset("$allElem");
                int indexSlot = SlotOffset("$strNum");
                int lenSlot = SlotOffset("$strNum2");
                string loopLabel = NewLocalLabel("stream-chunk-loop");
                string lenOkLabel = NewLocalLabel("stream-chunk-len-ok");
                string chunkDoneLabel = NewLocalLabel("stream-chunk-done");
                EmitXor32(Rax);
                EmitMovMemFromReg(indexSlot, Rax);
                MarkLocalLabel(loopLabel);
                EmitMovRegFromMem(Rax, chunkSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 0);      // total chars
                EmitMovRegFromMem(Rdx, indexSlot);
                EmitRegReg(0x39, Rdx, Rcx);              // cmp idx, total
                EmitJccLocal(0x3, chunkDoneLabel);       // jae done
                EmitRegReg(0x89, Rax, Rcx);              // rax = total
                Emit(0x48, 0x29, 0xD0);                  // sub rax, rdx (remaining)
                EmitMovRegImm64(Rcx, 32768);
                EmitRegReg(0x39, Rax, Rcx);              // cmp remaining, 32768
                EmitJccLocal(0x6, lenOkLabel);           // jbe lenOk
                EmitRegReg(0x89, Rax, Rcx);              // rax = 32768
                MarkLocalLabel(lenOkLabel);
                EmitMovMemFromReg(lenSlot, Rax);
                EmitRegReg(0x01, Rax, Rax);              // byte length
                Emit(0x48, 0x83, 0xC0, 0x12);            // add rax, 18
                EmitRegReg(0x89, Rdx, Rax);              // rdx = size
                EmitXor32(Rcx);
                Emit(0x41, 0xB8); EmitInt32(0x3000);     // r8d = MEM_COMMIT|MEM_RESERVE
                Emit(0x41, 0xB9); EmitInt32(0x40);       // r9d = PAGE_READWRITE
                EmitCallVirtualAllocRaw();
                EmitMovMemFromReg(pieceSlot, Rax);
                EmitMovRegFromMem(Rdx, lenSlot);
                EmitMovMemDispFromReg(0, Rax, Rdx);      // chars
                EmitRegReg(0x01, Rdx, Rdx);
                EmitMovMemDispFromReg(8, Rax, Rdx);      // bytes
                {
                    int copySlot = SlotOffset("$strJ");
                    string copyLoopLabel = NewLocalLabel("stream-chunk-copy-loop");
                    string copyDoneLabel = NewLocalLabel("stream-chunk-copy-done");
                    EmitXor32(Rax);
                    EmitMovMemFromReg(copySlot, Rax);
                    MarkLocalLabel(copyLoopLabel);
                    EmitMovRegFromMem(Rax, copySlot);
                    EmitMovRegFromMem(Rcx, lenSlot);
                    EmitRegReg(0x39, Rax, Rcx);          // cmp j, len
                    EmitJccLocal(0x3, copyDoneLabel);    // jae done
                    EmitMovRegFromMem(Rcx, indexSlot);
                    EmitRegReg(0x01, Rcx, Rax);          // rcx = idx + j
                    EmitMovRegFromMem(Rax, chunkSlot);
                    EmitLoadCharWord(Rdx, Rax, Rcx);     // dx = chunk[idx+j]
                    EmitMovRegFromMem(Rax, pieceSlot);
                    EmitMovRegFromMem(Rcx, copySlot);
                    EmitStoreCharWord(Rdx, Rax, Rcx);    // piece[j] = dx
                    EmitIncSlot("$strJ");
                    EmitJmp(copyLoopLabel);
                    MarkLocalLabel(copyDoneLabel);
                }
                EmitChunkSink(pieceSlot, isBuffer: false);
                EmitMovRegFromMem(Rax, indexSlot);
                EmitMovRegFromMem(Rcx, lenSlot);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(indexSlot, Rax);
                EmitJmp(loopLabel);
                MarkLocalLabel(chunkDoneLabel);
            }
            EmitJmp(endHandlingLabel);
            MarkLocalLabel(bufferPumpLabel);
            if (sink == StreamSinkKind.DataCallback)
                EmitStreamLoadProp(streamSlot, "_dataCb", cbSlot);
            {
                int pieceSlot = SlotOffset("$allElem");
                int indexSlot = SlotOffset("$strNum");
                int lenSlot = SlotOffset("$strNum2");
                int sizeSlot = SlotOffset("$fsSize");
                int bufSlot = SlotOffset("$utf8Buf");
                string loopLabel = NewLocalLabel("stream-buf-loop");
                string lenOkLabel = NewLocalLabel("stream-buf-len-ok");
                string chunkDoneLabel = NewLocalLabel("stream-buf-done");
                EmitXor32(Rax);
                EmitMovMemFromReg(indexSlot, Rax);
                MarkLocalLabel(loopLabel);
                EmitMovRegFromMem(Rdx, indexSlot);
                EmitMovRegFromMem(Rcx, sizeSlot);
                EmitRegReg(0x39, Rdx, Rcx);              // cmp offset, total bytes
                EmitJccLocal(0x3, chunkDoneLabel);       // jae done
                EmitRegReg(0x89, Rax, Rcx);              // rax = total
                Emit(0x48, 0x29, 0xD0);                  // sub rax, rdx (remaining)
                EmitMovRegImm64(Rcx, 65536);
                EmitRegReg(0x39, Rax, Rcx);              // cmp remaining, 65536
                EmitJccLocal(0x6, lenOkLabel);           // jbe lenOk
                EmitRegReg(0x89, Rax, Rcx);              // rax = 65536
                MarkLocalLabel(lenOkLabel);
                EmitMovMemFromReg(lenSlot, Rax);
                EmitAllocBufferSized(lenSlot, pieceSlot);
                EmitMovRegFromMem(Rsi, bufSlot);
                EmitMovRegFromMem(Rdx, indexSlot);
                Emit(0x48, 0x01, 0xD6);                  // add rsi, rdx
                EmitMovRegFromMem(Rdi, pieceSlot);
                Emit(0x48, 0x83, 0xC7, 0x10);            // add rdi, 16
                EmitMovRegFromMem(Rcx, lenSlot);
                Emit(0xFC);                              // cld
                Emit(0xF3, 0xA4);                        // rep movsb
                EmitChunkSink(pieceSlot, isBuffer: true);
                EmitMovRegFromMem(Rax, indexSlot);
                EmitMovRegFromMem(Rcx, lenSlot);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(indexSlot, Rax);
                EmitJmp(loopLabel);
                MarkLocalLabel(chunkDoneLabel);
            }
            MarkLocalLabel(endHandlingLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(tmpSlot, Rax);
            EmitFsDynStore(streamSlot, "_ended", tmpSlot);
            if (sink == StreamSinkKind.DataCallback)
            {
                EmitStreamLoadProp(streamSlot, "_endCb", cbSlot);
                EmitXor32(Rax);
                EmitMovMemFromReg(tmpSlot, Rax); // undefined arg
                EmitStreamInvokeCb(cbSlot, tmpSlot);
            }
            else if (sink == StreamSinkKind.GenericDest)
            {
                EmitStreamInvokeDestMethod(destSlot, "end", argSlot: -1);
            }
            EmitJmp(finishLabel);

            MarkLocalLabel(pumpErrorLabel);
            EmitFsErrorObject("ENOENT", "ENOENT: no such file or directory");
            EmitMovRegFromMem(Rax, SlotOffset("$fsErr"));
            EmitMovMemFromReg(tmpSlot, Rax);
            EmitFsDynStore(streamSlot, "_errorObj", tmpSlot);
            if (sink == StreamSinkKind.DataCallback)
            {
                EmitStreamLoadProp(streamSlot, "_errorCb", cbSlot);
                EmitMovRegFromMem(Rax, SlotOffset("$fsErr"));
                EmitMovMemFromReg(tmpSlot, Rax);
                EmitStreamInvokeCb(cbSlot, tmpSlot);
            }
            EmitJmp(finishLabel);
        }

        /// <summary>Invoke dest[method](arg) for pipe destinations (no-op
        /// when the method is missing). argSlot &lt; 0 passes no argument.</summary>
        private void EmitStreamInvokeDestMethod(int destSlot, string methodName, int argSlot)
        {
            // Write-stream destinations (P3.16): magic-checked shortcut.
            if (methodName is "write" or "end")
            {
                string notWriteLabel = NewLocalLabel("stream-dest-notwrite");
                string wsDoneLabel = NewLocalLabel("stream-dest-wsdone");
                EmitMovRegFromMem(Rax, destSlot);
                EmitJumpIfNotHeapShaped(notWriteLabel);
                EmitMovRegFromMemDisp(Rcx, Rax, 8);
                EmitMovRegImm64(Rdx, WriteStreamMagic);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, notWriteLabel); // jne notWrite
                if (methodName == "write")
                    EmitWriteStreamWriteCore(destSlot, argSlot);
                else
                    EmitWriteStreamEndCore(destSlot);
                EmitJmp(wsDoneLabel);
                MarkLocalLabel(notWriteLabel);
                EmitStreamInvokeDestMethodCore(destSlot, methodName, argSlot);
                MarkLocalLabel(wsDoneLabel);
                return;
            }
            EmitStreamInvokeDestMethodCore(destSlot, methodName, argSlot);
        }

        private void EmitStreamInvokeDestMethodCore(int destSlot, string methodName, int argSlot)
        {
            string skipLabel = NewLocalLabel("stream-dest-skip");
            string legacyLabel = NewLocalLabel("stream-dest-legacy");
            string readyLabel = NewLocalLabel("stream-dest-ready");
            EmitMovRegFromMem(Rax, destSlot);
            EmitMovMemFromReg(DynObjSlot, Rax);
            EmitLeaString(Rax, internStringBlob(methodName));
            EmitMovMemFromReg(DynKeySlot, Rax);
            EmitDynFindChain(mayBeString: false);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, skipLabel);              // je skip (no such method)
            EmitMovRegFromMemDisp(Rax, Rax, 24);       // value
            EmitJumpIfNotHeapShaped(skipLabel);
            EmitMovMemFromReg(ArrTmpSlot, Rax);        // park value
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovRegImm64(Rdx, 2);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, legacyLabel);            // jne legacy (raw code)
            EmitMovRegFromMemDisp(Rcx, Rax, 8);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, legacyLabel);
            EmitMovRegFromMemDisp(R10, Rax, 24);       // closure env
            EmitMovRegFromMemDisp(Rax, Rax, 16);       // closure code
            EmitJmp(readyLabel);
            MarkLocalLabel(legacyLabel);
            if (_slotOffsets.TryGetValue("$envSelf", out int destEnvOff))
                EmitMovRegFromMem(R10, destEnvOff);
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            MarkLocalLabel(readyLabel);
            // Method-vs-plain dispatch (P3.11): $this-first callees get the
            // destination in rcx and the chunk in rdx; plain functions and
            // arrows get the chunk in rcx.
            EmitMovMemFromReg(ArrTmpSlot, Rax);
            string destThisLabel = NewLocalLabel("stream-dest-this");
            string destCallLabel = NewLocalLabel("stream-dest-call");
            var thisNames = signatureByFunction
                .Where(kv => kv.Value.ExpectsThisParam)
                .Select(kv => kv.Key)
                .ToList();
            EmitJumpIfCallableInGroup(thisNames, destThisLabel);
            if (argSlot >= 0) EmitMovRegFromMem(Rcx, argSlot);
            else EmitXor32(Rcx);
            EmitJmp(destCallLabel);
            MarkLocalLabel(destThisLabel);
            EmitMovRegFromMem(Rcx, destSlot);
            if (argSlot >= 0) EmitMovRegFromMem(Rdx, argSlot);
            MarkLocalLabel(destCallLabel);
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            EmitSubRsp(32);
            Emit(0xFF, 0xD0); // call rax
            EmitAddRsp(32);
            MarkLocalLabel(skipLabel);
        }

        /// <summary>stream.pipe(process.stdout/stderr) specials (P3.11).</summary>
        private void EmitStreamPipeStd(IrInstruction instruction, bool stderr)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int streamSlot = ArrObjSlot;
            string pipeDoneLabel = NewLocalLabel("stream-pipe-std-done");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(streamSlot, Rax);
            EmitStreamPump(streamSlot, stderr ? StreamSinkKind.Stderr : StreamSinkKind.Stdout, destSlot: 0, pipeDoneLabel);
            MarkLocalLabel(pipeDoneLabel);
            EmitMovRegFromMem(Rax, streamSlot);
            EmitMovMemFromReg(resultSlot, Rax);
        }

        /// <summary>stream.pipe(dest) for generic destinations (P3.11):
        /// pumps chunks into dest.write, then dest.end when present.
        /// Returns the destination, like Node.</summary>
        private void EmitStreamPipeGeneric(IrInstruction instruction, IrOperand objOperand)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int streamSlot = ArrObjSlot;
            int destSlot = SlotOffset("$pathWritten");
            string pipeDoneLabel = NewLocalLabel("stream-pipe-done");
            LoadIntOperand(objOperand, Rax, OperationName(instruction));
            EmitMovMemFromReg(streamSlot, Rax);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(destSlot, Rax);
            EmitFsDynStore(streamSlot, "_pipeDest", destSlot);
            EmitStreamPump(streamSlot, StreamSinkKind.GenericDest, destSlot, pipeDoneLabel);
            MarkLocalLabel(pipeDoneLabel);
            EmitMovRegFromMem(Rax, destSlot);
            EmitMovMemFromReg(resultSlot, Rax);
        }

    }
}
