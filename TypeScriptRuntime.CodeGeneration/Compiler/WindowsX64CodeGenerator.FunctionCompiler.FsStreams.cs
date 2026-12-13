// <summary>
// WindowsX64CodeGenerator.FunctionCompiler.FsStreams.cs — fs API & streams
//
// Part of the FunctionCompiler partial class: the synchronous/callback/
// promise fs surface, error-object construction, readdir/mkdir/rm, and
// the stream machinery (createReadStream/createWriteStream, pump, pipe)
// built on the shared dyn-object stream shape.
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
        private void EmitFsCall(IrInstruction instruction, string target)
        {
            switch (target)
            {
                case "$nodeFsExists": EmitFsExists(instruction); break;
                case "$nodeFsWrite": EmitFsWrite(instruction, promiseMode: false); break;
                case "$nodeFsWritePromise": EmitFsWrite(instruction, promiseMode: true); break;
                case "$nodeFsAppend": EmitFsWrite(instruction, promiseMode: false, appendMode: true); break;
                case "$nodeFsAppendPromise": EmitFsWrite(instruction, promiseMode: true, appendMode: true); break;
                case "$nodeFsAppendCb": EmitFsWrite(instruction, promiseMode: false, callbackMode: true, appendMode: true); break;
                case "$nodeFsStat": EmitFsStat(instruction, promiseMode: false, callbackMode: false); break;
                case "$nodeFsStatPromise": EmitFsStat(instruction, promiseMode: true, callbackMode: false); break;
                case "$nodeFsStatCb": EmitFsStat(instruction, promiseMode: false, callbackMode: true); break;
                case "$nodeFsReaddir": EmitFsReaddir(instruction, promiseMode: false, callbackMode: false); break;
                case "$nodeFsReaddirPromise": EmitFsReaddir(instruction, promiseMode: true, callbackMode: false); break;
                case "$nodeFsReaddirCb": EmitFsReaddir(instruction, promiseMode: false, callbackMode: true); break;
                case "$nodeFsMkdir": EmitFsMkdir(instruction, promiseMode: false, callbackMode: false); break;
                case "$nodeFsMkdirPromise": EmitFsMkdir(instruction, promiseMode: true, callbackMode: false); break;
                case "$nodeFsMkdirCb": EmitFsMkdir(instruction, promiseMode: false, callbackMode: true); break;
                case "$nodeFsCreateReadStream": EmitFsCreateReadStream(instruction); break;
                case "$nodeFsCreateWriteStream": EmitFsCreateWriteStream(instruction); break;
                case "$nodeFsRm": EmitFsRm(instruction, promiseMode: false, callbackMode: false); break;
                case "$nodeFsRmPromise": EmitFsRm(instruction, promiseMode: true, callbackMode: false); break;
                case "$nodeFsRmCb": EmitFsRm(instruction, promiseMode: false, callbackMode: true); break;
                case "$nodeFsReadUtf8": EmitFsReadUtf8(instruction, callbackMode: false, promiseMode: false); break;
                case "$nodeFsReadCb": EmitFsReadUtf8(instruction, callbackMode: true, promiseMode: false); break;
                case "$nodeFsReadPromise": EmitFsReadUtf8(instruction, callbackMode: false, promiseMode: true); break;
                case "$nodeFsReadBuffer": EmitFsReadUtf8(instruction, callbackMode: false, promiseMode: false, bufferMode: true); break;
                case "$nodeFsReadCbBuffer": EmitFsReadUtf8(instruction, callbackMode: true, promiseMode: false, bufferMode: true); break;
                case "$nodeFsReadBufferPromise": EmitFsReadUtf8(instruction, callbackMode: false, promiseMode: true, bufferMode: true); break;
                default: throw Unsupported(target, instruction);
            }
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
        private void EmitThrowOnInvalidHandle(string message)
        {
            string okLabel = NewLocalLabel("fs-handle-ok");
            Emit(0x48, 0x83, 0xF8, 0xFF); // cmp rax, -1
            EmitJccLocal(0x5, okLabel);   // jne ok
            int colon = message.IndexOf(':');
            EmitFsErrorObject(colon > 0 ? message[..colon] : "Error", message);
            EmitThrowUnwind(new IrInstruction { Opcode = IrOpcode.Throw, Left = IrOperand.Variable("$fsErr") });
            MarkLocalLabel(okLabel);
        }

        /// <summary>Dynamic-object store used by hand-built fs results (stat
        /// objects, error objects): objSlot[key] = [valueSlot].</summary>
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
        private void EmitSettleFsPromise(int resultOffset, int state, bool valueFromFsErr)
        {
            int promSlot = SlotOffset("$promPtr");
            EmitAllocPromiseToSlot(promSlot);
            EmitMovRegFromMem(Rax, promSlot);
            EmitMovRegImm64(Rcx, state);
            EmitMovMemDispFromReg(16, Rax, Rcx);          // state
            if (valueFromFsErr) EmitMovRegFromMem(Rcx, SlotOffset("$fsErr"));
            else EmitXor32(Rcx);                          // undefined value
            EmitMovMemDispFromReg(24, Rax, Rcx);          // value / reason
            EmitMovMemFromReg(resultOffset, Rax);
        }

        /// <summary>trap (ud2) when rax == INVALID_HANDLE_VALUE (-1).</summary>
        private void EmitTrapOnInvalidHandle()
        {
            Emit(0x48, 0x83, 0xF8, 0xFF); // cmp rax, -1
            Emit(0x0F, 0x85);             // jne ok
            int patchPos = _code.Count;
            EmitInt32(0);
            Emit(0x0F, 0x0B);             // ud2
            int rel = _code.Count - (patchPos + 4);
            byte[] relBytes = BitConverter.GetBytes(rel);
            for (int i = 0; i < 4; i++) _code[patchPos + i] = relBytes[i];
        }

        /// <summary>CreateFileW(path+16, access, share, NULL, disposition, 0x80, NULL); result in rax.</summary>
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

        private void EmitFsExists(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            int resultOffset = SlotOffset(instruction.Result);

            LoadIntOperand(path, Rcx, "$nodeFsExists");
            Emit(0x48, 0x83, 0xC1, 0x10); // add rcx, 16 (skip string header)
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetFileAttributesW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitXor32(R10);               // result = 0 (before cmp: xor clobbers flags)
            Emit(0x83, 0xF8, 0xFF);       // cmp eax, INVALID_FILE_ATTRIBUTES (-1, DWORD)
            EmitSetcc(0x5, R10);          // setne r10b
            EmitMovMemFromReg(resultOffset, R10);
        }

        private void EmitFsWrite(IrInstruction instruction, bool promiseMode, bool callbackMode = false, bool appendMode = false)
        {
            if (instruction.Arguments.Count != 2) throw Unsupported(instruction);
            if (promiseMode && instruction.Result is null) throw Unsupported(instruction);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            IrOperand data = RequireFsStringOperand(instruction, 1);
            int handleSlot = SlotOffset("$fsHandle");
            int writtenSlot = SlotOffset("$utf8Len");
            string promiseErrorLabel = NewLocalLabel("fs-write-promise-error");
            string promiseDoneLabel = NewLocalLabel("fs-write-promise-done");
            string cbErrorLabel = NewLocalLabel("fs-write-cb-error");
            string doneLabel = NewLocalLabel("fs-write-done");

            // handle = CreateFileW(path, access, 0, NULL, disposition, 0x80, NULL):
            // write truncates (CREATE_ALWAYS); append opens-or-creates and
            // writes at the end (FILE_APPEND_DATA + OPEN_ALWAYS, TR-044).
            if (appendMode) EmitCreateFileWCall(path, 0x0004, shareMode: 1, disposition: 4);
            else EmitCreateFileWCall(path, 0x40000000, shareMode: 0, disposition: 2);
            if (promiseMode)
            {
                Emit(0x48, 0x83, 0xF8, 0xFF); // cmp rax, -1
                EmitJccLocal(0x4, promiseErrorLabel); // je error â†’ rejected promise
            }
            else if (callbackMode)
            {
                Emit(0x48, 0x83, 0xF8, 0xFF); // cmp rax, -1
                EmitJccLocal(0x4, cbErrorLabel); // je error â†’ error-first callback
            }
            else
            {
                EmitThrowOnInvalidHandle("ENOENT: no such file or directory");
            }
            EmitMovMemFromReg(handleSlot, Rax);

            // Node writes strings as UTF-8: convert WideCharToMultiByte(65001, ...)
            int bufSlot = SlotOffset("$utf8Buf");
            LoadIntOperand(data, Rax, "$nodeFsWrite");
            EmitMovRegFromMemDisp(Rdx, Rax, 0); // rdx = char length
            EmitRegReg(0x01, Rdx, Rdx);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x04); // add rdx, 4
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(bufSlot, Rax);

            // bytes = WideCharToMultiByte(65001, 0, data+16, chars, buf, chars*4+4, NULL, NULL)
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            LoadIntOperand(data, R8, "$nodeFsWrite");
            EmitMovRegFromMemDisp(R9, R8, 0);
            Emit(0x49, 0x83, 0xC0, 0x10); // add r8, 16 (data)
            EmitMovRegFromMem(Rax, bufSlot);
            EmitRegReg(0x89, R10, R9);    // r10 = chars*4+4 (capacity)
            EmitRegReg(0x01, R10, R10);
            EmitRegReg(0x01, R10, R10);
            Emit(0x49, 0x83, 0xC2, 0x04); // add r10, 4
            EmitSubRsp(80);
            EmitMovMemFromReg(32, Rax);
            EmitMovMemFromReg(40, R10);
            EmitXor32(Rax);
            EmitMovMemFromReg(48, Rax);
            EmitMovMemFromReg(56, Rax);
            EmitBinderCall("WideCharToMultiByte");
            EmitAddRsp(80);
            Emit(0x89, 0xC0);             // mov eax, eax (zero-extend byte count)

            // WriteFile(handle, utf8Buffer, byteCount, &written, NULL)
            EmitRegReg(0x89, R8, Rax);
            EmitMovRegFromMem(Rdx, bufSlot);
            EmitMovRegFromMem(Rcx, handleSlot);
            EmitLeaRegRspDisp(R9, writtenSlot);
            EmitSubRsp(48);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);
            EmitBinderCall("WriteFile");
            EmitAddRsp(48);

            EmitCloseFsHandle(handleSlot);

            if (promiseMode)
            {
                EmitSettleFsPromise(SlotOffset(instruction.Result!), state: 1, valueFromFsErr: false);
                EmitJmp(promiseDoneLabel);
                MarkLocalLabel(promiseErrorLabel);
                EmitFsErrorObject("ENOENT", "ENOENT: no such file or directory");
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax);
                EmitSettleFsPromise(SlotOffset(instruction.Result!), state: 2, valueFromFsErr: true);
                MarkLocalLabel(promiseDoneLabel);
            }
            else if (callbackMode)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax); // err = null
                if (instruction.Result is not null)
                    EmitMovMemFromReg(SlotOffset(instruction.Result), Rax); // data = undefined
                EmitJmp(doneLabel);
                MarkLocalLabel(cbErrorLabel);
                EmitFsErrorObject("ENOENT", "ENOENT: no such file or directory");
                EmitXor32(Rax);
                if (instruction.Result is not null)
                    EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                MarkLocalLabel(doneLabel);
            }
            else if (instruction.Result is not null)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax); // writeFile returns undefined
            }
        }

        private void EmitFsReadUtf8(IrInstruction instruction, bool callbackMode, bool promiseMode, bool bufferMode = false)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            int resultOffset = SlotOffset(instruction.Result);
            int handleSlot = SlotOffset("$fsHandle");
            int sizeSlot = SlotOffset("$fsSize");
            int bufSlot = SlotOffset("$utf8Buf");
            int writtenSlot = SlotOffset("$utf8Len");
            string errorLabel = NewLocalLabel("fs-read-error");
            string promiseErrorLabel = NewLocalLabel("fs-read-promise-error");
            string endLabel = NewLocalLabel("fs-read-end");
            string afterWideLabel = NewLocalLabel("fs-read-wide-done");

            // handle = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0x80, NULL)
            EmitCreateFileWCall(path, unchecked((long)0x80000000), shareMode: 1, disposition: 3);
            if (callbackMode)
            {
                Emit(0x48, 0x83, 0xF8, 0xFF); // cmp rax, -1
                EmitJccEqualLocal(errorLabel);
            }
            else if (promiseMode)
            {
                Emit(0x48, 0x83, 0xF8, 0xFF); // cmp rax, -1
                EmitJccLocal(0x4, promiseErrorLabel); // je error â†’ rejected promise
            }
            else
            {
                EmitThrowOnInvalidHandle("ENOENT: no such file or directory");
            }
            EmitMovMemFromReg(handleSlot, Rax);

            // GetFileSizeEx(handle, &size)
            EmitMovRegFromMem(Rcx, handleSlot);
            EmitLeaRegRspDisp(Rdx, sizeSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetFileSizeEx");
            Emit(0x48, 0x83, 0xC4, 0x20);

            // utf8Buffer = VirtualAlloc(0, size + 2, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)
            EmitMovRegFromMem(Rdx, sizeSlot);
            Emit(0x48, 0x83, 0xC2, 0x02); // add rdx, 2
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(bufSlot, Rax);

            // ReadFile(handle, utf8Buffer, (DWORD)size, &written, NULL)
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

            if (bufferMode)
            {
                // Buffer result (TR-043): copy the file bytes into a fresh
                // buffer-shaped block (header[0] = header[8] = byte size).
                EmitMovRegFromMem(Rdx, sizeSlot);
                Emit(0x48, 0x83, 0xC2, 0x10); // add rdx, 16
                EmitXor32(Rcx);
                Emit(0x41, 0xB8); EmitInt32(0x3000);
                Emit(0x41, 0xB9); EmitInt32(0x40);
                EmitCallVirtualAllocRaw();
                EmitMovMemFromReg(resultOffset, Rax);
                EmitMovRegFromMem(Rcx, sizeSlot);
                EmitMovMemDispFromReg(0, Rax, Rcx); // header[0] = byte length
                EmitMovRegImm64(Rcx, BufferMagic);
                EmitMovMemDispFromReg(8, Rax, Rcx); // header[8] = buffer magic
                EmitMovRegFromMem(Rsi, bufSlot);
                EmitMovRegFromMem(Rdi, resultOffset);
                Emit(0x48, 0x83, 0xC7, 0x10); // add rdi, 16
                EmitMovRegFromMem(Rcx, sizeSlot);
                Emit(0xF3, 0xA4);             // rep movsb
                EmitJmp(afterWideLabel);
            }

            // wide = VirtualAlloc(0, size*2 + 18, ...) with the runtime string header
            EmitMovRegFromMem(Rdx, sizeSlot);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12); // add rdx, 18 (header + null terminator)
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(resultOffset, Rax);

            // chars = MultiByteToWideChar(65001, 0, utf8Buffer, size, wide+16, size)
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, bufSlot);
            EmitMovRegFromMem(R9, sizeSlot);
            EmitMovRegFromMem(Rax, resultOffset);
            Emit(0x48, 0x83, 0xC0, 0x10); // add rax, 16 (wide data)
            EmitMovRegFromMem(R10, sizeSlot);
            EmitSubRsp(48);
            EmitMovMemFromReg(32, Rax);
            EmitMovMemFromReg(40, R10);
            EmitBinderCall("MultiByteToWideChar");
            EmitAddRsp(48);
            Emit(0x89, 0xC0);             // mov eax, eax (zero-extend char count)
            EmitRegReg(0x89, Rdx, Rax);   // rdx = chars
            EmitMovRegFromMem(Rax, resultOffset);
            EmitMovMemDispFromReg(0, Rax, Rdx); // header[0] = char length
            EmitRegReg(0x01, Rdx, Rdx);
            EmitMovMemDispFromReg(8, Rax, Rdx); // header[8] = byte length
            MarkLocalLabel(afterWideLabel);

            if (promiseMode)
            {
                // Wrap the string in a fulfilled promise; failures settle rejected.
                EmitMovRegFromMem(Rax, resultOffset);
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax); // string value (reused slot)
                EmitSettleFsPromise(resultOffset, state: 1, valueFromFsErr: true);
                EmitJmp(endLabel);
                MarkLocalLabel(promiseErrorLabel);
                EmitFsErrorObject("ENOENT", "ENOENT: no such file or directory");
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax);
                EmitSettleFsPromise(resultOffset, state: 2, valueFromFsErr: true);
                MarkLocalLabel(endLabel);
            }
            else if (callbackMode)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax); // err = null on success
                EmitJmp(endLabel);
                MarkLocalLabel(errorLabel);
                EmitXor32(Rax);
                EmitMovMemFromReg(resultOffset, Rax);        // data = undefined on failure
                EmitFsErrorObject("ENOENT", "ENOENT: no such file or directory");
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax); // err = error value
                MarkLocalLabel(endLabel);
            }
        }

        // ---------- expanded fs ops (TR-044) ----------
        // stat/readdir/mkdir/rm in sync, promises and callback forms.
        // Failures build an Error object in $fsErr (EmitFsErrorObject):
        // sync throws it, promises reject with it, callbacks receive it
        // as the error-first argument. Scratch slots reused: $fsHandle,
        // $fsSize, $utf8Buf (find data), $strArg (path/dir), $strNum,
        // $strNum2, $arrLen, $arrRes, $pathDst (pattern), $pathBase (walk
        // pattern), $arrNew (walk stack), $pathSegLen (dir length).

        private void EmitFsSuccessTail(int resultSlot, bool promiseMode, bool callbackMode, bool hasData)
        {
            if (promiseMode)
            {
                if (hasData)
                {
                    EmitMovRegFromMem(Rax, resultSlot);
                    EmitMovMemFromReg(SlotOffset("$fsErr"), Rax);
                    EmitSettleFsPromise(resultSlot, 1, valueFromFsErr: true);
                }
                else EmitSettleFsPromise(resultSlot, 1, valueFromFsErr: false);
            }
            else if (callbackMode)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax);
                if (!hasData) EmitMovMemFromReg(resultSlot, Rax);
            }
            else if (!hasData)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(resultSlot, Rax);
            }
        }

        private void EmitFsErrorBlock(int resultSlot, bool promiseMode, bool callbackMode, string code, string message)
        {
            EmitFsErrorObject(code, message);
            if (promiseMode) EmitSettleFsPromise(resultSlot, 2, valueFromFsErr: true);
            else if (callbackMode)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(resultSlot, Rax);
            }
            else EmitFsThrowError();
        }

        /// <summary>VirtualAlloc a zeroed scratch block of the given size
        /// (size already in rdx) into slot.</summary>
        private void EmitFsAllocScratch(int slot)
        {
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(slot, Rax);
        }

        private void EmitFsStatMethod(int objSlot, string key, string functionName)
        {
            EmitAllocRaw(2, 2, 40); // closure {code, env}
            EmitMovMemFromReg(ArrTmpSlot, Rax);
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            EmitLeaFunction(Rcx, functionName);
            EmitMovMemDispFromReg(16, Rax, Rcx);
            EmitXor32(Rcx);
            EmitMovMemDispFromReg(24, Rax, Rcx); // env = null (helpers need none)
            EmitFsDynStore(objSlot, key, ArrTmpSlot);
        }

        private void EmitFsStat(IrInstruction instruction, bool promiseMode, bool callbackMode)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            int resultSlot = SlotOffset(instruction.Result);
            int bufSlot = SlotOffset("$utf8Buf");
            int modeSlot = StrNumSlot;
            string errorLabel = NewLocalLabel("fs-stat-error");
            string doneLabel = NewLocalLabel("fs-stat-done");
            string dirLabel = NewLocalLabel("fs-stat-dir");
            string modeDoneLabel = NewLocalLabel("fs-stat-modedone");

            EmitMovRegImm64(Rdx, 64);
            EmitFsAllocScratch(bufSlot);
            // GetFileAttributesExW(path+16, GetFileExInfoBasic=0, buf)
            LoadIntOperand(path, Rcx, OperationName(instruction));
            Emit(0x48, 0x83, 0xC1, 0x10); // add rcx, 16
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, bufSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetFileAttributesExW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, errorLabel); // je error (BOOL == 0)
            // mode: 1 directory (attribute 0x10), else 0 file
            EmitMovRegFromMem(Rdx, bufSlot);
            Emit(0x8B, 0x02);                    // mov eax, [rdx] (attributes)
            Emit(0xA9); EmitInt32(0x10);         // test eax, FILE_ATTRIBUTE_DIRECTORY
            EmitJccLocal(0x5, dirLabel);         // jne dir
            EmitXor32(Rax);
            EmitMovMemFromReg(modeSlot, Rax);
            EmitJmp(modeDoneLabel);
            MarkLocalLabel(dirLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(modeSlot, Rax);
            MarkLocalLabel(modeDoneLabel);
            // size = low | (high << 32): nFileSizeHigh at +28, nFileSizeLow
            // at +32 (FILETIMEs are 4-byte aligned here, no padding).
            EmitMovRegFromMem(Rdx, bufSlot);
            Emit(0x8B, 0x82); EmitInt32(32);     // mov eax, [rdx+32] (low)
            Emit(0x8B, 0x92); EmitInt32(28);     // mov edx, [rdx+28] (high)
            Emit(0x48, 0xC1, 0xE2, 0x20);        // shl rdx, 32
            EmitRegReg(0x09, Rax, Rdx);          // or rax, rdx
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            // stat object {size, mode, isFile(), isDirectory()}
            EmitAllocRaw(0, 0, 32);
            EmitMovMemFromReg(resultSlot, Rax);
            EmitFsDynStore(resultSlot, "size", SlotOffset("$fsSize"));
            EmitFsDynStore(resultSlot, "mode", modeSlot);
            EmitFsStatMethod(resultSlot, "isFile", "$statIsFile");
            EmitFsStatMethod(resultSlot, "isDirectory", "$statIsDirectory");
            EmitFsSuccessTail(resultSlot, promiseMode, callbackMode, hasData: true);
            EmitJmp(doneLabel);
            MarkLocalLabel(errorLabel);
            EmitFsErrorBlock(resultSlot, promiseMode, callbackMode, "ENOENT", "ENOENT: no such file or directory");
            MarkLocalLabel(doneLabel);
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

        private void EmitFsReaddir(IrInstruction instruction, bool promiseMode, bool callbackMode)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            int resultSlot = SlotOffset(instruction.Result);
            int findSlot = SlotOffset("$utf8Buf");
            int patternSlot = SlotOffset("$pathDst");
            int handleSlot = SlotOffset("$fsHandle");
            int countSlot = StrNum2Slot;
            int fillSlot = StrNumSlot;
            int lenSlot = ArrLenSlot;
            int nameSlot = ArrResSlot;
            string errorLabel = NewLocalLabel("fs-readdir-error");
            string doneLabel = NewLocalLabel("fs-readdir-done");
            string countLoopLabel = NewLocalLabel("fs-readdir-countloop");
            string countItLabel = NewLocalLabel("fs-readdir-countit");
            string countNextLabel = NewLocalLabel("fs-readdir-countnext");
            string countDoneLabel = NewLocalLabel("fs-readdir-countdone");
            string fillLoopLabel = NewLocalLabel("fs-readdir-fillloop");
            string fillItLabel = NewLocalLabel("fs-readdir-fillit");
            string fillNextLabel = NewLocalLabel("fs-readdir-fillnext");
            string fillDoneLabel = NewLocalLabel("fs-readdir-filldone");

            LoadIntOperand(path, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            // find data (1024 bytes) and pattern buffer (pathLen*2 + 8)
            EmitMovRegImm64(Rdx, 1024);
            EmitFsAllocScratch(findSlot);
            EmitMovRegFromMem(Rdx, StrArgSlot);
            EmitMovRegFromMemDisp(Rdx, Rdx, 0);      // charLen
            Emit(0x48, 0xC1, 0xE2, 0x01);            // shl rdx, 1
            Emit(0x48, 0x83, 0xC2, 0x08);            // add rdx, 8
            EmitFsAllocScratch(patternSlot);
            EmitMovRegFromMem(Rsi, StrArgSlot);
            Emit(0x48, 0x83, 0xC6, 0x10);            // add rsi, 16
            EmitMovRegFromMem(Rdi, patternSlot);
            EmitMovRegFromMem(Rcx, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rcx, 0);
            Emit(0x48, 0xC1, 0xE1, 0x01);            // shl rcx, 1 (bytes)
            Emit(0xF3, 0xA4);                        // rep movsb
            EmitMovRegFromMem(Rax, patternSlot);
            EmitMovRegFromMem(Rcx, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rcx, 0);
            Emit(0x48, 0xC1, 0xE1, 0x01);            // rcx = byte offset
            Emit(0x66, 0xC7, 0x04, 0x08, 0x5C, 0x00);        // mov word [rax+rcx], '\\'
            Emit(0x66, 0xC7, 0x44, 0x08, 0x02, 0x2A, 0x00);  // mov word [rax+rcx+2], '*'
            Emit(0x66, 0xC7, 0x44, 0x08, 0x04, 0x00, 0x00);  // mov word [rax+rcx+4], 0
            EmitFsFindFirst(patternSlot, findSlot, handleSlot);
            Emit(0x48, 0x83, 0xF8, 0xFF);            // cmp rax, -1
            EmitJccLocal(0x4, errorLabel);           // je error (INVALID_HANDLE_VALUE)
            // pass 1: count real entries
            EmitXor32(Rax);
            EmitMovMemFromReg(countSlot, Rax);
            MarkLocalLabel(countLoopLabel);
            EmitMovRegFromMem(Rdx, findSlot);
            EmitFsJumpIfRealName(countItLabel, countNextLabel);
            MarkLocalLabel(countItLabel);
            EmitIncSlot("$strNum2");
            MarkLocalLabel(countNextLabel);
            EmitFsFindNext(handleSlot, findSlot);
            Emit(0x85, 0xC0);                        // test eax, eax
            EmitJccLocal(0x5, countLoopLabel);       // jne countLoop
            MarkLocalLabel(countDoneLabel);
            EmitFsFindClose(handleSlot);
            // result array with exact capacity = count
            EmitMovRegFromMem(Rdx, countSlot);
            Emit(0x48, 0xC1, 0xE2, 0x03);            // shl rdx, 3
            Emit(0x48, 0x81, 0xC2); EmitInt32(144);  // +16 header + 16 spare slots
            EmitFsAllocScratch(resultSlot);
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, countSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            Emit(0x48, 0x83, 0xC1, 0x10);            // rcx = count+16 (capacity)
            EmitMovMemDispFromReg(8, Rax, Rcx);      // header[8] = capacity (array marker)
            EmitXor32(Rax);
            EmitMovMemFromReg(fillSlot, Rax);
            EmitFsFindFirst(patternSlot, findSlot, handleSlot);
            Emit(0x48, 0x83, 0xF8, 0xFF);
            EmitJccLocal(0x4, fillDoneLabel);        // je fillDone (raced empty)
            MarkLocalLabel(fillLoopLabel);
            EmitMovRegFromMem(Rdx, findSlot);
            EmitFsJumpIfRealName(fillItLabel, fillNextLabel);
            MarkLocalLabel(fillItLabel);
            // name string: len via wcslen, alloc, copy
            EmitMovRegFromMem(Rax, findSlot);
            Emit(0x48, 0x83, 0xC0, 0x2C);            // add rax, 44 (cFileName)
            EmitFsWcsLen(lenSlot);
            EmitMovRegFromMem(Rdx, lenSlot);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12);            // add rdx, 18
            EmitFsAllocScratch(nameSlot);
            EmitMovRegFromMem(Rax, nameSlot);
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);
            EmitMovRegFromMem(Rsi, findSlot);
            Emit(0x48, 0x83, 0xC6, 0x2C);            // add rsi, 44
            EmitMovRegFromMem(Rdi, nameSlot);
            Emit(0x48, 0x83, 0xC7, 0x10);            // add rdi, 16
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitRegReg(0x01, Rcx, Rcx);
            Emit(0xF3, 0xA4);                        // rep movsb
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
            EmitFsSuccessTail(resultSlot, promiseMode, callbackMode, hasData: true);
            EmitJmp(doneLabel);
            MarkLocalLabel(errorLabel);
            EmitFsErrorBlock(resultSlot, promiseMode, callbackMode, "ENOENT", "ENOENT: no such file or directory");
            MarkLocalLabel(doneLabel);
        }

        private void EmitFsMkdir(IrInstruction instruction, bool promiseMode, bool callbackMode)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            int resultSlot = SlotOffset(instruction.Result);
            string errorLabel = NewLocalLabel("fs-mkdir-error");
            string doneLabel = NewLocalLabel("fs-mkdir-done");
            LoadIntOperand(path, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            if (instruction.Name == "fsmkdir:recursive")
            {
                int tempSlot = SlotOffset("$pathDst");
                int iSlot = StrNumSlot;
                EmitMovRegFromMem(Rdx, StrArgSlot);
                EmitMovRegFromMemDisp(Rdx, Rdx, 0);
                Emit(0x48, 0xC1, 0xE2, 0x01);
                Emit(0x48, 0x83, 0xC2, 0x02);
                EmitFsAllocScratch(tempSlot);
                EmitMovRegFromMem(Rsi, StrArgSlot);
                Emit(0x48, 0x83, 0xC6, 0x10);
                EmitMovRegFromMem(Rdi, tempSlot);
                EmitMovRegFromMem(Rcx, StrArgSlot);
                EmitMovRegFromMemDisp(Rcx, Rcx, 0);
                Emit(0x48, 0xC1, 0xE1, 0x01);
                Emit(0xF3, 0xA4); // rep movsb (temp is zero-filled: nul at pathLen)
                EmitXor32(Rax);
                EmitMovMemFromReg(iSlot, Rax);
                string loopLabel = NewLocalLabel("fs-mkdir-rec-loop");
                string createLabel = NewLocalLabel("fs-mkdir-rec-create");
                string nextLabel = NewLocalLabel("fs-mkdir-rec-next");
                string finishLabel = NewLocalLabel("fs-mkdir-rec-finish");
                MarkLocalLabel(loopLabel);
                // dx = temp[i]; jump to create when '\\', '/' or end (word 0 at pathLen)
                EmitMovRegFromMem(Rax, tempSlot);
                EmitMovRegFromMem(Rcx, iSlot);
                Emit(0x66, 0x8B, 0x14, 0x48);            // mov dx, [rax+rcx*2]
                Emit(0x66, 0x83, 0xFA, 0x5C);            // cmp dx, '\\'
                EmitJccLocal(0x4, createLabel);          // je create
                Emit(0x66, 0x83, 0xFA, 0x2F);            // cmp dx, '/'
                EmitJccLocal(0x4, createLabel);          // je create
                EmitMovRegFromMem(Rax, iSlot);
                EmitMovRegFromMem(Rcx, StrArgSlot);
                EmitMovRegFromMemDisp(Rcx, Rcx, 0);
                EmitRegReg(0x39, Rax, Rcx);              // cmp i, pathLen
                EmitJccLocal(0x3, createLabel);          // jae create (final segment)
                EmitJmp(nextLabel);
                MarkLocalLabel(createLabel);
                EmitMovMemFromReg(ArrTmpSlot, Rdx);      // save char
                EmitMovRegFromMem(Rax, tempSlot);
                EmitMovRegFromMem(Rcx, iSlot);
                Emit(0x48, 0xC1, 0xE1, 0x01);            // shl rcx, 1
                Emit(0x66, 0xC7, 0x04, 0x08, 0x00, 0x00); // mov word [rax+rcx], 0
                EmitMovRegFromMem(Rcx, tempSlot);
                EmitXor32(Rdx);
                Emit(0x48, 0x83, 0xEC, 0x20);
                EmitBinderCall("CreateDirectoryW");
                Emit(0x48, 0x83, 0xC4, 0x20);
                EmitMovRegFromMem(Rax, tempSlot);
                EmitMovRegFromMem(Rcx, iSlot);
                Emit(0x48, 0xC1, 0xE1, 0x01);
                EmitMovRegFromMem(Rdx, ArrTmpSlot);
                Emit(0x66, 0x89, 0x14, 0x08);            // mov [rax+rcx], dx (restore; rcx pre-doubled)
                EmitMovRegFromMem(Rax, iSlot);
                EmitMovRegFromMem(Rcx, StrArgSlot);
                EmitMovRegFromMemDisp(Rcx, Rcx, 0);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, finishLabel);          // jae finish (i == pathLen)
                MarkLocalLabel(nextLabel);
                EmitIncSlot("$strNum");
                EmitJmp(loopLabel);
                MarkLocalLabel(finishLabel);
            }
            else
            {
                LoadIntOperand(path, Rcx, OperationName(instruction));
                Emit(0x48, 0x83, 0xC1, 0x10); // add rcx, 16
                EmitXor32(Rdx);
                Emit(0x48, 0x83, 0xEC, 0x20);
                EmitBinderCall("CreateDirectoryW");
                Emit(0x48, 0x83, 0xC4, 0x20);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, errorLabel); // je error (EEXIST etc.)
            }
            EmitFsSuccessTail(resultSlot, promiseMode, callbackMode, hasData: false);
            EmitJmp(doneLabel);
            MarkLocalLabel(errorLabel);
            EmitFsErrorBlock(resultSlot, promiseMode, callbackMode, "EEXIST", "EEXIST: file already exists");
            MarkLocalLabel(doneLabel);
        }

        private void EmitFsRm(IrInstruction instruction, bool promiseMode, bool callbackMode)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            int resultSlot = SlotOffset(instruction.Result);
            bool force = instruction.Name?.Contains("force", StringComparison.Ordinal) == true;
            bool recursive = instruction.Name?.Contains("recursive", StringComparison.Ordinal) == true;
            string errorLabel = NewLocalLabel("fs-rm-error");
            string doneLabel = NewLocalLabel("fs-rm-done");
            string successLabel = NewLocalLabel("fs-rm-success");
            string missingLabel = NewLocalLabel("fs-rm-missing");
            string dirLabel = NewLocalLabel("fs-rm-dir");
            string fileLabel = NewLocalLabel("fs-rm-file");
            string perrLabel = NewLocalLabel("fs-rm-perm");
            string missingErrLabel = NewLocalLabel("fs-rm-missing-err");
            LoadIntOperand(path, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            // attrs = GetFileAttributesW(path+16)
            LoadIntOperand(path, Rcx, OperationName(instruction));
            Emit(0x48, 0x83, 0xC1, 0x10);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetFileAttributesW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            Emit(0x83, 0xF8, 0xFF); // cmp eax, INVALID_FILE_ATTRIBUTES
            EmitJccLocal(0x4, missingLabel); // je missing
            Emit(0xA9); EmitInt32(0x10);     // test eax, FILE_ATTRIBUTE_DIRECTORY
            EmitJccLocal(0x5, dirLabel);     // jne dir
            EmitJmp(fileLabel);
            MarkLocalLabel(missingLabel);
            if (force) EmitJmp(successLabel);
            EmitJmp(missingErrLabel);
            MarkLocalLabel(fileLabel);
            LoadIntOperand(path, Rcx, OperationName(instruction));
            Emit(0x48, 0x83, 0xC1, 0x10);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("DeleteFileW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, perrLabel); // je perm-error
            EmitJmp(successLabel);
            MarkLocalLabel(dirLabel);
            if (!recursive)
            {
                LoadIntOperand(path, Rcx, OperationName(instruction));
                Emit(0x48, 0x83, 0xC1, 0x10);
                Emit(0x48, 0x83, 0xEC, 0x20);
                EmitBinderCall("RemoveDirectoryW");
                Emit(0x48, 0x83, 0xC4, 0x20);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, errorLabel); // je error (ENOTEMPTY)
                EmitJmp(successLabel);
            }
            else
            {
                EmitFsRmRecursive(path);
                EmitJmp(successLabel);
            }
            MarkLocalLabel(perrLabel);
            // share the generic error block by jumping with EPERM via a
            // dedicated tail: fallthrough layout below keeps one error label
            // per code by emitting the EPERM block here and ENOENT/ENOTEMPTY
            // at errorLabel (selected by instruction flow).
            EmitFsErrorBlock(resultSlot, promiseMode, callbackMode, "EPERM", "EPERM: operation not permitted");
            EmitJmp(doneLabel);
            MarkLocalLabel(successLabel);
            EmitFsSuccessTail(resultSlot, promiseMode, callbackMode, hasData: false);
            EmitJmp(doneLabel);
            MarkLocalLabel(errorLabel);
            EmitFsErrorBlock(resultSlot, promiseMode, callbackMode, "ENOTEMPTY", "ENOTEMPTY: directory not empty");
            EmitJmp(doneLabel);
            MarkLocalLabel(missingErrLabel);
            EmitFsErrorBlock(resultSlot, promiseMode, callbackMode, "ENOENT", "ENOENT: no such file or directory");
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Iterative recursive directory removal (TR-044): an explicit
        /// stack of directory string pointers in $arrNew (1024 entries);
        /// files are DeleteFile'd, directories pushed and RemoveDirectory'd
        /// after their contents. Best-effort: failures are ignored.</summary>
        private void EmitFsRmRecursive(IrOperand path)
        {
            int stackSlot = ArrNewSlot;
            int countSlot = StrNum2Slot;
            int findSlot = SlotOffset("$utf8Buf");
            int patternSlot = SlotOffset("$pathBase");
            int handleSlot = SlotOffset("$fsHandle");
            int lenSlot = ArrLenSlot;
            int fullSlot = ArrResSlot;
            int dirLenSlot = SlotOffset("$pathSegLen");
            string mainLoopLabel = NewLocalLabel("fs-rmw-loop");
            string emptyLabel = NewLocalLabel("fs-rmw-empty");
            string entryLoopLabel = NewLocalLabel("fs-rmw-entryloop");
            string entryItLabel = NewLocalLabel("fs-rmw-entryit");
            string entryNextLabel = NewLocalLabel("fs-rmw-entrynext");
            string afterEntriesLabel = NewLocalLabel("fs-rmw-after");
            string removeDirLabel = NewLocalLabel("fs-rmw-remove");
            string pushDirLabel = NewLocalLabel("fs-rmw-pushdir");
            string taggedLabel = NewLocalLabel("fs-rmw-tagged");
            string skipSelfLabel = NewLocalLabel("fs-rmw-skipself");
            string mainDirLabel = NewLocalLabel("fs-rmw-maindir");

            // stack: 1024 string pointers; push the root ($strArg holds it)
            EmitMovRegImm64(Rdx, 8192);
            EmitFsAllocScratch(stackSlot);
            EmitMovRegFromMem(Rax, stackSlot);
            EmitXor32(Rcx);
            EmitMovRegFromMem(Rdx, StrArgSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 0);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(countSlot, Rax);
            // find data (1024) and pattern buffer ((rootLen+300)*2 + 8)
            EmitMovRegImm64(Rdx, 1024);
            EmitFsAllocScratch(findSlot);
            EmitMovRegFromMem(Rdx, StrArgSlot);
            EmitMovRegFromMemDisp(Rdx, Rdx, 0);
            Emit(0x48, 0x81, 0xC2); EmitInt32(300); // add rdx, 300
            Emit(0x48, 0xC1, 0xE2, 0x01);            // shl rdx, 1
            Emit(0x48, 0x83, 0xC2, 0x08);            // add rdx, 8
            EmitFsAllocScratch(patternSlot);

            MarkLocalLabel(mainLoopLabel);
            EmitMovRegFromMem(Rax, countSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, emptyLabel); // je empty (stack drained)
            Emit(0x48, 0x83, 0xE8, 0x01);   // sub rax, 1
            EmitMovMemFromReg(countSlot, Rax);
            EmitRegReg(0x89, Rcx, Rax); // mov rcx, rax (popped index)
            EmitMovRegFromMem(Rax, stackSlot);
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 0);
            EmitMovMemFromReg(StrArgSlot, Rdx); // dir = stack[--count]
            // Post-order marker: tagged entries (low bit) are removed now
            // that their children have been processed.
            Emit(0x48, 0xF7, 0xC2); EmitInt32(1); // test rdx, 1
            EmitJccLocal(0x5, taggedLabel);       // jne tagged
            EmitJmp(mainDirLabel);
            MarkLocalLabel(taggedLabel);
            Emit(0x48, 0x83, 0xE2, 0xFE);         // and rdx, -2 (clear tag)
            EmitMovMemFromReg(StrArgSlot, Rdx);
            EmitJmp(removeDirLabel);
            MarkLocalLabel(mainDirLabel);
            EmitMovRegFromMemDisp(Rax, Rdx, 0);
            EmitMovMemFromReg(dirLenSlot, Rax);
            // pattern = dir + "\\*" + nul
            EmitMovRegFromMem(Rsi, StrArgSlot);
            Emit(0x48, 0x83, 0xC6, 0x10);
            EmitMovRegFromMem(Rdi, patternSlot);
            EmitMovRegFromMem(Rcx, dirLenSlot);
            Emit(0x48, 0xC1, 0xE1, 0x01);
            Emit(0xF3, 0xA4); // rep movsb
            EmitMovRegFromMem(Rax, patternSlot);
            EmitMovRegFromMem(Rcx, dirLenSlot);
            Emit(0x48, 0xC1, 0xE1, 0x01);            // byte offset (rcx = dirLen*2)
            Emit(0x66, 0xC7, 0x04, 0x08, 0x5C, 0x00);        // mov word [rax+rcx], '\\'
            Emit(0x66, 0xC7, 0x44, 0x08, 0x02, 0x2A, 0x00);  // mov word [rax+rcx+2], '*'
            Emit(0x66, 0xC7, 0x44, 0x08, 0x04, 0x00, 0x00);  // mov word [rax+rcx+4], 0
            EmitFsFindFirst(patternSlot, findSlot, handleSlot);
            Emit(0x48, 0x83, 0xF8, 0xFF); // cmp rax, -1
            EmitJccLocal(0x4, removeDirLabel); // je removeDir (empty/unreadable)
            // Push this directory tagged (removed after its children), then
            // the entry loop pushes subdirectories on top of it.
            EmitMovRegFromMem(Rcx, countSlot);
            EmitMovRegImm64(Rdx, 1024);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x3, skipSelfLabel); // jae skipSelf (stack full)
            EmitMovRegFromMem(Rax, stackSlot);
            EmitMovRegFromMem(Rcx, countSlot);
            EmitMovRegFromMem(Rdx, StrArgSlot);
            Emit(0x48, 0x83, 0xCA, 0x01); // or rdx, 1
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 0);
            EmitIncSlot("$strNum2");
            MarkLocalLabel(skipSelfLabel);
            MarkLocalLabel(entryLoopLabel);
            EmitMovRegFromMem(Rdx, findSlot);
            EmitFsJumpIfRealName(entryItLabel, entryNextLabel);
            MarkLocalLabel(entryItLabel);
            // fullpath = dir + '\\' + name (alloc + copy) into $arrRes
            EmitMovRegFromMem(Rax, findSlot);
            Emit(0x48, 0x83, 0xC0, 0x2C); // add rax, 44 (cFileName)
            EmitFsWcsLen(lenSlot);
            EmitMovRegFromMem(Rax, dirLenSlot);
            Emit(0x48, 0x83, 0xC0, 0x01); // +1 ('\\')
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitRegReg(0x01, Rax, Rcx);  // total chars in rax
            EmitMovMemFromReg(StrNumSlot, Rax); // totalLen scratch
            EmitMovRegFromMem(Rdx, StrNumSlot);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12); // add rdx, 18
            EmitFsAllocScratch(fullSlot);
            EmitMovRegFromMem(Rax, fullSlot);
            EmitMovRegFromMem(Rcx, StrNumSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);
            EmitMovRegFromMem(Rsi, StrArgSlot);
            Emit(0x48, 0x83, 0xC6, 0x10); // add rsi, 16
            EmitMovRegFromMem(Rdi, fullSlot);
            Emit(0x48, 0x83, 0xC7, 0x10); // add rdi, 16
            EmitMovRegFromMem(Rcx, dirLenSlot);
            Emit(0x48, 0xC1, 0xE1, 0x01);
            Emit(0xF3, 0xA4); // rep movsb (dir)
            EmitMovRegFromMem(Rax, fullSlot);
            Emit(0x48, 0x83, 0xC0, 0x10); // add rax, 16
            EmitMovRegFromMem(Rcx, dirLenSlot);
            Emit(0x48, 0xC1, 0xE1, 0x01);
            Emit(0x66, 0xC7, 0x04, 0x08, 0x5C, 0x00); // mov word [rax+rcx], '\\'
            EmitMovRegFromMem(Rdi, fullSlot);
            Emit(0x48, 0x83, 0xC7, 0x10);
            EmitMovRegFromMem(Rcx, dirLenSlot);
            Emit(0x48, 0x83, 0xC1, 0x01); // inc rcx
            Emit(0x48, 0xC1, 0xE1, 0x01); // shl rcx, 1
            EmitRegReg(0x01, Rdi, Rcx);
            EmitMovRegFromMem(Rsi, findSlot);
            Emit(0x48, 0x83, 0xC6, 0x2C); // add rsi, 44
            EmitMovRegFromMem(Rcx, lenSlot);
            Emit(0x48, 0xC1, 0xE1, 0x01);
            Emit(0xF3, 0xA4); // rep movsb (name)
            // attrs = GetFileAttributesW(full+16)
            EmitMovRegFromMem(Rcx, fullSlot);
            Emit(0x48, 0x83, 0xC1, 0x10);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetFileAttributesW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            Emit(0xA9); EmitInt32(0x10); // test eax, FILE_ATTRIBUTE_DIRECTORY
            EmitJccLocal(0x5, pushDirLabel); // jne pushDir
            // DeleteFileW(full+16)
            EmitMovRegFromMem(Rcx, fullSlot);
            Emit(0x48, 0x83, 0xC1, 0x10);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("DeleteFileW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitJmp(entryNextLabel);
            MarkLocalLabel(pushDirLabel);
            EmitMovRegFromMem(Rcx, countSlot);
            EmitMovRegImm64(Rdx, 1024);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x3, entryNextLabel); // jae entryNext (stack full: skip)
            EmitMovRegFromMem(Rax, stackSlot);
            EmitMovRegFromMem(Rcx, countSlot);
            EmitMovRegFromMem(Rdx, fullSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 0);
            EmitIncSlot("$strNum2");
            MarkLocalLabel(entryNextLabel);
            EmitFsFindNext(handleSlot, findSlot);
            Emit(0x85, 0xC0); // test eax, eax
            EmitJccLocal(0x5, entryLoopLabel); // jne entryLoop
            EmitJmp(removeDirLabel);
            MarkLocalLabel(removeDirLabel);
            EmitFsFindClose(handleSlot);
            MarkLocalLabel(afterEntriesLabel);
            // RemoveDirectoryW(dir+16) (best effort)
            EmitMovRegFromMem(Rcx, StrArgSlot);
            Emit(0x48, 0x83, 0xC1, 0x10);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("RemoveDirectoryW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitJmp(mainLoopLabel);
            MarkLocalLabel(emptyLabel);
            _ = path;
        }

        // ---------- read streams (TR-046) ----------
        // Stream objects are dyn objects ({path, _dataCb, _endCb, _errorCb,
        // _started, _ended, _errorObj}) with header[8] = StreamMagic.
        // .on('data', cb) pumps synchronously: the file is delivered in
        // bounded string chunks (32768 chars = Node's 64 KiB highWaterMark
        // in UTF-16 terms), then 'end' fires (immediately if registered
        // late); open failures deliver 'error' with an fs Error object.

        private const long StreamMagic = 0x53545245414D3101;
        private const long WriteStreamMagic = 0x5753545245414D01;
        // http objects (TR-054): header[8] magics for server/request/response.

        private void EmitFsCreateReadStream(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            LoadIntOperand(path, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            EmitAllocRaw(0, StreamMagic, 32);
            EmitMovMemFromReg(resultSlot, Rax);
            EmitFsDynStore(resultSlot, "path", StrArgSlot);
            // Chunk mode: 1 = utf8 strings, 0/absent = Buffers (Node default).
            EmitMovRegImm64(Rax, instruction.Name == "bufsenc:utf8" ? 1 : 0);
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
            IrOperand path = RequireFsStringOperand(instruction, 0);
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
