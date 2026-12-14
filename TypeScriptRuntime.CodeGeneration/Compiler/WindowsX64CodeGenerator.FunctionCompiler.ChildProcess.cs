// <summary>
// WindowsX64CodeGenerator.FunctionCompiler.ChildProcess.cs — child_process
// primitives (TR-062): CreateProcessW + anonymous pipes behind
// stdlib/child_process.ts, plus the drain-loop child step.
//
// Child object (160B raw, header0=0, magic@8 ChildMagic):
//   +16 process handle, +24 pid, +32 stdout read handle, +40 stderr read
//   handle, +48 stdin write handle, +56 exit code (-1 running), +64 state
//   flags (1 spawnFired, 2 stdoutEOF, 4 stderrEOF, 8 exited), +72 next in
//   the blob+192 child list, +80..104 event callbacks (spawn, error, exit,
//   close), +112 stdout-data cb, +120 stderr-data cb. Callbacks are closure
//   pointers invoked by the drain step via task-shaped nodes.
// </summary>

using TypeScriptRuntime.IntermediateRepresentation;

namespace TypeScriptRuntime.CodeGeneration;

public partial class WindowsX64CodeGenerator
{
    private sealed partial class FunctionCompiler
    {
        private const long ChildMagic = 0x43484C4450524F43; // "CHLDPROC"

        private void EmitChildCall(IrInstruction instruction, string target)
        {
            switch (target)
            {
                case "$nodeChildSpawn": EmitChildSpawn(instruction); break;
                case "$nodeChildSetCallback": EmitChildSetCallback(instruction); break;
                case "$nodeChildGetPid": EmitChildGetPid(instruction); break;
                case "$nodeChildTerminate": EmitChildTerminate(instruction); break;
                case "$nodeChildWriteStdin": EmitChildWriteStdin(instruction); break;
                case "$nodeChildCloseStdin": EmitChildCloseStdin(instruction); break;
                case "$nodeChildGetExitCode": EmitChildGetExitCode(instruction); break;
                default: throw Unsupported(target, instruction);
            }
        }

        private void EmitLeaRegDisp(int reg, int baseReg, int disp)
        {
            Emit(Rex(w: true, r: reg >= 8, b: baseReg >= 8), 0x8D, ModRm(2, reg, baseReg));
            EmitInt32(disp);
        }

        /// <summary>childprocess-primitives.spawn(cmdline, cwd, envBlock,
        /// kinds) → child object or negative errno (TR-062). kinds packs
        /// per-stream stdio kinds (0 ignore, 1 inherit, 2 pipe) in bytes
        /// 0/1/2 (stdin/stdout/stderr). On Linux the same shapes go through
        /// the CreateProcessW thunk (fork+execve fills the object).</summary>
        private void EmitChildSpawn(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 4) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            // Scratch slots alias existing frame slots (no new fixed slots:
            // slot-count changes re-trigger a latent argv parity bug, TR-062).
            int objSlot = SlotOffset("$sigNode");
            int heapSlot = SlotOffset("$pathBase");
            int cmdSlot = SlotOffset("$argvStr");
            int tmpSlot = SlotOffset("$sigCb");
            int tmp2Slot = SlotOffset("$sigPrev");
            int segSlot = SlotOffset("$pathSeg");
            int segLenSlot = SlotOffset("$pathSegLen");
            int cwdSlot = SlotOffset("$concatL");
            int envSlot = SlotOffset("$concatR");
            int kindsSlot = SlotOffset("$sigId");
            string doneLabel = NewLocalLabel("child-spawn-done");
            string failLabel = NewLocalLabel("child-spawn-fail");

            LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$nodeChildSpawn");
            EmitMovMemFromReg(segSlot, Rax);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);      // cmdline char length
            EmitMovMemFromReg(segLenSlot, Rcx);
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, "$nodeChildSpawn");
            EmitMovMemFromReg(cwdSlot, Rax);
            LoadIntOperand(instruction.Arguments[2].Operand, Rax, "$nodeChildSpawn");
            EmitMovMemFromReg(envSlot, Rax);
            LoadIntOperand(instruction.Arguments[3].Operand, Rax, "$nodeChildSpawn");
            EmitMovMemFromReg(kindsSlot, Rax);

            if (linuxMode)
            {
                // Child object first (zeroed arena memory); the thunk fills
                // handles/pid and returns 0 or a negative errno.
                string cwdWideLabel = NewLocalLabel("child-linux-cwdwide");
                string cwdDoneLabel = NewLocalLabel("child-linux-cwddone");
                string envWideLabel = NewLocalLabel("child-linux-envwide");
                string envDoneLabel = NewLocalLabel("child-linux-envdone");
                EmitAllocRaw(0, ChildMagic, 160);
                EmitMovMemFromReg(objSlot, Rax);
                EmitMovRegImm64(Rcx, -1);
                EmitMovMemDispFromReg(56, Rax, Rcx); // exitCode = -1
                EmitMovRegFromMem(Rcx, objSlot);
                EmitMovRegFromMem(Rdx, segSlot);
                Emit(0x48, 0x83, 0xC2, 0x10);        // rdx = cmdline wide ptr
                EmitMovRegFromMem(R8, cwdSlot);
                EmitRegReg(0x85, R8, R8);
                EmitJccLocal(0x4, cwdDoneLabel);     // je cwddone (NULL stays 0)
                Emit(0x48, 0x83, 0xC0, 0x10);        // r8 += 16
                MarkLocalLabel(cwdWideLabel);
                MarkLocalLabel(cwdDoneLabel);
                EmitMovRegFromMem(R9, envSlot);
                EmitRegReg(0x85, R9, R9);
                EmitJccLocal(0x4, envDoneLabel);     // je envdone (NULL stays 0)
                Emit(0x48, 0x83, 0xC1, 0x10);        // r9 += 16
                MarkLocalLabel(envWideLabel);
                MarkLocalLabel(envDoneLabel);
                EmitMovRegFromMem(Rax, kindsSlot);
                EmitSubRsp(48);
                EmitMovMemFromReg(32, Rax);
                EmitBinderCall("CreateProcessW");
                EmitAddRsp(48);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x5, failLabel);        // jne fail (negative errno)
                EmitMovRegFromMem(Rax, objSlot);
                EmitMovMemFromReg(resultSlot, Rax);
                EmitJmp(doneLabel);
            }
            else
            {
                // Heap scratch: STARTUPINFO@0 (104), PROCESS_INFORMATION@104
                // (24), pipe handles @128 stdinR, @136 stdinW, @144 stdoutR,
                // @152 stdoutW, @160 stderrR, @168 stderrW (208 total).
                EmitAllocRaw(0, 0, 208);
                EmitMovMemFromReg(heapSlot, Rax);
                // Mutable command line copy (CreateProcessW edits it in place).
                EmitMovRegFromMem(Rdx, segLenSlot);
                EmitRegReg(0x01, Rdx, Rdx);
                Emit(0x48, 0x83, 0xC2, 0x20);         // +32 slack (NUL + padding)
                EmitXor32(Rcx);
                Emit(0x41, 0xB8); EmitInt32(0x3000);
                Emit(0x41, 0xB9); EmitInt32(0x40);
                EmitCallVirtualAllocRaw();
                EmitMovMemFromReg(cmdSlot, Rax);
                EmitMovRegFromMem(Rsi, segSlot);
                Emit(0x48, 0x83, 0xC6, 0x10);        // rsi = cmdline+16
                EmitMovRegFromMem(Rdi, cmdSlot);
                EmitMovRegFromMem(Rcx, segLenSlot);
                EmitRegReg(0x01, Rcx, Rcx);
                Emit(0xF3, 0xA4);                    // rep movsb
                // Decode kinds: stdin→tmp, stdout→tmp2, stderr→fsSize.
                EmitMovRegFromMem(Rax, kindsSlot);
                EmitMovRegImm64(Rcx, 255);
                EmitRegReg(0x21, Rax, Rcx);          // and rax, rcx
                EmitMovMemFromReg(tmpSlot, Rax);
                EmitMovRegFromMem(Rax, kindsSlot);
                Emit(0x48, 0xC1, 0xE8, 0x08);        // shr rax, 8
                EmitMovRegImm64(Rcx, 255);
                EmitRegReg(0x21, Rax, Rcx);
                EmitMovMemFromReg(tmp2Slot, Rax);
                EmitMovRegFromMem(Rax, kindsSlot);
                Emit(0x48, 0xC1, 0xE8, 0x10);        // shr rax, 16
                EmitMovRegImm64(Rcx, 255);
                EmitRegReg(0x21, Rax, Rcx);
                EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
                // Pipes per kind==2 (stdin pair, stdout pair, stderr pair).
                EmitChildCreatePipe(heapSlot, 128, tmpSlot);
                EmitChildCreatePipe(heapSlot, 144, tmp2Slot);
                EmitChildCreatePipe(heapSlot, 160, SlotOffset("$fsSize"));
                // STARTUPINFO: cb=104, dwFlags=STARTF_USESTDHANDLES(0x100).
                EmitMovRegFromMem(Rax, heapSlot);
                Emit(0xC7, 0x00); EmitInt32(104);    // mov dword [rax], 104
                Emit(0xC7, 0x40, 60); EmitInt32(0x100); // mov dword [rax+60], 0x100
                EmitChildStdHandle(heapSlot, 80, tmpSlot, -10, 128);   // stdin
                EmitChildStdHandle(heapSlot, 88, tmp2Slot, -11, 152);  // stdout (write end)
                EmitChildStdHandle(heapSlot, 96, SlotOffset("$fsSize"), -12, 168); // stderr (write end)
                // Child object.
                EmitAllocRaw(0, ChildMagic, 160);
                EmitMovMemFromReg(objSlot, Rax);
                EmitMovRegImm64(Rcx, -1);
                EmitMovMemDispFromReg(56, Rax, Rcx); // exitCode = -1
                // env/cwd wide pointers into $pathTotal/$pathWritten (0 stays 0).
                EmitChildWideArg(envSlot, SlotOffset("$pathTotal"));
                EmitChildWideArg(cwdSlot, SlotOffset("$pathWritten"));
                // CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, env, cwd, si, pi)
                EmitXor32(Rcx);
                EmitMovRegFromMem(Rdx, cmdSlot);
                EmitXor32(R8);
                EmitXor32(R9);
                EmitMovRegFromMem(R10, heapSlot);            // si = heap
                EmitMovRegFromMem(R11, heapSlot);
                Emit(0x49, 0x83, 0xC3, 0x68);                  // add r11, 104 (pi)
                EmitMovRegFromMem(Rax, SlotOffset("$pathTotal")); // env arg
                EmitMovRegFromMem(Rsi, SlotOffset("$pathWritten")); // cwd arg
                EmitMovRegFromMem(Rdx, cmdSlot);
                EmitSubRsp(80);
                EmitMovRegImm64(Rcx, 1);
                EmitMovMemFromReg(32, Rcx);                  // bInheritHandles
                EmitXor32(Rcx);
                EmitMovMemFromReg(40, Rcx);                  // dwCreationFlags
                EmitMovMemFromReg(48, Rax);                  // lpEnvironment
                EmitMovMemFromReg(56, Rsi);                  // lpCurrentDirectory
                EmitMovMemFromReg(64, R10);                  // lpStartupInfo
                EmitMovMemFromReg(72, R11);                  // lpProcessInformation
                EmitXor32(Rcx);
                EmitXor32(R8);
                EmitXor32(R9);
                EmitBinderCall("CreateProcessW");
                EmitAddRsp(80);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, failLabel);                // je fail
                // Success: fill child fields from pi/pipes, close child ends.
                EmitMovRegFromMem(Rax, heapSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 104);        // process handle
                EmitMovRegFromMem(Rax, objSlot);
                EmitMovMemDispFromReg(16, Rax, Rcx);
                EmitMovRegFromMem(Rax, heapSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 120);        // pid dword at pi+16
                EmitMovRegImm64(Rdx, 0xFFFFFFFF);
                EmitRegReg(0x21, Rcx, Rdx);
                EmitMovRegFromMem(Rax, objSlot);
                EmitMovMemDispFromReg(24, Rax, Rcx);
                // Parent pipe ends → child fields (+32 stdoutR, +40 stderrR, +48 stdinW).
                EmitChildStoreField(objSlot, heapSlot, 32, 144);
                EmitChildStoreField(objSlot, heapSlot, 40, 160);
                EmitChildStoreField(objSlot, heapSlot, 48, 136);
                // Thread handle [pi+8] and child pipe ends: close in parent.
                EmitChildCloseHeapHandle(heapSlot, 112);
                EmitChildCloseHeapHandle(heapSlot, 128);     // stdinR (child end)
                EmitChildCloseHeapHandle(heapSlot, 152);     // stdoutW (child end)
                EmitChildCloseHeapHandle(heapSlot, 168);     // stderrW (child end)
                EmitMovRegFromMem(Rax, objSlot);
                EmitMovMemFromReg(resultSlot, Rax);
            }
            // Link into the blob+192 child list (head prepend).
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 192);
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovMemDispFromReg(72, Rax, Rcx);     // child.next = head
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, objSlot);
            EmitMovMemDispFromReg(192, Rax, Rcx);    // head = child
            EmitJmp(doneLabel);
            MarkLocalLabel(failLabel);
            if (linuxMode)
            {
                // rax already holds the negative errno from the thunk.
                EmitMovMemFromReg(resultSlot, Rax);
            }
            else
            {
                Emit(0x48, 0x83, 0xEC, 0x20);
                EmitBinderCall("GetLastError");
                Emit(0x48, 0x83, 0xC4, 0x20);
                Emit(0x48, 0xF7, 0xD8);              // neg rax
                EmitMovMemFromReg(resultSlot, Rax);
                // Close any pipe handles created before the failure.
                foreach (int off in new[] { 128, 136, 144, 152, 160, 168 })
                    EmitChildCloseHeapHandle(heapSlot, off);
            }
            MarkLocalLabel(doneLabel);
        }

        /// <summary>CreatePipe pair at heap+off (read@off, write@off+8) when
        /// the kind slot == 2, marking the write end inheritable.</summary>
        private void EmitChildCreatePipe(int heapSlot, int off, int kindSlot)
        {
            string skipLabel = NewLocalLabel("child-pipe-skip");
            EmitMovRegFromMem(Rax, kindSlot);
            EmitMovRegImm64(Rcx, 2);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x5, skipLabel);            // jne skip
            EmitMovRegFromMem(Rax, heapSlot);
            EmitLeaRegDisp(Rcx, Rax, off);
            EmitLeaRegDisp(Rdx, Rax, off + 8);
            EmitXor32(R8);
            EmitXor32(R9);
            EmitSubRsp(32);
            EmitBinderCall("CreatePipe");
            EmitAddRsp(32);
            // SetHandleInformation(writeEnd, HANDLE_FLAG_INHERIT=1, 1)
            EmitMovRegFromMem(Rax, heapSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, off + 8);
            EmitMovRegImm64(Rdx, 1);
            EmitMovRegImm64(R8, 1);
            EmitXor32(R9);
            EmitSubRsp(32);
            EmitBinderCall("SetHandleInformation");
            EmitAddRsp(32);
            MarkLocalLabel(skipLabel);
        }

        /// <summary>Write one STARTUPINFO std handle field: pipe child end
        /// (kind 2, heap+childEndOff), GetStdHandle inherited (kind 1), or
        /// NULL (kind 0).</summary>
        private void EmitChildStdHandle(int heapSlot, int siOff, int kindSlot, long stdId, int childEndOff)
        {
            string pipeLabel = NewLocalLabel("child-std-pipe");
            string doneLabel = NewLocalLabel("child-std-done");
            EmitMovRegFromMem(Rax, kindSlot);
            EmitMovRegImm64(Rcx, 2);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x4, pipeLabel);            // je pipe
            EmitMovRegFromMem(Rax, kindSlot);
            EmitMovRegImm64(Rcx, 1);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x5, doneLabel);            // jne done (NULL handle: field already 0)
            EmitMovRegImm64(Rcx, stdId);
            EmitSubRsp(32);
            EmitBinderCall("GetStdHandle");
            EmitAddRsp(32);
            EmitMovMemFromReg(SlotOffset("$pathWritten"), Rax); // temp (dead after this)
            EmitMovRegFromMem(Rax, heapSlot);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathWritten"));
            EmitMovMemDispFromReg(siOff, Rax, Rcx);
            EmitJmp(doneLabel);
            MarkLocalLabel(pipeLabel);
            EmitMovRegFromMem(Rax, heapSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, childEndOff);
            EmitMovMemDispFromReg(siOff, Rax, Rcx);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>wideArgSlot = operand ptr == 0 ? 0 : ptr+16 (string payload).</summary>
        private void EmitChildWideArg(int ptrSlot, int wideSlot)
        {
            string zeroLabel = NewLocalLabel("child-wide0");
            string doneLabel = NewLocalLabel("child-wide-done");
            EmitMovRegFromMem(Rax, ptrSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, zeroLabel);            // je zero
            Emit(0x48, 0x83, 0xC0, 0x10);            // add rax, 16
            EmitMovMemFromReg(wideSlot, Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(zeroLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(wideSlot, Rax);
            MarkLocalLabel(doneLabel);
        }

        private void EmitChildStoreField(int objSlot, int heapSlot, int objOff, int heapOff)
        {
            EmitMovRegFromMem(Rax, heapSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, heapOff);
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovMemDispFromReg(objOff, Rax, Rcx);
        }

        private void EmitChildCloseHeapHandle(int heapSlot, int heapOff)
        {
            string skipLabel = NewLocalLabel("child-close-skip");
            EmitMovRegFromMem(Rax, heapSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, heapOff);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, skipLabel);            // je skip (zero handle)
            EmitSubRsp(32);
            EmitBinderCall("CloseHandle");
            EmitAddRsp(32);
            MarkLocalLabel(skipLabel);
        }

        private void EmitChildSetCallback(IrInstruction instruction)
        {
            if (instruction.Arguments.Count != 3) throw Unsupported(instruction);
            int rawSlot = SlotOffset("$sigNode");
            int kindSlot = SlotOffset("$sigId");
            int cbSlot = SlotOffset("$sigCb");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$nodeChildSetCallback");
            EmitMovMemFromReg(rawSlot, Rax);
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, "$nodeChildSetCallback");
            EmitMovMemFromReg(kindSlot, Rax);
            LoadIntOperand(instruction.Arguments[2].Operand, Rax, "$nodeChildSetCallback");
            EmitMovMemFromReg(cbSlot, Rax);
            EmitMovRegFromMem(Rax, rawSlot);
            EmitMovRegFromMem(Rcx, kindSlot);
            Emit(0x48, 0xC1, 0xE1, 0x03);            // shl rcx, 3
            Emit(0x48, 0x83, 0xC1, 0x50);            // add rcx, 80 (cb base)
            EmitRegReg(0x01, Rax, Rcx);              // rax += rcx
            EmitMovRegFromMem(Rcx, cbSlot);
            Emit(0x48, 0x89, 0x08);                  // mov [rax], rcx
            if (instruction.Result is not null)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        private void EmitChildGetPid(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$nodeChildGetPid");
            EmitMovRegFromMemDisp(Rax, Rax, 24);
            EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
        }

        private void EmitChildGetExitCode(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$nodeChildGetExitCode");
            EmitMovRegFromMemDisp(Rax, Rax, 56);
            EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
        }

        private void EmitChildTerminate(IrInstruction instruction)
        {
            if (instruction.Arguments.Count != 1) throw Unsupported(instruction);
            string zeroLabel = NewLocalLabel("child-term-zero");
            string doneLabel = NewLocalLabel("child-term-done");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$nodeChildTerminate");
            EmitMovRegFromMemDisp(Rcx, Rax, 16);     // process handle
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, zeroLabel);            // je zero (already gone)
            EmitMovRegImm64(Rdx, 1);                 // exit code
            EmitSubRsp(32);
            EmitBinderCall("TerminateProcess");
            EmitAddRsp(32);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, doneLabel);            // jne done (rax = BOOL)
            MarkLocalLabel(zeroLabel);
            EmitXor32(Rax);
            MarkLocalLabel(doneLabel);
            if (instruction.Result is not null)
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
        }

        private void EmitChildWriteStdin(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 2) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int objSlot = SlotOffset("$sigNode");
            int bufSlot = SlotOffset("$sigCb");
            int writtenSlot = SlotOffset("$sigPrev");
            string badLabel = NewLocalLabel("child-stdin-bad");
            string errLabel = NewLocalLabel("child-stdin-err");
            string endLabel = NewLocalLabel("child-stdin-end");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$nodeChildWriteStdin");
            EmitMovMemFromReg(objSlot, Rax);
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, "$nodeChildWriteStdin");
            EmitMovMemFromReg(bufSlot, Rax);
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 48);     // stdin write handle
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, badLabel);             // je bad (no stdin pipe)
            EmitMovRegFromMem(Rdx, bufSlot);
            EmitMovRegFromMemDisp(R8, Rdx, 0);       // length = [buf]
            Emit(0x48, 0x83, 0xC2, 0x10);            // rdx = payload
            EmitXor32(Rax);
            EmitMovMemFromReg(writtenSlot, Rax);     // zero: WriteFile writes a DWORD count
            EmitLeaRegRspDisp(R9, writtenSlot);      // r9 = &written (arg4, register)
            EmitSubRsp(48);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);            // lpOverlapped = NULL (arg5)
            EmitBinderCall("WriteFile");
            EmitAddRsp(48);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, endLabel);             // jne end (result set below? no: fallthrough sets it)
            EmitJmp(errLabel);
            MarkLocalLabel(endLabel);
            EmitMovRegFromMem(Rax, writtenSlot);
            EmitMovMemFromReg(resultSlot, Rax);
            EmitJmp(errLabel + "-done");
            MarkLocalLabel(errLabel);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetLastError");
            Emit(0x48, 0x83, 0xC4, 0x20);
            Emit(0x48, 0xF7, 0xD8);                  // neg rax
            EmitMovMemFromReg(resultSlot, Rax);
            EmitJmp(errLabel + "-done");
            MarkLocalLabel(badLabel);
            EmitMovRegImm64(Rax, -9);
            EmitMovMemFromReg(resultSlot, Rax);
            MarkLocalLabel(errLabel + "-done");
        }

        private void EmitChildCloseStdin(IrInstruction instruction)
        {
            if (instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int objSlot = SlotOffset("$sigNode");
            string doneLabel = NewLocalLabel("child-stdin-close-done");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$nodeChildCloseStdin");
            EmitMovMemFromReg(objSlot, Rax);
            EmitMovRegFromMemDisp(Rcx, Rax, 48);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, doneLabel);            // je done (already closed)
            EmitSubRsp(32);
            EmitBinderCall("CloseHandle");
            EmitAddRsp(32);
            EmitMovRegFromMem(Rax, objSlot);
            EmitXor32(Rcx);
            EmitMovMemDispFromReg(48, Rax, Rcx);
            MarkLocalLabel(doneLabel);
            if (instruction.Result is not null)
            {
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>Fire a child callback only when one is registered
        /// (cb slot at child+cbDisp nonzero); otherwise skip.</summary>
        private void EmitFireChildCallbackIfSet(int cbDisp, int argc, int[] argSlots)
        {
            string skipLabel = NewLocalLabel("child-fire-skip");
            EmitMovRegFromMem(Rax, SlotOffset("$sigNode"));
            EmitMovRegFromMemDisp(Rcx, Rax, cbDisp);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, skipLabel);            // je skip (no callback)
            EmitFireChildCallback(cbDisp, argc, argSlots);
            MarkLocalLabel(skipLabel);
        }

        /// <summary>Fire one child callback from the drain step: build a
        /// task-shaped node {cb@16, argc@40, args@48..} in $mtTask and run
        /// the timer-callback invoker. argSlots are frame slots holding the
        /// argument values (read before the invoke clobbers registers).</summary>
        private void EmitFireChildCallback(int cbDisp, int argc, int[] argSlots)
        {
            int cbSlot = SlotOffset("$sigCb");
            EmitMovRegFromMem(Rax, SlotOffset("$sigNode"));
            EmitMovRegFromMemDisp(Rcx, Rax, cbDisp);
            EmitMovMemFromReg(cbSlot, Rcx);
            EmitAllocRaw(0, 0, 120);
            EmitMovMemFromReg(MtTaskSlot, Rax);
            EmitMovRegFromMem(Rcx, cbSlot);
            EmitMovMemDispFromReg(16, Rax, Rcx);
            EmitMovRegImm64(Rcx, argc);
            EmitMovMemDispFromReg(40, Rax, Rcx);
            for (int i = 0; i < argc; i++)
            {
                EmitMovRegFromMem(Rcx, argSlots[i]);
                EmitMovMemDispFromReg(48 + i * 8, Rax, Rcx);
            }
            EmitInvokeTimerCallback();
        }

        /// <summary>Child step (TR-062): walk the blob+192 list; per child,
        /// fire spawn once, drain available stdout/stderr pipe data, poll
        /// exit, and finalize (close handles + close callback) once exited
        /// with both pipes at EOF. Sleeps 1ms when nothing progressed.</summary>
        private void EmitChildStep(string loopLabel)
        {
            int curSlot = SlotOffset("$sigNode");
            int prevSlot = SlotOffset("$sigPrev");
            int stateSlot = SlotOffset("$sigReg");
            int availSlot = SlotOffset("$pathSeg");
            int progressSlot = SlotOffset("$sigId");
            int codeSlot = SlotOffset("$pathTotal");
            int bufSlot = SlotOffset("$argvStr");
            int zeroSlot = SlotOffset("$pathWritten");
            string curLoopLabel = NewLocalLabel("child-step-loop");
            string nextChildLabel = NewLocalLabel("child-step-next");
            string afterWalkLabel = NewLocalLabel("child-step-after");
            string stdoutEofLabel = NewLocalLabel("child-step-out-eof");
            string stderrEofLabel = NewLocalLabel("child-step-err-eof");

            EmitXor32(Rax);
            EmitMovMemFromReg(progressSlot, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(prevSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rax, Rax, 192);
            EmitMovMemFromReg(curSlot, Rax);
            MarkLocalLabel(curLoopLabel);
            EmitMovRegFromMem(Rax, curSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, afterWalkLabel);       // je after (list done)
            // state → $childTmp
            EmitMovRegFromMemDisp(Rax, Rax, 64);
            EmitMovMemFromReg(stateSlot, Rax);
            // spawn callback once (bit 1).
            {
                string skipSpawnLabel = NewLocalLabel("child-step-spawn-skip");
                EmitMovRegFromMem(Rax, stateSlot);
                EmitMovRegImm64(Rcx, 1);
                EmitRegReg(0x21, Rax, Rcx);
                EmitJccLocal(0x5, skipSpawnLabel);   // jne skip (already fired)
                EmitMovRegFromMem(Rax, curSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 80); // spawn cb
                EmitRegReg(0x85, Rcx, Rcx);
                EmitJccLocal(0x4, skipSpawnLabel);   // je skip (no cb)
                EmitMovRegFromMem(Rax, stateSlot);
                Emit(0x48, 0x83, 0xC8, 0x01);        // or rax, 1
                EmitMovMemFromReg(stateSlot, Rax);
                EmitMovRegFromMem(Rax, curSlot);
                EmitMovRegFromMem(Rcx, stateSlot);
                EmitMovMemDispFromReg(64, Rax, Rcx); // child.state = rax-state
                EmitFireChildCallback(80, 0, []);
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(progressSlot, Rax);
                MarkLocalLabel(skipSpawnLabel);
            }
            // stdout pipe (+32, cb +112, EOF bit 2), stderr (+40, +120, bit 4).
            EmitChildReadPipe(32, 112, 2, curSlot, stateSlot, availSlot, bufSlot, progressSlot, stdoutEofLabel);
            EmitChildReadPipe(40, 120, 4, curSlot, stateSlot, availSlot, bufSlot, progressSlot, stderrEofLabel);
            // exit poll (state bit 8).
            {
                string skipExitLabel = NewLocalLabel("child-step-exit-skip");
                string notExitedLabel = NewLocalLabel("child-step-notexited");
                EmitMovRegFromMem(Rax, stateSlot);
                EmitMovRegImm64(Rcx, 8);
                EmitRegReg(0x21, Rax, Rcx);
                EmitJccLocal(0x5, skipExitLabel);    // jne skip (already exited)
                EmitMovRegFromMem(Rax, curSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 16); // process handle
                EmitRegReg(0x85, Rcx, Rcx);
                EmitJccLocal(0x4, notExitedLabel);   // je notExited (no handle)
                EmitXor32(Rdx);                      // timeout 0
                EmitSubRsp(32);
                EmitBinderCall("WaitForSingleObject");
                EmitAddRsp(32);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x5, notExitedLabel);   // jne notExited (WAIT_OBJECT_0 == 0)
                // exited: GetExitCodeProcess(handle, &codeSlot). Zero the slot
                // first: the API writes a DWORD; a stale high dword would
                // pollute the qword exit code (binder-pointer garbage).
                EmitXor32(Rax);
                EmitMovMemFromReg(codeSlot, Rax);
                EmitMovRegFromMem(Rax, curSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 16);
                EmitLeaRegRspDisp(Rdx, codeSlot);
                EmitSubRsp(32);
                EmitBinderCall("GetExitCodeProcess");
                EmitAddRsp(32);
                EmitMovRegFromMem(Rax, codeSlot);
                EmitMovRegFromMem(Rcx, curSlot);
                EmitMovMemDispFromReg(56, Rcx, Rax); // child.exitCode
                EmitMovRegFromMem(Rax, stateSlot);
                Emit(0x48, 0x83, 0xC8, 0x08);        // or rax, 8
                EmitMovMemFromReg(stateSlot, Rax);
                EmitMovRegFromMem(Rax, curSlot);
                EmitMovRegFromMem(Rcx, stateSlot);
                EmitMovMemDispFromReg(64, Rax, Rcx); // child.state
                EmitXor32(Rax);
                EmitMovMemFromReg(zeroSlot, Rax);
                EmitFireChildCallbackIfSet(96, 2, [codeSlot, zeroSlot]);
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(progressSlot, Rax);
                MarkLocalLabel(notExitedLabel);
                MarkLocalLabel(skipExitLabel);
            }
            // finalize when exited && both pipes EOF/absent.
            {
                string notFinalLabel = NewLocalLabel("child-step-notfinal");
                string doFinalLabel = NewLocalLabel("child-step-final");
                EmitMovRegFromMem(Rax, stateSlot);
                EmitMovRegImm64(Rcx, 8);
                EmitRegReg(0x21, Rax, Rcx);
                EmitJccLocal(0x4, notFinalLabel);    // je notFinal (not exited)
                EmitMovRegFromMem(Rax, curSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 32);
                EmitRegReg(0x85, Rcx, Rcx);
                EmitJccLocal(0x4, doFinalLabel);     // je final (no stdout pipe)
                EmitMovRegFromMem(Rax, stateSlot);
                EmitMovRegImm64(Rcx, 2);
                EmitRegReg(0x21, Rax, Rcx);
                EmitJccLocal(0x4, notFinalLabel);    // je notFinal (stdout open)
                EmitMovRegFromMem(Rax, curSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 40);
                EmitRegReg(0x85, Rcx, Rcx);
                EmitJccLocal(0x4, doFinalLabel);     // je final (no stderr pipe)
                EmitMovRegFromMem(Rax, stateSlot);
                EmitMovRegImm64(Rcx, 4);
                EmitRegReg(0x21, Rax, Rcx);
                EmitJccLocal(0x4, notFinalLabel);    // je notFinal (stderr open)
                MarkLocalLabel(doFinalLabel);
                // Save next + exit code, unlink, close handles, fire close.
                EmitMovRegFromMem(Rax, curSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 72); // next
                EmitMovMemFromReg(availSlot, Rcx);   // availSlot reused as next holder
                EmitMovRegFromMemDisp(Rcx, Rax, 56); // exit code
                EmitMovMemFromReg(codeSlot, Rcx);
                EmitMovRegFromMem(Rax, prevSlot);
                EmitRegReg(0x85, Rax, Rax);
                string unlinkTailLabel = NewLocalLabel("child-step-unlink-tail");
                EmitJccLocal(0x5, unlinkTailLabel);  // jne tail unlink
                EmitMovRegFromMem(Rcx, availSlot);
                EmitLeaString(Rax, 0);
                EmitMovMemDispFromReg(192, Rax, Rcx); // head = next
                EmitJmp(nextChildLabel);
                MarkLocalLabel(unlinkTailLabel);
                EmitMovRegFromMem(Rax, prevSlot);
                EmitMovRegFromMem(Rcx, availSlot);
                EmitMovMemDispFromReg(72, Rax, Rcx); // prev.next = next
                MarkLocalLabel(nextChildLabel);
                EmitChildCloseField(curSlot, 16);
                EmitChildCloseField(curSlot, 32);
                EmitChildCloseField(curSlot, 40);
                EmitChildCloseField(curSlot, 48);
                EmitXor32(Rax);
                EmitMovMemFromReg(zeroSlot, Rax);
                EmitFireChildCallbackIfSet(104, 2, [codeSlot, zeroSlot]);
                EmitMovRegFromMem(Rax, availSlot);   // cur = saved next (prev unchanged)
                EmitMovMemFromReg(curSlot, Rax);
                EmitJmp(curLoopLabel);
                MarkLocalLabel(notFinalLabel);
            }
            // advance: prev = cur, cur = cur.next
            EmitMovRegFromMem(Rax, curSlot);
            EmitMovMemFromReg(prevSlot, Rax);
            EmitMovRegFromMemDisp(Rax, Rax, 72);
            EmitMovMemFromReg(curSlot, Rax);
            EmitJmp(curLoopLabel);
            MarkLocalLabel(afterWalkLabel);
            // Sleep 1ms when nothing progressed (avoid busy-spinning on a
            // running child); loop head rechecks everything else.
            string awakeLabel = NewLocalLabel("child-step-awake");
            EmitMovRegFromMem(Rax, progressSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, awakeLabel);           // jne awake (progress made)
            EmitMovRegImm64(Rcx, 1);
            EmitSubRsp(32);
            EmitBinderCall("Sleep");
            EmitAddRsp(32);
            MarkLocalLabel(awakeLabel);
            EmitJmp(loopLabel);
        }

        /// <summary>Close one handle field of the current child if nonzero.</summary>
        private void EmitChildCloseField(int curSlot, int fieldOff)
        {
            string skipLabel = NewLocalLabel("child-closefield-skip");
            EmitMovRegFromMem(Rax, curSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, fieldOff);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, skipLabel);
            EmitSubRsp(32);
            EmitBinderCall("CloseHandle");
            EmitAddRsp(32);
            MarkLocalLabel(skipLabel);
        }

        /// <summary>Read available pipe data for one stream and fire its data
        /// callback with a Buffer chunk. PeekNamedPipe failure marks EOF.</summary>
        private void EmitChildReadPipe(int handleOff, int cbOff, int eofBit, int curSlot, int stateSlot,
            int availSlot, int bufSlot, int progressSlot, string eofLabel)
        {
            int lenSlot = SlotOffset("$fsSize");
            int readSlot = SlotOffset("$pathWritten");
            string skipLabel = NewLocalLabel("child-read-skip");
            string haveDataLabel = NewLocalLabel("child-read-have");
            // handle present and not EOF?
            EmitMovRegFromMem(Rax, curSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, handleOff);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, skipLabel);            // je skip (no pipe)
            EmitMovRegFromMem(Rax, stateSlot);
            EmitMovRegImm64(Rcx, eofBit);
            EmitRegReg(0x21, Rax, Rcx);
            EmitJccLocal(0x5, skipLabel);            // jne skip (already EOF)
            // PeekNamedPipe(handle, NULL, 0, NULL, &avail, NULL). Zero the
            // avail slot first: the API writes a DWORD; the qword check
            // below must not see a stale high dword.
            EmitXor32(Rax);
            EmitMovMemFromReg(availSlot, Rax);
            EmitMovRegFromMem(Rax, curSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, handleOff);
            EmitXor32(Rdx);
            EmitXor32(R8);
            EmitXor32(R9);
            EmitLeaRegRspDisp(R10, availSlot);
            EmitSubRsp(48);
            EmitMovMemFromReg(32, R10);
            EmitXor32(Rax);
            EmitMovMemFromReg(40, Rax);
            EmitBinderCall("PeekNamedPipe");
            EmitAddRsp(48);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, eofLabel);             // je eof (broken pipe)
            EmitMovRegFromMem(Rax, availSlot);       // avail (bytes)
            EmitRegReg(0x85, Rax, Rax);
            string availZeroLabel = NewLocalLabel("child-read-avail0");
            EmitJccLocal(0x4, availZeroLabel);       // je avail0 (nothing yet)
            EmitJmp(haveDataLabel);
            MarkLocalLabel(eofLabel);
            EmitMovRegFromMem(Rax, stateSlot);
            EmitMovRegImm64(Rcx, eofBit);
            EmitRegReg(0x01, Rax, Rcx);              // or rax, rcx (add == or for disjoint bit)
            EmitMovMemFromReg(stateSlot, Rax);
            EmitMovRegFromMem(Rax, curSlot);
            EmitMovRegFromMem(Rcx, stateSlot);
            EmitMovMemDispFromReg(64, Rax, Rcx);     // child.state
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(progressSlot, Rax);
            EmitJmp(skipLabel);
            MarkLocalLabel(haveDataLabel);
            // n = min(avail, 65536)
            EmitMovRegFromMem(Rax, availSlot);
            EmitMovRegImm64(Rcx, 65536);
            string smallLabel = NewLocalLabel("child-read-small");
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x2, smallLabel);           // jb small (avail < 65536)
            EmitMovRegImm64(Rax, 65536);
            MarkLocalLabel(smallLabel);
            EmitMovMemFromReg(lenSlot, Rax);
            EmitAllocBufferSized(lenSlot, bufSlot);
            // ReadFile(handle, buf+16, n, &read, NULL)
            EmitMovRegFromMem(Rax, curSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, handleOff);
            EmitMovRegFromMem(Rdx, bufSlot);
            Emit(0x48, 0x83, 0xC2, 0x10);            // payload
            EmitMovRegFromMem(R8, lenSlot);
            EmitXor32(Rax);
            EmitMovMemFromReg(readSlot, Rax);       // zero: ReadFile writes a DWORD count
            EmitLeaRegRspDisp(R9, readSlot);
            EmitSubRsp(48);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);            // lpOverlapped = NULL (arg5)
            EmitBinderCall("ReadFile");
            EmitAddRsp(48);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, skipLabel);            // je skip (read failed)
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovRegFromMem(Rcx, readSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);      // [buf] = bytes read
            EmitMovRegFromMem(Rax, curSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, cbOff);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, skipLabel);            // je skip (no data cb)
            EmitFireChildCallback(cbOff, 1, [bufSlot]);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(progressSlot, Rax);
            EmitJmp(skipLabel);
            // avail == 0: EOF when the process has exited and the buffer is
            // drained. (PeekNamedPipe may never fail if a conhost keeps the
            // write ends open after the child dies — probe-verified — so
            // exited+empty is the reliable EOF signal.)
            MarkLocalLabel(availZeroLabel);
            EmitMovRegFromMem(Rax, stateSlot);
            EmitMovRegImm64(Rcx, 8);
            EmitRegReg(0x21, Rax, Rcx);
            EmitJccLocal(0x4, skipLabel);            // je skip (still running)
            EmitJmp(eofLabel);
            MarkLocalLabel(skipLabel);
        }
    }
}
