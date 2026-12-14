// <summary>
// WindowsX64CodeGenerator.FunctionCompiler.Os.cs — os primitives
// (TR-066): GetTickCount64/GetSystemInfo/GlobalMemoryStatusEx/registry
// cpu model/RtlGetVersion/GetComputerNameW behind stdlib/os.ts.
// </summary>

using TypeScriptRuntime.IntermediateRepresentation;

namespace TypeScriptRuntime.CodeGeneration;

public partial class WindowsX64CodeGenerator
{
    private sealed partial class FunctionCompiler
    {
        private void EmitOsCall(IrInstruction instruction, string target)
        {
            switch (target)
            {
                case "$nodeOsPlatform": EmitOsInterned(instruction, linuxMode ? "linux" : "win32"); break;
                case "$nodeOsArch": EmitOsInterned(instruction, "x64"); break;
                case "$nodeOsUptimeMs": EmitOsUptimeMs(instruction); break;
                case "$nodeOsCpuCount": EmitOsCpuCount(instruction); break;
                case "$nodeOsCpuModel": EmitOsCpuModel(instruction); break;
                case "$nodeOsTotalMem": EmitOsMemory(instruction, 8); break;
                case "$nodeOsFreeMem": EmitOsMemory(instruction, 16); break;
                case "$nodeOsReleasePacked": EmitOsReleasePacked(instruction); break;
                case "$nodeOsHostname": EmitOsHostname(instruction); break;
                default: throw Unsupported(target, instruction);
            }
        }

        private void EmitOsInterned(IrInstruction instruction, string text)
        {
            if (instruction.Result is null) throw Unsupported(instruction);
            EmitLeaString(Rax, internStringBlob(text));
            EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
        }

        /// <summary>uptimeMs() → GetTickCount64() (ms since boot).</summary>
        private void EmitOsUptimeMs(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 0) throw Unsupported(instruction);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetTickCount64");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
        }

        /// <summary>cpuCount() → SYSTEM_INFO.dwNumberOfProcessors (+32).</summary>
        private void EmitOsCpuCount(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 0) throw Unsupported(instruction);
            int structSlot = SlotOffset("$pathBase");
            EmitAllocRaw(0, 0, 64);
            EmitMovMemFromReg(structSlot, Rax);
            EmitRegReg(0x89, Rcx, Rax);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetSystemInfo");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovRegFromMem(Rax, structSlot);
            Emit(0x8B, 0x40, 0x20);            // mov eax, [rax+32] (zero-extends)
            EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
        }

        /// <summary>totalMem/freeMem() → MEMORYSTATUSEX ullTotalPhys (+8) /
        /// ullAvailPhys (+16). dwLength must be set to 64 before the call.</summary>
        private void EmitOsMemory(IrInstruction instruction, int disp)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 0) throw Unsupported(instruction);
            int structSlot = SlotOffset("$pathBase");
            EmitAllocRaw(0, 0, 64);
            EmitMovMemFromReg(structSlot, Rax);
            Emit(0xC7, 0x00); EmitInt32(64);   // mov dword [rax], 64 (dwLength)
            EmitRegReg(0x89, Rcx, Rax);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GlobalMemoryStatusEx");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovRegFromMem(Rax, structSlot);
            EmitMovRegFromMemDisp(Rax, Rax, disp);
            EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
        }

        /// <summary>releasePacked() → (major*100+minor)*100000+build from
        /// RtlGetVersion (OSVERSIONINFOEXW: major +4, minor +8, build +12;
        /// dwOSVersionInfoSize must be 156). 0 on failure.</summary>
        private void EmitOsReleasePacked(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 0) throw Unsupported(instruction);
            int structSlot = SlotOffset("$pathBase");
            string failLabel = NewLocalLabel("os-release-fail");
            string doneLabel = NewLocalLabel("os-release-done");
            EmitAllocRaw(0, 0, 64);
            EmitMovMemFromReg(structSlot, Rax);
            Emit(0xC7, 0x00); EmitInt32(156);  // dwOSVersionInfoSize
            EmitRegReg(0x89, Rcx, Rax);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("RtlGetVersion");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, failLabel);      // jne fail (NTSTATUS != 0)
            EmitMovRegFromMem(Rax, structSlot);
            Emit(0x8B, 0x40, 0x04);            // mov eax, [rax+4] (major)
            Emit(0x48, 0x69, 0xC0); EmitInt32(100);   // imul rax, rax, 100
            EmitMovRegFromMem(Rcx, structSlot);
            Emit(0x8B, 0x49, 0x08);            // mov ecx, [rcx+8] (minor)
            EmitRegReg(0x01, Rax, Rcx);        // add rax, rcx
            Emit(0x48, 0x69, 0xC0); EmitInt32(100000); // imul rax, rax, 100000
            EmitMovRegFromMem(Rcx, structSlot);
            Emit(0x8B, 0x49, 0x0C);            // mov ecx, [rcx+12] (build)
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(failLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>hostname() → GetComputerNameW into a runtime-string
        /// shaped wide buffer (header0=chars, header8=bytes, payload +16).
        /// Empty string on failure.</summary>
        private void EmitOsHostname(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 0) throw Unsupported(instruction);
            int bufSlot = SlotOffset("$pathBase");
            int sizeSlot = SlotOffset("$fsSize");
            string failLabel = NewLocalLabel("os-host-fail");
            string doneLabel = NewLocalLabel("os-host-done");
            EmitAllocRaw(0, 0, 528);
            EmitMovMemFromReg(bufSlot, Rax);
            EmitAllocRaw(0, 0, 8);
            EmitMovMemFromReg(sizeSlot, Rax);
            Emit(0xC7, 0x00); EmitInt32(256);  // size = 256 chars
            EmitMovRegFromMem(Rax, bufSlot);
            Emit(0x48, 0x8D, 0x48, 0x10);      // lea rcx, [rax+16]
            EmitMovRegFromMem(Rdx, sizeSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetComputerNameW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, failLabel);      // je fail (BOOL false)
            EmitMovRegFromMem(Rax, sizeSlot);
            Emit(0x8B, 0x00);                  // mov eax, [rax] (chars written)
            EmitMovRegFromMem(Rcx, bufSlot);
            EmitMovMemDispFromReg(0, Rcx, Rax);
            EmitRegReg(0x89, Rdx, Rax);
            EmitRegReg(0x01, Rdx, Rax);
            EmitMovMemDispFromReg(8, Rcx, Rdx);
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(failLabel);
            EmitLeaString(Rax, internStringBlob(""));
            EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Copy the wide payload of the runtime string in srcSlot
        /// into a fresh arena buffer stored to dstSlot. Win32 wide APIs then
        /// receive aligned arena pointers, never image-blob pointers
        /// (TR-066: blob-pointer form failed layout-sensitively).</summary>
        private void EmitOsCopyWide(int srcSlot, int dstSlot)
        {
            int limitSlot = SlotOffset("$sigId");
            int offSlot = SlotOffset("$pathWritten");
            string loopLabel = NewLocalLabel("os-copywide-loop");
            string doneLabel = NewLocalLabel("os-copywide-done");
            EmitAllocRaw(0, 0, 256);
            EmitMovMemFromReg(dstSlot, Rax);
            EmitMovRegFromMem(Rax, srcSlot);
            Emit(0x8B, 0x08);              // mov ecx, [rax] (char count)
            EmitRegReg(0x89, Rax, Rcx);
            EmitRegReg(0x01, Rax, Rcx);    // limit bytes = 2*chars
            EmitMovMemFromReg(limitSlot, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(offSlot, Rax);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, offSlot);
            EmitMovRegFromMem(Rcx, limitSlot);
            EmitRegReg(0x39, Rax, Rcx);    // cmp rax, rcx
            EmitJccLocal(0x4, doneLabel);  // je done
            EmitMovRegFromMem(Rdx, srcSlot);
            Emit(0x48, 0x83, 0xC2, 0x10);  // add rdx, 16
            EmitRegReg(0x01, Rdx, Rax);    // add rdx, rax (off)
            Emit(0x44, 0x0F, 0xB7, 0x02);  // movzx r8d, word [rdx]
            EmitMovRegFromMem(Rcx, dstSlot);
            EmitRegReg(0x01, Rcx, Rax);    // add rcx, rax (off)
            Emit(0x66, 0x44, 0x89, 0x01);  // mov [rcx], r8w
            Emit(0x48, 0x83, 0xC0, 0x02);  // add rax, 2
            EmitMovMemFromReg(offSlot, Rax);
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>cpuModel() → ProcessorNameString registry value read as a
        /// wide buffer into a runtime string; falls back to "Processor".</summary>
        private void EmitOsCpuModel(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 0) throw Unsupported(instruction);
            int bufSlot = SlotOffset("$pathBase");
            int keyCellSlot = SlotOffset("$fsSize");
            int sizeSlot = SlotOffset("$pathIdx");
            int workSlot = SlotOffset("$concatR");
            int srcSlot = SlotOffset("$sigNode");
            int nameSlot = SlotOffset("$sigPrev");
            string failLabel = NewLocalLabel("os-cpu-fail");
            string closeFailLabel = NewLocalLabel("os-cpu-closefail");
            string doneLabel = NewLocalLabel("os-cpu-done");
            string trimLoopLabel = NewLocalLabel("os-cpu-trimloop");
            string trimDoneLabel = NewLocalLabel("os-cpu-trimdone");

            EmitAllocRaw(0, 0, 1040);
            EmitMovMemFromReg(bufSlot, Rax);
            EmitAllocRaw(0, 0, 8);
            EmitMovMemFromReg(keyCellSlot, Rax);
            EmitAllocRaw(0, 0, 8);
            EmitMovMemFromReg(sizeSlot, Rax);
            Emit(0xC7, 0x00); EmitInt32(1000); // size = 1000 bytes

            // RegOpenKeyExW(HKLM, subkey, 0, KEY_READ=0x20019, &hKey)
            EmitLeaString(Rax, internStringBlob("HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0"));
            EmitMovMemFromReg(srcSlot, Rax);
            EmitOsCopyWide(srcSlot, workSlot); // workSlot = wide subkey buffer
            EmitMovRegImm64(Rcx, 0x80000002L);
            EmitMovRegFromMem(Rdx, workSlot);
            EmitXor32(R8);
            EmitMovRegImm64(R9, 0x20019);
            EmitMovRegFromMem(Rax, keyCellSlot); // stage before sub (slot offsets are frame-relative)
            EmitSubRsp(48);                    // 40 misaligns rsp (callee movaps fault)
            EmitMovMemFromReg(32, Rax);        // arg5 = &hKey
            EmitBinderCall("RegOpenKeyExW");
            EmitAddRsp(48);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, failLabel);      // jne fail (ERROR_*)
            EmitMovRegFromMem(Rax, keyCellSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 0); // rax = *keyCell (HKEY out-param)
            EmitMovMemFromReg(workSlot, Rax);  // workSlot = hKey

            // RegQueryValueExW(hKey, "ProcessorNameString", NULL, NULL, buf+16, &size)
            EmitLeaString(Rax, internStringBlob("ProcessorNameString"));
            EmitMovMemFromReg(srcSlot, Rax);
            EmitOsCopyWide(srcSlot, nameSlot); // nameSlot = wide value-name buffer
            EmitMovRegFromMem(Rcx, workSlot);  // hKey
            EmitMovRegFromMem(Rdx, nameSlot);
            EmitXor32(R8);
            EmitXor32(R9);
            EmitMovRegFromMem(Rax, bufSlot);   // stage before sub (frame-relative slots)
            Emit(0x48, 0x83, 0xC0, 0x10);      // add rax, 16
            EmitMovRegFromMem(R10, sizeSlot);
            EmitSubRsp(48);
            EmitMovMemFromReg(32, Rax);        // arg5 = data buffer
            EmitMovMemFromReg(40, R10);        // arg6 = &size
            EmitBinderCall("RegQueryValueExW");
            EmitAddRsp(48);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, closeFailLabel); // jne close+fail

            // RegCloseKey(hKey)
            EmitMovRegFromMem(Rcx, workSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("RegCloseKey");
            Emit(0x48, 0x83, 0xC4, 0x20);

            // chars = size/2, trimmed of one trailing NUL.
            EmitMovRegFromMem(Rax, sizeSlot);
            Emit(0x8B, 0x00);                  // mov eax, [rax] (byte count)
            Emit(0x48, 0xC1, 0xE8, 0x01);      // shr rax, 1
            MarkLocalLabel(trimLoopLabel);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, trimDoneLabel);  // je done (chars == 0)
            EmitRegReg(0x89, Rcx, Rax);
            Emit(0x48, 0xFF, 0xC9);            // dec rcx
            Emit(0x48, 0xC1, 0xE1, 0x01);      // shl rcx, 1
            EmitMovRegFromMem(Rdx, bufSlot);
            Emit(0x48, 0x83, 0xC2, 0x10);      // add rdx, 16
            EmitRegReg(0x01, Rdx, Rcx);        // add rdx, rcx
            Emit(0x44, 0x0F, 0xB7, 0x02);      // movzx r8d, word [rdx]
            EmitRegReg(0x85, R8, R8);
            EmitJccLocal(0x5, trimDoneLabel);  // jne done (non-NUL)
            Emit(0x48, 0xFF, 0xC8);            // dec rax
            EmitJmp(trimLoopLabel);
            MarkLocalLabel(trimDoneLabel);
            EmitMovRegFromMem(Rcx, bufSlot);
            EmitMovMemDispFromReg(0, Rcx, Rax);
            EmitRegReg(0x89, Rdx, Rax);
            EmitRegReg(0x01, Rdx, Rax);
            EmitMovMemDispFromReg(8, Rcx, Rdx);
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            EmitJmp(doneLabel);

            MarkLocalLabel(closeFailLabel);
            EmitMovRegFromMem(Rcx, workSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("RegCloseKey");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitJmp(failLabel);
            MarkLocalLabel(failLabel);
            EmitLeaString(Rax, internStringBlob("Processor"));
            EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            MarkLocalLabel(doneLabel);
        }
    }
}
