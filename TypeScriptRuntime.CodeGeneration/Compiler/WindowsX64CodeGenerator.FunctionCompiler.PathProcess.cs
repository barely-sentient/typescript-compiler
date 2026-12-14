// <summary>
// WindowsX64CodeGenerator.FunctionCompiler.PathProcess.cs — path, process, console plumbing
//
// Part of the FunctionCompiler partial class: path segment scanning/join/
// dirname/basename, process argv/env/exit, and the string-conversion
// helpers those paths share with fs code.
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
        /// <summary>Scan $pathSeg/$pathSegLen: $pathStart = first non-separator index,
        /// $pathEnd = one past the last non-separator index, $pathEff = end-start.</summary>
        private void EmitScanSegmentBounds()
        {
            int segSlot = SlotOffset("$pathSeg");
            int lenSlot = SlotOffset("$pathSegLen");
            int startSlot = SlotOffset("$pathStart");
            int endSlot = SlotOffset("$pathEnd");
            string loopStart = NewLocalLabel("path-scan-start");
            string nextStart = NewLocalLabel("path-scan-next");
            string doneStart = NewLocalLabel("path-scan-start-done");
            string loopEnd = NewLocalLabel("path-scan-end");
            string decEnd = NewLocalLabel("path-scan-dec");
            string doneEnd = NewLocalLabel("path-scan-end-done");

            EmitXor32(Rax);
            EmitMovMemFromReg(startSlot, Rax);
            MarkLocalLabel(loopStart);
            EmitMovRegFromMem(Rax, startSlot);
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitRegReg(0x39, Rax, Rcx);          // cmp rax, rcx
            EmitJccLocal(0x3, doneStart);        // jae done
            EmitMovRegFromMem(Rax, segSlot);
            EmitMovRegFromMem(Rcx, startSlot);
            EmitLoadCharWord(Rdx, Rax, Rcx);     // dx = char[start]
            EmitCmpDxImm8((byte)'/');
            EmitJccLocal(0x4, nextStart);        // je next
            EmitCmpDxImm8((byte)'\\');
            EmitJccLocal(0x4, nextStart);        // je next
            EmitJmp(doneStart);
            MarkLocalLabel(nextStart);
            EmitIncSlot("$pathStart");
            EmitJmp(loopStart);
            MarkLocalLabel(doneStart);

            EmitMovRegFromMem(Rax, lenSlot);
            EmitMovMemFromReg(endSlot, Rax);
            MarkLocalLabel(loopEnd);
            EmitMovRegFromMem(Rax, endSlot);
            EmitMovRegFromMem(Rcx, startSlot);
            EmitRegReg(0x39, Rax, Rcx);          // cmp rax, rcx
            EmitJccLocal(0x6, doneEnd);          // jbe done
            EmitMovRegFromMem(Rax, segSlot);
            EmitMovRegFromMem(Rcx, endSlot);
            Emit(0x48, 0xFF, 0xC9);              // dec rcx (index = end-1)
            EmitLoadCharWord(Rdx, Rax, Rcx);
            EmitCmpDxImm8((byte)'/');
            EmitJccLocal(0x4, decEnd);
            EmitCmpDxImm8((byte)'\\');
            EmitJccLocal(0x4, decEnd);
            EmitJmp(doneEnd);
            MarkLocalLabel(decEnd);
            EmitDecSlot("$pathEnd");
            EmitJmp(loopEnd);
            MarkLocalLabel(doneEnd);

            EmitMovRegFromMem(Rax, endSlot);
            EmitMovRegFromMem(Rcx, startSlot);
            EmitRegReg(0x29, Rax, Rcx);          // sub rax, rcx
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
        }

        /// <summary>Load segment operand into $pathSeg/$pathSegLen and scan its bounds.</summary>
        private void EmitScanSegment(IrOperand segment)
        {
            LoadIntOperand(segment, Rax, "$nodePath");
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rcx);
            EmitScanSegmentBounds();
        }

        /// <summary>Allocate a runtime string of $pathTotal chars into $pathBase/$pathDst.</summary>
        private void EmitAllocPathResult(IrInstruction instruction)
        {
            EmitMovRegFromMem(Rdx, SlotOffset("$pathTotal"));
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12);        // add rdx, 18
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$pathBase"), Rax);
            if (instruction.Result is not null)
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathTotal"));
            EmitMovMemDispFromReg(0, Rax, Rcx);  // header[0] = char length
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);  // header[8] = byte length
            EmitMovRegFromMem(Rax, SlotOffset("$pathBase"));
            Emit(0x48, 0x83, 0xC0, 0x10);        // rax = base+16
            EmitMovMemFromReg(SlotOffset("$pathDst"), Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathWritten"), Rax);
        }

        /// <summary>Write one normalized separator ('\\') at $pathDst and advance.</summary>
        private void EmitWriteSep()
        {
            EmitMovRegFromMem(Rax, SlotOffset("$pathDst"));
            Emit(0x66, 0xC7, 0x00, (byte)'\\', 0x00); // mov word [rax], '\\'
            Emit(0x48, 0x83, 0xC0, 0x02);             // add rax, 2
            EmitMovMemFromReg(SlotOffset("$pathDst"), Rax);
            EmitIncSlot("$pathWritten");
        }

        private void EmitPathJoin(IrInstruction instruction)
        {
            int writtenSlot = SlotOffset("$pathWritten");
            int totalSlot = SlotOffset("$pathTotal");

            // Pass 1: total length (segment bounds + single separators; empty -> ".").
            EmitXor32(Rax);
            EmitMovMemFromReg(writtenSlot, Rax);
            for (int i = 0; i < instruction.Arguments.Count; i++)
            {
                string nextSegment = NewLocalLabel("path-join-pass1-next");
                EmitScanSegment(instruction.Arguments[i].Operand);
                EmitMovRegFromMem(Rax, SlotOffset("$pathEff"));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, nextSegment);      // je next (empty segment)
                if (i == 0)
                {
                    // Leading separator of the first segment collapses to one '\\'.
                    string noLeading = NewLocalLabel("path-join-no-leading");
                    EmitMovRegFromMem(Rax, SlotOffset("$pathStart"));
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, noLeading);    // je noLeading
                    EmitIncSlot("$pathWritten");
                    MarkLocalLabel(noLeading);
                }
                else
                {
                    string noSep = NewLocalLabel("path-join-no-sep");
                    EmitMovRegFromMem(Rax, writtenSlot);
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, noSep);        // je noSep (nothing written yet)
                    EmitIncSlot("$pathWritten");
                    MarkLocalLabel(noSep);
                }
                EmitMovRegFromMem(Rax, writtenSlot);
                EmitMovRegFromMem(Rcx, SlotOffset("$pathEff"));
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(writtenSlot, Rax);
                MarkLocalLabel(nextSegment);
            }
            EmitMovRegFromMem(Rax, writtenSlot);
            EmitMovMemFromReg(totalSlot, Rax);
            string totalOk = NewLocalLabel("path-join-total-ok");
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, totalOk);              // jne ok
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(totalSlot, Rax);       // empty join -> "." (length 1)
            MarkLocalLabel(totalOk);

            EmitAllocPathResult(instruction);

            // Pass 2: copy segments with '/' normalized to '\\'.
            for (int i = 0; i < instruction.Arguments.Count; i++)
            {
                string nextSegment = NewLocalLabel("path-join-pass2-next");
                EmitScanSegment(instruction.Arguments[i].Operand);
                EmitMovRegFromMem(Rax, SlotOffset("$pathEff"));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, nextSegment);      // je next (empty segment)
                if (i == 0)
                {
                    string noLeading = NewLocalLabel("path-join-copy-no-leading");
                    EmitMovRegFromMem(Rax, SlotOffset("$pathStart"));
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, noLeading);
                    EmitWriteSep();
                    MarkLocalLabel(noLeading);
                }
                else
                {
                    string noSep = NewLocalLabel("path-join-copy-no-sep");
                    EmitMovRegFromMem(Rax, writtenSlot);
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, noSep);
                    EmitWriteSep();
                    MarkLocalLabel(noSep);
                }
                // Copy loop: idx from $pathStart while idx < $pathEnd.
                EmitMovRegFromMem(Rax, SlotOffset("$pathStart"));
                EmitMovMemFromReg(SlotOffset("$pathIdx"), Rax);
                string copyLoop = NewLocalLabel("path-join-copy-loop");
                string copyDone = NewLocalLabel("path-join-copy-done");
                string storeChar = NewLocalLabel("path-join-copy-store");
                MarkLocalLabel(copyLoop);
                EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
                EmitMovRegFromMem(Rcx, SlotOffset("$pathEnd"));
                EmitRegReg(0x39, Rax, Rcx);          // cmp rax, rcx
                EmitJccLocal(0x3, copyDone);         // jae done
                EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                EmitMovRegFromMem(Rcx, SlotOffset("$pathIdx"));
                EmitLoadCharWord(Rdx, Rax, Rcx);     // dx = char
                EmitCmpDxImm8((byte)'/');
                EmitJccLocal(0x5, storeChar);        // jne store
                Emit(0x66, 0xBA, (byte)'\\', 0x00);  // mov dx, '\\'
                MarkLocalLabel(storeChar);
                EmitMovRegFromMem(Rax, SlotOffset("$pathDst"));
                Emit(0x66, Rex(w: false), 0x89, ModRm(0, Rdx, Rax)); // mov [rax], dx
                Emit(0x48, 0x83, 0xC0, 0x02);        // add rax, 2
                EmitMovMemFromReg(SlotOffset("$pathDst"), Rax);
                EmitIncSlot("$pathIdx");
                EmitIncSlot("$pathWritten");
                EmitJmp(copyLoop);
                MarkLocalLabel(copyDone);
                MarkLocalLabel(nextSegment);
            }
            // Empty overall result: write '.'.
            string hasChars = NewLocalLabel("path-join-has-chars");
            EmitMovRegFromMem(Rax, writtenSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, hasChars);             // jne hasChars
            EmitMovRegFromMem(Rax, SlotOffset("$pathDst"));
            Emit(0x66, 0xC7, 0x00, (byte)'.', 0x00); // mov word [rax], '.'
            MarkLocalLabel(hasChars);
        }

        /// <summary>Trim trailing separators into $pathEnd and find the last separator
        /// index before it ($pathFound/$pathSepPos).</summary>
        private void EmitTrimAndFindLastSep()
        {
            int endSlot = SlotOffset("$pathEnd");
            string loopTrim = NewLocalLabel("path-trim-loop");
            string decTrim = NewLocalLabel("path-trim-dec");
            string doneTrim = NewLocalLabel("path-trim-done");
            string loopFind = NewLocalLabel("path-find-loop");
            string foundLabel = NewLocalLabel("path-find-found");
            string doneFind = NewLocalLabel("path-find-done");

            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovMemFromReg(endSlot, Rax);
            MarkLocalLabel(loopTrim);
            EmitMovRegFromMem(Rax, endSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneTrim);             // je done (end==0)
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rcx, endSlot);
            Emit(0x48, 0xFF, 0xC9);                  // dec rcx
            EmitLoadCharWord(Rdx, Rax, Rcx);
            EmitCmpDxImm8((byte)'/');
            EmitJccLocal(0x4, decTrim);
            EmitCmpDxImm8((byte)'\\');
            EmitJccLocal(0x4, decTrim);
            EmitJmp(doneTrim);
            MarkLocalLabel(decTrim);
            EmitDecSlot("$pathEnd");
            EmitJmp(loopTrim);
            MarkLocalLabel(doneTrim);

            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathFound"), Rax);
            EmitMovRegFromMem(Rax, endSlot);
            Emit(0x48, 0xFF, 0xC8);                  // dec rax (idx = end-1)
            EmitMovMemFromReg(SlotOffset("$pathIdx"), Rax);
            MarkLocalLabel(loopFind);
            EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
            EmitMovRegImm64(Rcx, -1);
            EmitRegReg(0x39, Rax, Rcx);              // cmp rax, -1
            EmitJccLocal(0x4, doneFind);             // je done (idx < 0)
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathIdx"));
            EmitLoadCharWord(Rdx, Rax, Rcx);
            EmitCmpDxImm8((byte)'/');
            EmitJccLocal(0x4, foundLabel);
            EmitCmpDxImm8((byte)'\\');
            EmitJccLocal(0x4, foundLabel);
            EmitDecSlot("$pathIdx");
            EmitJmp(loopFind);
            MarkLocalLabel(foundLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$pathFound"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
            EmitMovMemFromReg(SlotOffset("$pathSepPos"), Rax);
            MarkLocalLabel(doneFind);
        }

        /// <summary>Copy $pathEff chars starting at index $pathStart (rep movsb, as-is).</summary>
        private void EmitCopyPathSlice()
        {
            EmitMovRegFromMem(Rsi, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rax, SlotOffset("$pathStart"));
            EmitRegReg(0x01, Rax, Rax);              // rax = start*2
            EmitRegReg(0x01, Rsi, Rax);              // rsi = seg + start*2
            Emit(0x48, 0x83, 0xC6, 0x10);            // add rsi, 16 (string data)
            EmitMovRegFromMem(Rdi, SlotOffset("$pathDst"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathEff"));
            EmitRegReg(0x01, Rcx, Rcx);
            Emit(0xF3, 0xA4);                        // rep movsb
        }

        private void EmitPathDirname(IrInstruction instruction)
        {
            if (instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            LoadIntOperand(path, Rax, "$nodePathDirname");
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rcx);
            EmitTrimAndFindLastSep();

            // Result length: len==0 or no sep -> "." (1); sep at 0 -> 1 (root char);
            // sep at pos -> pos chars. All-separators input -> 1 char (the separator).
            int totalSlot = SlotOffset("$pathTotal");
            int startSlot = SlotOffset("$pathStart");
            EmitXor32(Rax);
            EmitMovMemFromReg(startSlot, Rax);
            string lenDone = NewLocalLabel("path-dirname-len-done");
            string noDot = NewLocalLabel("path-dirname-no-dot");
            EmitMovRegFromMem(Rax, SlotOffset("$pathFound"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, noDot);                // je noDot?? (found==0 -> dot path below)
            EmitMovRegFromMem(Rax, SlotOffset("$pathSepPos"));
            EmitMovMemFromReg(totalSlot, Rax);
            string sepNonZero = NewLocalLabel("path-dirname-sep-nonzero");
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, sepNonZero);           // jne sepNonZero
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(totalSlot, Rax);       // root: keep the separator char
            MarkLocalLabel(sepNonZero);
            EmitJmp(lenDone);
            MarkLocalLabel(noDot);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(totalSlot, Rax);       // "." or empty-all-seps (len 1)
            MarkLocalLabel(lenDone);
            // $pathEff = total (chars from 0); dot case handled after allocation by
            // checking $pathFound==0 and segLen==0-or-no-sep: copy a '.' instead.
            EmitMovRegFromMem(Rax, totalSlot);
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);

            EmitAllocPathResult(instruction);

            // '.' when no separator was found, except for an all-separators input
            // (dirname("/") == "/") and the empty string also yields ".".
            string doCopy = NewLocalLabel("path-dirname-copy");
            string doDot = NewLocalLabel("path-dirname-dot");
            string endLabel = NewLocalLabel("path-dirname-end");
            EmitMovRegFromMem(Rax, SlotOffset("$pathFound"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, doCopy);               // jne copy (separator found)
            EmitMovRegFromMem(Rax, SlotOffset("$pathEnd"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, doDot);                // jne dot (end > 0: plain name)
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doDot);                // je dot (empty input)
            EmitJmp(doCopy);                         // all-separators: copy first char
            MarkLocalLabel(doCopy);
            EmitCopyPathSlice();
            EmitJmp(endLabel);
            MarkLocalLabel(doDot);
            EmitMovRegFromMem(Rax, SlotOffset("$pathDst"));
            Emit(0x66, 0xC7, 0x00, (byte)'.', 0x00);
            MarkLocalLabel(endLabel);
        }

        private void EmitPathBasename(IrInstruction instruction)
        {
            if (instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            LoadIntOperand(path, Rax, "$nodePathBasename");
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rcx);
            EmitTrimAndFindLastSep();

            // start = found ? sepPos+1 : 0; eff = end - start.
            string haveSep = NewLocalLabel("path-base-have-sep");
            string startDone = NewLocalLabel("path-base-start-done");
            EmitMovRegFromMem(Rax, SlotOffset("$pathFound"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, haveSep);              // jne haveSep
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
            EmitJmp(startDone);
            MarkLocalLabel(haveSep);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSepPos"));
            Emit(0x48, 0xFF, 0xC0);                  // inc rax
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
            MarkLocalLabel(startDone);
            EmitMovRegFromMem(Rax, SlotOffset("$pathEnd"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathStart"));
            EmitRegReg(0x29, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);

            EmitAllocPathResult(instruction);
            EmitCopyPathSlice();
        }

        // ---------- process.argv / env / exit (TR-026) ----------

        private void EmitProcessCall(IrInstruction instruction, string target)
        {
            switch (target)
            {
                case "$nodeProcessArgv": EmitProcessArgv(instruction); break;
                case "$nodeEnvGet": EmitEnvGet(instruction); break;
                case "$nodeProcessExit": EmitProcessExit(instruction); break;
                case "$nodeProcessOn": EmitProcessOn(instruction); break;
                case "$nodeProcessKill": EmitProcessKill(instruction); break;
                case "$nodeProcessOff": EmitProcessOff(instruction); break;
                default: throw Unsupported(target, instruction);
            }
        }

        /// <summary>Convert the wide string in $pathSeg to a runtime string in $argvStr.</summary>
        private void EmitConvertWideToRuntimeString()
        {
            int lenSlot = SlotOffset("$pathSegLen");
            string loopLabel = NewLocalLabel("argv-wlen-loop");
            string doneLabel = NewLocalLabel("argv-wlen-done");
            EmitXor32(Rax);
            EmitMovMemFromReg(lenSlot, Rax);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitLoadWideCharWord(Rdx, Rax, Rcx);   // bare wide string: no 16-byte header
            EmitCmpDxImm8(0);
            EmitJccLocal(0x4, doneLabel);          // je done (NUL terminator)
            EmitIncSlot("$pathSegLen");
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);

            EmitMovRegFromMem(Rdx, lenSlot);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12);          // add rdx, 18
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$argvStr"), Rax);
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);    // header[0] = char length
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);    // header[8] = byte length

            // rep movsb from wide source to str+16.
            EmitMovRegFromMem(Rsi, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rdi, SlotOffset("$argvStr"));
            Emit(0x48, 0x83, 0xC7, 0x10);          // add rdi, 16
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitRegReg(0x01, Rcx, Rcx);
            Emit(0xF3, 0xA4);
        }

        /// <summary>Linux argv/env strings are UTF-8 C strings (TR-049-E):
        /// convert $pathSeg's bytes to wide chars in a fresh buffer via the
        /// MultiByteToWideChar thunk, NUL-terminate, and leave the wide
        /// pointer in $pathSeg for EmitConvertWideToRuntimeString.</summary>
        private void EmitConvertUtf8SlotToWide()
        {
            int srcSlot = SlotOffset("$concatL");
            int bufSlot = SlotOffset("$concatR");
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovMemFromReg(srcSlot, Rax);
            EmitMovRegImm64(Rdx, 8192);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(bufSlot, Rax);
            // MultiByteToWideChar(65001, 0, src, -1, buf, 4096, NULL, NULL)
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, srcSlot);
            EmitMovRegImm64(R9, -1);
            EmitMovRegFromMem(Rax, bufSlot);
            EmitSubRsp(80);
            EmitMovMemFromReg(32, Rax);
            EmitMovRegImm64(Rax, 4096);
            EmitMovMemFromReg(40, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(48, Rax);
            EmitMovMemFromReg(56, Rax);
            EmitBinderCall("MultiByteToWideChar");
            EmitAddRsp(80);
            // NUL-terminate the wide buffer at buf + charsWritten*2.
            EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
            EmitMovRegFromMem(Rcx, bufSlot);
            EmitMovRegFromMem(Rdx, SlotOffset("$pathSegLen"));
            Emit(0x48, 0xC1, 0xE2, 0x01);          // shl rdx, 1
            EmitRegReg(0x01, Rcx, Rdx);            // add rcx, rdx
            Emit(0x66, 0xC7, 0x01, 0x00, 0x00);    // mov word [rcx], 0
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
        }

        private void EmitProcessArgv(IrInstruction instruction)
        {
            int baseSlot = SlotOffset("$pathBase");
            int totalSlot = SlotOffset("$pathTotal");
            int countSlot = SlotOffset("$argvCount");
            int wideSlot = SlotOffset("$argvWide");
            int indexSlot = SlotOffset("$argvIndex");
            string haveCacheLabel = NewLocalLabel("argv-cache");
            string resultLabel = NewLocalLabel("argv-result");
            string loopLabel = NewLocalLabel("argv-loop");
            string loopDoneLabel = NewLocalLabel("argv-loop-done");

            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 48);   // cached argv array?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(haveCacheLabel);

            if (linuxMode)
            {
                // Linux (TR-049-E): argv/argc from the initial stack stashed
                // by _start at blob+136. wideSlot := char** argv, count := argc;
                // per-arg UTF-8 conversion happens at the convert sites below.
                EmitLeaString(Rax, 0);
                EmitMovRegFromMemDisp(Rcx, Rax, 136);
                EmitMovMemFromReg(wideSlot, Rcx);
                EmitMovRegFromMemDisp(Rcx, Rcx, 0);   // argc = [stack]
                EmitMovMemFromReg(countSlot, Rcx);
            }
            else
            {
                Emit(0x48, 0x83, 0xEC, 0x20);
                EmitBinderCall("GetCommandLineW");
                Emit(0x48, 0x83, 0xC4, 0x20);
                EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
                EmitMovRegFromMem(Rcx, SlotOffset("$concatL"));
                EmitLeaRegRspDisp(Rdx, countSlot);
                Emit(0x48, 0x83, 0xEC, 0x20);
                EmitBinderCall("CommandLineToArgvW");
                Emit(0x48, 0x83, 0xC4, 0x20);
                EmitMovMemFromReg(wideSlot, Rax);
            }

            // total = argc + 1 (Node-style: [exe, script=exe, ...userArgs])
            EmitMovRegFromMem(Rax, countSlot);
            Emit(0x48, 0xFF, 0xC0);                // inc rax
            EmitMovMemFromReg(totalSlot, Rax);

            // alloc array object: header pair + total qwords of elements
            EmitMovRegFromMem(Rdx, totalSlot);
            EmitRegReg(0x01, Rdx, Rdx);
            EmitRegReg(0x01, Rdx, Rdx);
            EmitRegReg(0x01, Rdx, Rdx);            // rdx = total*8
            Emit(0x48, 0x81, 0xC2); EmitInt32(144); // +16 header + 16 spare slots
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(baseSlot, Rax);
            EmitMovRegFromMem(Rcx, totalSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);    // header[0] = element count
            Emit(0x48, 0x83, 0xC1, 0x10);          // rcx = total+16 (capacity)
            EmitMovMemDispFromReg(8, Rax, Rcx);    // header[8] = capacity (array marker)
            EmitLeaString(Rcx, 0);
            EmitMovMemDispFromReg(48, Rcx, Rax);   // cache in blob+48

            // exe string -> elements [0] and [1]
            EmitMovRegFromMem(Rax, wideSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);    // argvW[0]
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rcx);
            if (linuxMode) EmitConvertUtf8SlotToWide();
            EmitConvertWideToRuntimeString();
            EmitMovRegFromMem(Rax, baseSlot);
            EmitMovRegFromMem(Rcx, SlotOffset("$argvStr"));
            EmitMovMemDispFromReg(16, Rax, Rcx);   // [0] = exe
            EmitMovMemDispFromReg(24, Rax, Rcx);   // [1] = exe (script slot)

            // user args: element i+1 = converted argvW[i] for i in 1..argc-1
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(indexSlot, Rax);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, indexSlot);
            EmitMovRegFromMem(Rcx, countSlot);
            EmitRegReg(0x39, Rax, Rcx);            // cmp idx, argc
            EmitJccLocal(0x3, loopDoneLabel);      // jae done
            EmitMovRegFromMem(Rax, wideSlot);
            EmitMovRegFromMem(Rcx, indexSlot);
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 0); // argvW[idx]
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rdx);
            if (linuxMode) EmitConvertUtf8SlotToWide();
            EmitConvertWideToRuntimeString();
            EmitMovRegFromMem(Rax, baseSlot);
            EmitMovRegFromMem(Rcx, indexSlot);
            Emit(0x48, 0x83, 0xC1, 0x01);          // element index = idx+1 (in rcx)
            EmitMovRegFromMem(Rdx, SlotOffset("$argvStr"));
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
            EmitIncSlot("$argvIndex");
            EmitJmp(loopLabel);
            MarkLocalLabel(loopDoneLabel);

            string doneLabel = NewLocalLabel("argv-done");
            MarkLocalLabel(resultLabel);
            if (instruction.Result is not null)
            {
                EmitMovRegFromMem(Rax, baseSlot);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
            EmitJmp(doneLabel);
            MarkLocalLabel(haveCacheLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rax, Rax, 48);   // cached array pointer
            if (instruction.Result is not null)
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            MarkLocalLabel(doneLabel);
        }

        private void EmitEnvGet(IrInstruction instruction)
        {
            if (linuxMode) { EmitEnvGetLinux(instruction); return; }
            if (instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand name = instruction.Arguments[0].Operand;
            int nameSlot = SlotOffset("$concatR");
            int bufSlot = SlotOffset("$concatL");
            int needSlot = SlotOffset("$pathTotal");
            string missingLabel = NewLocalLabel("env-missing");
            string doneLabel = NewLocalLabel("env-done");

            LoadIntOperand(name, Rax, "$nodeEnvGet");
            EmitMovMemFromReg(nameSlot, Rax);

            // need = GetEnvironmentVariableW(name+16, NULL, 0)
            EmitMovRegFromMem(Rcx, nameSlot);
            Emit(0x48, 0x83, 0xC1, 0x10);          // add rcx, 16
            EmitXor32(Rdx);
            EmitXor32(R8);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetEnvironmentVariableW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, missingLabel);       // je missing (returns 0)
            EmitMovMemFromReg(needSlot, Rax);

            // buffer = VirtualAlloc(0, need*2 + 18, ...)
            EmitRegReg(0x89, Rdx, Rax);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12);          // add rdx, 18
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(bufSlot, Rax);

            // chars = GetEnvironmentVariableW(name+16, buffer+16, need)
            EmitMovRegFromMem(Rcx, nameSlot);
            Emit(0x48, 0x83, 0xC1, 0x10);
            EmitMovRegFromMem(Rdx, bufSlot);
            Emit(0x48, 0x83, 0xC2, 0x10);          // add rdx, 16
            EmitMovRegFromMem(R8, needSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetEnvironmentVariableW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovRegFromMem(Rcx, bufSlot);
            EmitMovMemDispFromReg(0, Rcx, Rax);    // header[0] = chars
            EmitRegReg(0x01, Rax, Rax);
            EmitMovMemDispFromReg(8, Rcx, Rax);    // header[8] = bytes
            EmitMovRegFromMem(Rax, bufSlot);
            EmitJmp(doneLabel);
            MarkLocalLabel(missingLabel);
            EmitXor32(Rax);                        // undefined for missing variables
            MarkLocalLabel(doneLabel);
            if (instruction.Result is not null)
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
        }

        /// <summary>Linux process.env.NAME (TR-049-E): scan the initial
        /// stack envp (stashed at blob+136) for `NAME=`, convert the value
        /// from UTF-8, and yield undefined when absent (mirrors the
        /// Windows EmitEnvGet result contract).</summary>
        private void EmitEnvGetLinux(IrInstruction instruction)
        {
            if (instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand name = instruction.Arguments[0].Operand;
            int nameSlot = SlotOffset("$concatR");
            int cursorSlot = SlotOffset("$pathBase");
            int nameCursorSlot = SlotOffset("$pathSeg");
            int entryCursorSlot = SlotOffset("$pathDst");
            string loopLabel = NewLocalLabel("env-linux-loop");
            string cmpLabel = NewLocalLabel("env-linux-cmp");
            string nameDoneLabel = NewLocalLabel("env-linux-namedone");
            string nextEntryLabel = NewLocalLabel("env-linux-next");
            string foundLabel = NewLocalLabel("env-linux-found");
            string missingLabel = NewLocalLabel("env-linux-missing");
            string doneLabel = NewLocalLabel("env-linux-done");

            LoadIntOperand(name, Rax, "$nodeEnvGet");
            EmitMovMemFromReg(nameSlot, Rax);

            // envp = stack + (argc + 2) * 8 (skip argc slot, argv[], NULL).
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 136);       // initial stack ptr
            EmitMovMemFromReg(cursorSlot, Rcx);
            EmitMovRegFromMemDisp(Rcx, Rcx, 0);         // argc
            Emit(0x48, 0x83, 0xC1, 0x02);               // argc += 2
            Emit(0x48, 0xC1, 0xE1, 0x03);               // shl rcx, 3
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitRegReg(0x01, Rax, Rcx);                 // rax += rcx
            EmitMovMemFromReg(cursorSlot, Rax);

            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 0);         // entry ptr
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, missingLabel);            // je missing (envp exhausted)
            EmitMovRegFromMem(Rcx, nameSlot);
            Emit(0x48, 0x83, 0xC1, 0x10);               // name+16 (wide chars)
            EmitMovMemFromReg(nameCursorSlot, Rcx);
            EmitMovRegFromMem(Rcx, cursorSlot);
            EmitMovRegFromMemDisp(Rcx, Rcx, 0);
            EmitMovMemFromReg(entryCursorSlot, Rcx);
            MarkLocalLabel(cmpLabel);
            EmitMovRegFromMem(Rax, nameCursorSlot);
            EmitMovzxRegFromMemDisp(Rax, Rax, 0);       // rax = nameChar (word)
            EmitMovRegFromMem(Rcx, entryCursorSlot);
            Emit(Rex(w: false, r: false, x: false, b: false), 0x0F, 0xB6, ModRm(2, Rdx, Rcx)); // rdx = entryChar (byte)
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, nameDoneLabel);           // je nameDone (name exhausted)
            EmitRegReg(0x39, Rax, Rdx);                 // cmp rax, rdx
            EmitJccLocal(0x5, nextEntryLabel);          // jne next
            EmitMovRegFromMem(Rcx, nameCursorSlot);
            Emit(0x48, 0x83, 0xC1, 0x02);
            EmitMovMemFromReg(nameCursorSlot, Rcx);
            EmitMovRegFromMem(Rcx, entryCursorSlot);
            Emit(0x48, 0x83, 0xC1, 0x01);
            EmitMovMemFromReg(entryCursorSlot, Rcx);
            EmitJmp(cmpLabel);
            MarkLocalLabel(nameDoneLabel);
            Emit(0x48, 0x83, 0xFA, 0x3D);               // cmp rdx, '='
            EmitJccLocal(0x4, foundLabel);              // je found
            EmitJmp(nextEntryLabel);
            MarkLocalLabel(nextEntryLabel);
            EmitMovRegFromMem(Rcx, cursorSlot);
            Emit(0x48, 0x83, 0xC1, 0x08);               // cursor += 8
            EmitMovMemFromReg(cursorSlot, Rcx);
            EmitJmp(loopLabel);
            MarkLocalLabel(foundLabel);
            // value = entryCursor + 1 (past '='), UTF-8 -> runtime string.
            EmitMovRegFromMem(Rcx, entryCursorSlot);
            Emit(0x48, 0x83, 0xC1, 0x01);
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rcx);
            EmitConvertUtf8SlotToWide();
            EmitConvertWideToRuntimeString();
            EmitMovRegFromMem(Rax, SlotOffset("$argvStr"));
            EmitJmp(doneLabel);
            MarkLocalLabel(missingLabel);
            EmitXor32(Rax);                             // undefined for missing variables
            MarkLocalLabel(doneLabel);
            if (instruction.Result is not null)
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
        }

        private void EmitProcessExit(IrInstruction instruction)
        {
            if (instruction.Arguments.Count == 1)
                LoadIntOperand(instruction.Arguments[0].Operand, Rcx, "$nodeProcessExit");
            else if (instruction.Arguments.Count == 0)
                EmitXor32(Rcx);
            else
                throw Unsupported(instruction);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("ExitProcess");
            Emit(0x48, 0x83, 0xC4, 0x20);
            Emit(0x0F, 0x0B);                      // unreachable: ExitProcess does not return
        }

        // ---------- process signals (TR-063) ----------
        // Blob+144: pending-signal bitmask (SIGINT=1, SIGTERM=2, SIGHUP=4,
        // SIGBREAK=8). Blob+152: handler registry pointer. Registry (192B,
        // RWX): +0..107 console-handler thunk, +128..159 per-signal handler
        // list heads (ids SIGINT=0, SIGTERM=1, SIGHUP=2, SIGBREAK=3).
        // Handler nodes are task-shaped (cb@16, next@32, argc@40) so the
        // drain loop can fire them via EmitInvokeTimerCallback.

        /// <summary>Map the runtime string in $pathSeg/$pathSegLen to a signal
        /// id in $sigId (-1 when unknown). SIGKILL (id 4, kill-only) is
        /// accepted only when allowKill.</summary>
        private void EmitSignalNameToId(IrOperand name, bool allowKill)
        {
            int idSlot = SlotOffset("$sigId");
            int segSlot = SlotOffset("$pathSeg");
            int lenSlot = SlotOffset("$pathSegLen");
            int idxSlot = SlotOffset("$pathIdx");
            int candSlot = SlotOffset("$pathBase");
            var candidates = new List<(string Name, int Id)>
            {
                ("SIGINT", 0), ("SIGTERM", 1), ("SIGHUP", 2), ("SIGBREAK", 3),
            };
            if (allowKill) candidates.Add(("SIGKILL", 4));
            string doneLabel = NewLocalLabel("sig-id-done");
            LoadIntOperand(name, Rax, "$nodeProcessSignal");
            EmitMovMemFromReg(segSlot, Rax);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);    // char length
            EmitMovMemFromReg(lenSlot, Rcx);
            EmitMovRegImm64(Rax, -1);
            EmitMovMemFromReg(idSlot, Rax);
            foreach ((string candName, int candId) in candidates)
            {
                string nextLabel = NewLocalLabel("sig-next");
                string matchLabel = NewLocalLabel("sig-match");
                string loopLabel = NewLocalLabel("sig-cmp-loop");
                EmitMovRegFromMem(Rax, lenSlot);
                EmitMovRegImm64(Rcx, candName.Length);
                EmitRegReg(0x39, Rax, Rcx);          // cmp len, candLen
                EmitJccLocal(0x5, nextLabel);        // jne next
                EmitLeaString(Rax, internStringBlob(candName));
                EmitMovMemFromReg(candSlot, Rax);
                EmitXor32(Rax);
                EmitMovMemFromReg(idxSlot, Rax);     // idx = 0
                MarkLocalLabel(loopLabel);
                EmitMovRegFromMem(Rax, idxSlot);
                EmitMovRegFromMem(Rcx, lenSlot);
                EmitRegReg(0x39, Rax, Rcx);          // cmp idx, len
                EmitJccLocal(0x3, matchLabel);       // jae match
                EmitMovRegFromMem(Rax, segSlot);
                EmitMovRegFromMem(Rcx, idxSlot);
                EmitLoadCharWord(Rdx, Rax, Rcx);     // dx = name[idx]
                EmitMovRegFromMem(Rax, candSlot);
                EmitMovRegFromMem(Rcx, idxSlot);
                EmitLoadCharWord(R11, Rax, Rcx);     // r11w = cand[idx]
                EmitRegReg(0x39, Rdx, R11);          // cmp dx, r11w
                EmitJccLocal(0x5, nextLabel);        // jne next
                EmitIncSlot("$pathIdx");
                EmitJmp(loopLabel);
                MarkLocalLabel(matchLabel);
                EmitMovRegImm64(Rax, candId);
                EmitMovMemFromReg(idSlot, Rax);
                EmitJmp(doneLabel);
                MarkLocalLabel(nextLabel);
            }
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Build and throw Error {name:'Error', code:
        /// 'ERR_UNKNOWN_SIGNAL', message: "Unknown signal: &lt;name&gt;"} for the
        /// signal string currently in $pathSeg/$pathSegLen.</summary>
        private void EmitSignalUnknownError()
        {
            int errSlot = SlotOffset("$fsErr");
            int msgSlot = SlotOffset("$sigMsg");
            int totalSlot = SlotOffset("$pathTotal");
            // total = "Unknown signal: ".Length (16) + name length
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            Emit(0x48, 0x83, 0xC0, 0x10);            // add rax, 16
            EmitMovMemFromReg(totalSlot, Rax);
            EmitMovRegFromMem(Rdx, totalSlot);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12);            // rdx = total*2 + 18
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(msgSlot, Rax);
            EmitMovRegFromMem(Rcx, totalSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);      // header[0] = chars
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);      // header[8] = bytes
            // rep movsb: prefix, then the signal name.
            int dstSlot = SlotOffset("$pathDst");
            EmitMovRegFromMem(Rdi, msgSlot);
            Emit(0x48, 0x83, 0xC7, 0x10);            // rdi = msg+16
            EmitMovMemFromReg(dstSlot, Rdi);
            EmitLeaString(Rsi, internStringBlob("Unknown signal: "));
            Emit(0x48, 0x83, 0xC6, 0x10);            // rsi = prefix+16
            EmitMovRegImm64(Rcx, 32);
            Emit(0xF3, 0xA4);                        // rep movsb (16 wide chars)
            EmitMovRegFromMem(Rsi, SlotOffset("$pathSeg"));
            Emit(0x48, 0x83, 0xC6, 0x10);            // rsi = name+16
            EmitMovRegFromMem(Rdi, dstSlot);
            Emit(0x48, 0x81, 0xC7); EmitInt32(32);   // rdi += 32
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x01, Rcx, Rcx);
            Emit(0xF3, 0xA4);                        // rep movsb (name)
            // Error object {name, message, code} into $fsErr, then throw.
            EmitAllocRaw(0, 0, 32);
            EmitMovMemFromReg(errSlot, Rax);
            EmitFsDynStoreString(errSlot, "name", "Error");
            EmitFsDynStore(errSlot, "message", msgSlot);
            EmitFsDynStoreString(errSlot, "code", "ERR_UNKNOWN_SIGNAL");
            EmitFsThrowError();
        }

        /// <summary>Console-control handler thunk written into the registry
        /// page at first registration (TR-063): maps ctrlType to the pending
        /// bit at blob+144 and returns TRUE for handled types. Bytes 2..9
        /// (the blob base imm64) are patched at runtime; the page is
        /// zero-filled by VirtualAlloc so zero template bytes are skipped.</summary>
        private static byte[] BuildConsoleHandlerThunk()
        {
            var bytes = new List<byte>();
            bytes.AddRange(new byte[] { 0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0 }); // mov rax, blobBase
            foreach ((int ctrlType, int bit) in new[] { (0, 1), (1, 8), (2, 4), (5, 2), (6, 2) })
            {
                bytes.AddRange(new byte[] { 0x83, 0xF9, (byte)ctrlType });      // cmp ecx, type
                bytes.AddRange(new byte[] { 0x75, 14 });                        // jne next arm
                bytes.AddRange(new byte[] { 0x48, 0x83, 0x88, 0x90, 0, 0, 0, (byte)bit }); // or [rax+144], bit
                bytes.AddRange(new byte[] { 0xB8, 1, 0, 0, 0 });                // mov eax, 1
                bytes.Add(0xC3);                                                // ret
            }
            bytes.AddRange(new byte[] { 0x31, 0xC0, 0xC3 });                    // xor eax,eax; ret
            return bytes.ToArray();
        }

        /// <summary>Allocate the handler registry once (blob+152), write the
        /// console-handler thunk, and install it via SetConsoleCtrlHandler.
        /// Leaves the registry pointer in $sigReg.</summary>
        private void EmitEnsureSignalRegistry()
        {
            int regSlot = SlotOffset("$sigReg");
            string haveLabel = NewLocalLabel("sig-reg-have");
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 152);    // registry?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x5, haveLabel);            // jne have
            EmitAllocRaw(0, 0, 192);
            EmitMovMemFromReg(regSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, regSlot);
            EmitMovMemDispFromReg(152, Rax, Rcx);    // blob+152 = registry
            // Patch blob base into the thunk (bytes 2..9).
            EmitMovRegFromMem(Rax, regSlot);
            EmitLeaString(Rcx, 0);
            EmitMovMemDispFromReg(2, Rax, Rcx);
            // Write thunk bytes (zero bytes already zero in the fresh page).
            byte[] thunk = BuildConsoleHandlerThunk();
            for (int i = 0; i < thunk.Length; i++)
            {
                if (thunk[i] == 0 || (i >= 2 && i <= 9)) continue;
                Emit(0xC6, 0x40, (byte)i, thunk[i]); // mov byte [rax+i], imm8
            }
            // SetConsoleCtrlHandler(registry, TRUE). Standalone only: in
            // in-process hosts (tests) the OS handler would leak into the
            // host process; self-kill delivery via the pending bit (which
            // needs no OS handler) still works there.
            if (StandaloneExecutable)
            {
                EmitMovRegFromMem(Rcx, regSlot);
                EmitMovRegImm64(Rdx, 1);
                Emit(0x48, 0x83, 0xEC, 0x20);
                EmitBinderCall("SetConsoleCtrlHandler");
                Emit(0x48, 0x83, 0xC4, 0x20);
            }
            EmitMovRegFromMem(Rcx, regSlot);
            EmitJmp(haveLabel + "-done");
            MarkLocalLabel(haveLabel);
            MarkLocalLabel(haveLabel + "-done");
            EmitMovMemFromReg(regSlot, Rcx);
        }

        private void EmitProcessOn(IrInstruction instruction)
        {
            if (instruction.Arguments.Count != 2) throw Unsupported(instruction);
            int idSlot = SlotOffset("$sigId");
            int cbSlot = SlotOffset("$sigCb");
            int nodeSlot = SlotOffset("$sigNode");
            int regSlot = SlotOffset("$sigReg");
            string okLabel = NewLocalLabel("sig-on-ok");
            EmitSignalNameToId(instruction.Arguments[0].Operand, allowKill: false);
            EmitMovRegFromMem(Rax, idSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, okLabel);              // jge ok ($sigId >= 0)
            EmitSignalUnknownError();                // throws (unreachable past)
            Emit(0x0F, 0x0B);
            MarkLocalLabel(okLabel);
            EmitEnsureSignalRegistry();
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, "$nodeProcessOn");
            EmitMovMemFromReg(cbSlot, Rax);
            // node = task-shaped {cb@16, next@32, argc@40=0}; appended at the
            // tail so handlers fire in registration order (Node semantics).
            EmitAllocRaw(0, 0, 120);
            EmitMovMemFromReg(nodeSlot, Rax);
            EmitMovRegFromMem(Rcx, cbSlot);
            EmitMovMemDispFromReg(16, Rax, Rcx);     // node.cb
            EmitXor32(Rcx);
            EmitMovMemDispFromReg(40, Rax, Rcx);     // node.argc = 0
            EmitMovMemDispFromReg(32, Rax, Rcx);     // node.next = 0
            int prevSlot = SlotOffset("$sigPrev");
            string appendLoopLabel = NewLocalLabel("sig-on-append-loop");
            string appendTailLabel = NewLocalLabel("sig-on-append-tail");
            string appendDoneLabel = NewLocalLabel("sig-on-append-done");
            string appendHeadLabel = NewLocalLabel("sig-on-append-head");
            EmitMovRegFromMem(Rdx, regSlot);
            EmitMovRegFromMem(Rcx, idSlot);
            EmitMovRegFromIndex(Rdx, Rdx, Rcx, 128); // head
            EmitMovMemFromReg(prevSlot, Rdx);        // cursor = head
            EmitRegReg(0x85, Rdx, Rdx);
            EmitJccLocal(0x4, appendHeadLabel);      // je head (empty list)
            MarkLocalLabel(appendLoopLabel);
            EmitMovRegFromMem(Rax, prevSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 32);     // cursor.next
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, appendTailLabel);      // je tail found
            EmitMovMemFromReg(prevSlot, Rax);        // cursor = next
            EmitJmp(appendLoopLabel);
            MarkLocalLabel(appendTailLabel);
            EmitMovRegFromMem(Rax, prevSlot);
            EmitMovRegFromMem(Rcx, nodeSlot);
            EmitMovMemDispFromReg(32, Rax, Rcx);     // tail.next = node
            EmitJmp(appendDoneLabel);
            MarkLocalLabel(appendHeadLabel);
            EmitMovRegFromMem(Rdx, regSlot);
            EmitMovRegFromMem(Rcx, idSlot);
            EmitMovRegFromMem(Rax, nodeSlot);
            EmitMovMemIndexFromReg(Rdx, Rcx, Rax, 128); // head = node
            MarkLocalLabel(appendDoneLabel);
            if (instruction.Result is not null)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        private void EmitProcessOff(IrInstruction instruction)
        {
            if (instruction.Arguments.Count != 2) throw Unsupported(instruction);
            int idSlot = SlotOffset("$sigId");
            int cbSlot = SlotOffset("$sigCb");
            int nodeSlot = SlotOffset("$sigNode");
            int prevSlot = SlotOffset("$sigPrev");
            int regSlot = SlotOffset("$sigReg");
            string okLabel = NewLocalLabel("sig-off-ok");
            string doneLabel = NewLocalLabel("sig-off-done");
            string loopLabel = NewLocalLabel("sig-off-loop");
            string foundLabel = NewLocalLabel("sig-off-found");
            string unlinkHeadLabel = NewLocalLabel("sig-off-head");
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, "$nodeProcessOff");
            EmitMovMemFromReg(cbSlot, Rax);
            EmitSignalNameToId(instruction.Arguments[0].Operand, allowKill: false);
            EmitMovRegFromMem(Rax, idSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, okLabel);              // jge ok
            EmitSignalUnknownError();
            Emit(0x0F, 0x0B);
            MarkLocalLabel(okLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 152);    // registry?
            EmitMovMemFromReg(regSlot, Rcx);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, doneLabel);            // je done (none registered)
            EmitXor32(Rax);
            EmitMovMemFromReg(prevSlot, Rax);        // prev = 0
            EmitMovRegFromMem(Rdx, regSlot);
            EmitMovRegFromMem(Rcx, idSlot);
            EmitMovRegFromIndex(Rax, Rdx, Rcx, 128); // node = head
            EmitMovMemFromReg(nodeSlot, Rax);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, nodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneLabel);            // je done (exhausted)
            EmitMovRegFromMemDisp(Rcx, Rax, 16);     // node.cb
            EmitMovRegFromMem(Rdx, cbSlot);
            EmitRegReg(0x39, Rcx, Rdx);              // cmp cb, wanted
            EmitJccLocal(0x4, foundLabel);           // je found
            EmitMovRegFromMem(Rax, nodeSlot);
            EmitMovMemFromReg(prevSlot, Rax);        // prev = node
            EmitMovRegFromMemDisp(Rax, Rax, 32);     // node = node.next
            EmitMovMemFromReg(nodeSlot, Rax);
            EmitJmp(loopLabel);
            MarkLocalLabel(foundLabel);
            EmitMovRegFromMem(Rax, nodeSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 32);     // rcx = node.next
            EmitMovRegFromMem(Rax, prevSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, unlinkHeadLabel);      // je unlink head
            EmitMovMemDispFromReg(32, Rax, Rcx);     // prev.next = node.next
            EmitJmp(doneLabel);
            MarkLocalLabel(unlinkHeadLabel);
            EmitMovRegFromMem(Rdx, regSlot);
            EmitMovRegFromMem(R8, idSlot);
            EmitMovMemIndexFromReg(Rdx, R8, Rcx, 128); // head = node.next (rcx holds it)
            MarkLocalLabel(doneLabel);
            if (instruction.Result is not null)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        private void EmitProcessKill(IrInstruction instruction)
        {
            if (instruction.Arguments.Count != 2) throw Unsupported(instruction);
            int idSlot = SlotOffset("$sigId");
            int pidSlot = SlotOffset("$sigHandle");
            int ownSlot = SlotOffset("$sigPrev");
            string okLabel = NewLocalLabel("sig-kill-ok");
            string selfLabel = NewLocalLabel("sig-kill-self");
            string otherLabel = NewLocalLabel("sig-kill-other");
            string doneLabel = NewLocalLabel("sig-kill-done");
            string esrchLabel = NewLocalLabel("sig-kill-esrch");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$nodeProcessKill");
            EmitMovMemFromReg(pidSlot, Rax);
            EmitSignalNameToId(instruction.Arguments[1].Operand, allowKill: true);
            EmitMovRegFromMem(Rax, idSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, okLabel);              // jge ok
            EmitSignalUnknownError();
            Emit(0x0F, 0x0B);
            MarkLocalLabel(okLabel);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetCurrentProcessId");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovMemFromReg(ownSlot, Rax);
            EmitMovRegFromMem(Rax, pidSlot);
            EmitMovRegFromMem(Rcx, ownSlot);
            EmitRegReg(0x39, Rax, Rcx);              // cmp pid, ownPid
            EmitJccLocal(0x4, selfLabel);            // je self
            EmitJmp(otherLabel);
            MarkLocalLabel(selfLabel);
            // SIGKILL to self terminates immediately (no handler runs).
            EmitMovRegFromMem(Rax, idSlot);
            EmitMovRegImm64(Rcx, 4);
            EmitRegReg(0x39, Rax, Rcx);
            string notKillLabel = NewLocalLabel("sig-kill-notkill");
            EmitJccLocal(0x5, notKillLabel);         // jne notKill
            EmitMovRegImm64(Rcx, 1);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("ExitProcess");
            Emit(0x48, 0x83, 0xC4, 0x20);
            Emit(0x0F, 0x0B);                        // unreachable
            MarkLocalLabel(notKillLabel);
            // Set pending bit (1 << id) at blob+144; drain dispatches.
            EmitMovRegFromMem(Rcx, idSlot);
            EmitMovRegImm64(Rax, 1);
            Emit(0x48, 0xD3, 0xE0);                  // shl rax, cl
            EmitRegReg(0x89, Rcx, Rax);              // mov rcx, rax
            EmitLeaString(Rax, 0);
            Emit(0x48, 0x09, 0x88); EmitInt32(144);  // or [rax+144], rcx
            EmitJmp(doneLabel);
            MarkLocalLabel(otherLabel);
            // OpenProcess(PROCESS_TERMINATE=1, FALSE, pid)
            EmitMovRegImm64(Rcx, 1);
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, pidSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("OpenProcess");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, esrchLabel);           // je esrch (handle == 0)
            EmitMovMemFromReg(ownSlot, Rax);         // handle
            EmitMovRegFromMem(Rcx, ownSlot);
            EmitMovRegImm64(Rdx, 1);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("TerminateProcess");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovRegFromMem(Rcx, ownSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("CloseHandle");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitJmp(doneLabel);
            MarkLocalLabel(esrchLabel);
            EmitFsErrorObject("ESRCH", "ESRCH: no such process");
            EmitFsThrowError();
            Emit(0x0F, 0x0B);                        // unreachable
            MarkLocalLabel(doneLabel);
            if (instruction.Result is not null)
            {
                EmitMovRegImm64(Rax, 1);             // Node: kill returns true
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        private void EmitPathCall(IrInstruction instruction, string target)
        {
            switch (target)
            {
                case "$nodePathJoin": EmitPathJoin(instruction); break;
                case "$nodePathDirname": EmitPathDirname(instruction); break;
                case "$nodePathBasename": EmitPathBasename(instruction); break;
                default: throw Unsupported(target, instruction);
            }
        }

    }
}
