// <summary>
// WindowsX64CodeGenerator.FunctionCompiler.Dns.cs — dns primitives
// (TR-065): getaddrinfo/getnameinfo behind stdlib/dns.ts. resolveAll walks
// the addrinfo list into a runtime string array (null on failure);
// reverseLookup formats one hostname (null on failure).
// </summary>

using TypeScriptRuntime.IntermediateRepresentation;

namespace TypeScriptRuntime.CodeGeneration;

public partial class WindowsX64CodeGenerator
{
    private sealed partial class FunctionCompiler
    {
        private void EmitDnsCall(IrInstruction instruction, string target)
        {
            switch (target)
            {
                case "$nodeDnsResolveAll": EmitDnsResolveAll(instruction); break;
                case "$nodeDnsReverseLookup": EmitDnsReverseLookup(instruction); break;
                default: throw Unsupported(target, instruction);
            }
        }

        /// <summary>dns-primitives.resolveAll(hostname, familyHint) →
        /// string[] of addresses (family hint 0=any, 2=AF_INET, 10=AF_INET6)
        /// or null on resolution failure (TR-065).</summary>
        private void EmitDnsResolveAll(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 2) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int hostSlot = SlotOffset("$concatL");
            int famSlot = SlotOffset("$sigId");
            int headSlot = SlotOffset("$sigNode");
            int cursorSlot = SlotOffset("$sigPrev");
            int countSlot = SlotOffset("$pathIdx");
            int idxSlot = SlotOffset("$sigId");      // reused after hints consumed
            int arraySlot = SlotOffset("$argvStr");
            int ntopSlot = SlotOffset("$concatR");
            int addrStrSlot = SlotOffset("$pathWritten");
            int saSlot = SlotOffset("$pathBase");
            int resCellSlot = SlotOffset("$fsSize");
            int aiAddrOff = linuxMode ? 24 : 32;
            const int AiNextOff = 40;                // both targets
            long v6Fam = linuxMode ? 10 : 23;        // AF_INET6 (POSIX 10, Winsock 23)
            string failLabel = NewLocalLabel("dns-resolve-fail");
            string doneLabel = NewLocalLabel("dns-resolve-done");
            string countLoopLabel = NewLocalLabel("dns-count-loop");
            string countDoneLabel = NewLocalLabel("dns-count-done");
            string countItLabel = NewLocalLabel("dns-count-it");
            string countNextLabel = NewLocalLabel("dns-count-next");
            string fillLoopLabel = NewLocalLabel("dns-fill-loop");
            string fillDoneLabel = NewLocalLabel("dns-fill-done");
            string fillNextLabel = NewLocalLabel("dns-fill-next");
            string convLabel = NewLocalLabel("dns-fill-conv");
            string conv4Label = NewLocalLabel("dns-fill-v4");

            LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$nodeDnsResolveAll");
            EmitMovMemFromReg(hostSlot, Rax);
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, "$nodeDnsResolveAll");
            EmitMovMemFromReg(famSlot, Rax);
            EmitSocketStartup();
            EmitWideCharToScratch(hostSlot);         // $pathSeg = ANSI host
            // hints heap (64B): fully zeroed (getaddrinfo validates unused
            // fields, TR-065 probe) + ai_family word at +4, ai_socktype=1.
            EmitAllocRaw(0, 0, 64);
            EmitMovMemFromReg(saSlot, Rax);
            EmitXor32(Rcx);
            for (int off = 0; off < 64; off += 8)
                EmitMovMemDispFromReg(off, Rax, Rcx);
            Emit(0xC7, 0x40, 0x08); EmitInt32(1);    // mov dword [rax+8], 1 (ai_socktype)
            EmitMovRegFromMem(Rcx, famSlot);
            if (!linuxMode)
            {
                // TS passes POSIX family numbers (10); Winsock wants 23.
                string notV6Label = NewLocalLabel("dns-hint-notv6");
                EmitMovRegImm64(Rdx, 10);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, notV6Label);       // jne store
                EmitMovRegImm64(Rcx, 23);
                MarkLocalLabel(notV6Label);
            }
            Emit(0x66, 0x89, 0x48, 0x04);            // mov word [rax+4], cx
            EmitAllocRaw(0, 0, 8);
            EmitMovMemFromReg(resCellSlot, Rax);
            // getaddrinfo($pathSeg, NULL, hints, resCell)
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSeg"));
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, saSlot);
            EmitMovRegFromMem(R9, resCellSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("getaddrinfo");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, failLabel);            // jne fail (nonzero = error code)
            EmitMovRegFromMem(Rax, resCellSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 0);      // head = *resCell
            EmitMovMemFromReg(headSlot, Rax);
            // Count pass: cursor=$sigPrev, count=$pathIdx.
            EmitMovRegFromMem(Rax, headSlot);
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(countSlot, Rax);
            MarkLocalLabel(countLoopLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, countDoneLabel);       // je done
            EmitMovzxRegFromMemDisp(Rcx, Rax, 4);    // family word
            EmitMovRegImm64(Rdx, 2);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x4, countItLabel);         // je countIt (AF_INET)
            EmitMovRegImm64(Rdx, v6Fam);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x4, countItLabel);         // je countIt (AF_INET6)
            EmitJmp(countNextLabel);
            MarkLocalLabel(countItLabel);
            EmitIncSlot("$pathIdx");
            MarkLocalLabel(countNextLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, AiNextOff);
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitJmp(countLoopLabel);
            MarkLocalLabel(countDoneLabel);
            // Array alloc: count*8 + 144, header0=count, header8=count+16.
            EmitMovRegFromMem(Rdx, countSlot);
            Emit(0x48, 0xC1, 0xE2, 0x03);            // shl rdx, 3
            Emit(0x48, 0x81, 0xC2); EmitInt32(144);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(arraySlot, Rax);
            EmitMovRegFromMem(Rcx, countSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);      // [arr] = count
            EmitMovRegFromMem(Rcx, countSlot);
            Emit(0x48, 0x83, 0xC1, 0x10);            // rcx = count+16
            EmitMovMemDispFromReg(8, Rax, Rcx);      // [arr+8] = capacity
            // ntop scratch (64B) in ntopSlot.
            EmitAllocRaw(0, 0, 64);
            EmitMovMemFromReg(ntopSlot, Rax);
            // Fill pass: cursor=$sigPrev=head, idx($sigId)=0.
            EmitMovRegFromMem(Rax, headSlot);
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(idxSlot, Rax);
            MarkLocalLabel(fillLoopLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, fillDoneLabel);        // je done
            EmitMovzxRegFromMemDisp(Rcx, Rax, 4);    // family
            EmitMovRegImm64(Rdx, 2);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x4, conv4Label);           // je v4
            EmitMovRegImm64(Rdx, v6Fam);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, fillNextLabel);        // jne next (other family)
            // v6: srcOff = 8 (sockaddr_in6 flowinfo then addr at +8... addr
            // at +8 after family(2)+port(2)+flowinfo(4)); fallthrough via conv with Rdx=10 kept.
            EmitJmp(convLabel);
            MarkLocalLabel(conv4Label);
            EmitMovRegImm64(Rdx, 2);
            MarkLocalLabel(convLabel);
            // sa = [cursor+aiAddrOff] -> saSlot; inet_ntop(fam, sa+off, ntop, 46)
            // (off = 4 for AF_INET, 8 for AF_INET6 sockaddr_in6 addr field).
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, aiAddrOff);
            EmitMovMemFromReg(saSlot, Rax);
            EmitMovRegFromMem(Rcx, cursorSlot);
            EmitMovzxRegFromMemDisp(Rcx, Rcx, 4);    // fam (arg1)
            EmitMovRegImm64(R9, 46);
            EmitMovRegFromMem(R8, ntopSlot);
            string v4Label = NewLocalLabel("dns-src-v4");
            string srcOffLabel = NewLocalLabel("dns-src-off");
            EmitMovRegImm64(R11, 2);
            EmitRegReg(0x39, Rcx, R11);
            EmitJccLocal(0x4, v4Label);              // je v4 (srcOff 4)
            EmitMovRegFromMem(Rax, saSlot);
            EmitLeaRegDisp(Rdx, Rax, 8);             // v6: addr at +8
            EmitJmp(srcOffLabel);
            MarkLocalLabel(v4Label);
            EmitMovRegFromMem(Rax, saSlot);
            EmitLeaRegDisp(Rdx, Rax, 4);             // v4: addr at +4
            MarkLocalLabel(srcOffLabel);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("inet_ntop");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, fillNextLabel);        // je next (ntop failed)
            EmitAsciiToRuntimeString(ntopSlot, addrStrSlot);
            // arr[idx] = addrStr
            EmitMovRegFromMem(Rax, arraySlot);
            EmitMovRegFromMem(Rcx, idxSlot);
            EmitMovRegFromMem(Rdx, addrStrSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
            EmitIncSlot("$sigId");
            MarkLocalLabel(fillNextLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, AiNextOff);
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitJmp(fillLoopLabel);
            MarkLocalLabel(fillDoneLabel);
            // freeaddrinfo(head)
            EmitMovRegFromMem(Rcx, headSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("freeaddrinfo");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovRegFromMem(Rax, arraySlot);
            EmitMovMemFromReg(resultSlot, Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(failLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(resultSlot, Rax);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>dns-primitives.reverseLookup(ip) → hostname string or
        /// null (TR-065).</summary>
        private void EmitDnsReverseLookup(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int hostSlot = SlotOffset("$concatL");
            int saSlot = SlotOffset("$pathBase");
            int bufSlot = SlotOffset("$concatR");
            string failLabel = NewLocalLabel("dns-reverse-fail");
            string doneLabel = NewLocalLabel("dns-reverse-done");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$nodeDnsReverseLookup");
            EmitMovMemFromReg(hostSlot, Rax);
            EmitWideCharToScratch(hostSlot);         // $pathSeg = ANSI ip
            EmitDgramBuildSockAddr(saSlot, SlotOffset("$pathSegLen"), SlotOffset("$pathSeg"));
            EmitAllocRaw(0, 0, 1024);
            EmitMovMemFromReg(bufSlot, Rax);
            // getnameinfo(sa, 16, buf, 1024, NULL, 0, NI_NAMEREQD=8)
            EmitMovRegFromMem(Rcx, saSlot);
            EmitMovRegImm64(Rdx, 16);
            EmitMovRegFromMem(R8, bufSlot);
            EmitMovRegImm64(R9, 1024);
            EmitSubRsp(64);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);              // serv = NULL (arg5)
            EmitMovMemFromReg(40, Rax);              // servlen = 0 (arg6)
            EmitMovRegImm64(Rax, 8);
            EmitMovMemFromReg(48, Rax);              // flags = NI_NAMEREQD (arg7)
            EmitBinderCall("getnameinfo");
            EmitAddRsp(64);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, failLabel);            // jne fail
            EmitAsciiToRuntimeString(bufSlot, resultSlot);
            EmitJmp(doneLabel);
            MarkLocalLabel(failLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(resultSlot, Rax);
            MarkLocalLabel(doneLabel);
        }
    }
}
