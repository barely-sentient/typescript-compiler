// <summary>
// WindowsX64CodeGenerator.FunctionCompiler.Dgram.cs — dgram (UDP)
// primitives (TR-064): socket/bind/sendto/recvfrom behind
// stdlib/dgram.ts, plus the drain-loop dgram step.
//
// Dgram object (96B raw, header0=0, magic@8 DgramMagic):
//   +16 fd, +24 bound port, +32 state (bit0 bound, bit1 closed, bit2
//   linked), +40 next in the blob+200 list, +48 message cb, +56 listening
//   cb, +64 error cb, +72 close cb. Callbacks fire via task-shaped nodes
//   (EmitFireChildCallback) from the drain step.
// </summary>

using TypeScriptRuntime.IntermediateRepresentation;

namespace TypeScriptRuntime.CodeGeneration;

public partial class WindowsX64CodeGenerator
{
    private sealed partial class FunctionCompiler
    {
        private const long DgramMagic = 0x4447524D534F434B; // "DGRMSOCK"

        // (bp19 probe support: lea r11 pattern is emitted by EmitLeaRegRspDisp(R11, ...) below)
        private void EmitDgramCall(IrInstruction instruction, string target)
        {
            switch (target)
            {
                case "$nodeDgramCreateSocket": EmitDgramCreateSocket(instruction); break;
                case "$nodeDgramBind": EmitDgramBind(instruction); break;
                case "$nodeDgramSend": EmitDgramSend(instruction); break;
                case "$nodeDgramClose": EmitDgramClose(instruction); break;
                case "$nodeDgramSetCallback": EmitDgramSetCallback(instruction); break;
                case "$nodeDgramGetBoundPort": EmitDgramGetBoundPort(instruction); break;
                case "$nodeDgramGetAddress": EmitDgramGetAddress(instruction); break;
                default: throw Unsupported(target, instruction);
            }
        }

        /// <summary>getsockname(fd, saSlot, &len) → [obj+24] = bound port
        /// (host order). saSlot is a 64B heap scratch; len written as DWORD
        /// into the zeroed $fsSize slot.</summary>
        private void EmitDgramRefreshBoundPort(int objSlot, int saSlot)
        {
            int lenSlot = SlotOffset("$fsSize");
            EmitMovRegImm64(Rax, 16);
            EmitMovMemFromReg(lenSlot, Rax);
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);     // fd
            EmitMovRegFromMem(Rdx, saSlot);
            EmitLeaRegRspDisp(R8, lenSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("getsockname");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovRegFromMem(Rax, saSlot);
            EmitMovzxRegFromMemDisp(Rcx, Rax, 2);    // port BE word
            Emit(0x66, 0xC1, 0xC1, 0x08);            // rol cx, 8
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);     // obj.boundPort
        }

        /// <summary>Negate rax (WSAGetLastError result already in rax) into
        /// the result slot: prim error convention (negative errno).</summary>
        private void EmitDgramNegErrnoResult(int resultSlot)
        {
            Emit(0x48, 0xF7, 0xD8);              // neg rax
            EmitMovMemFromReg(resultSlot, Rax);
        }

        private void EmitDgramCreateSocket(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 0) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int objSlot = SlotOffset("$sigNode");
            int fdSlot = SlotOffset("$sigHandle");
            string errLabel = NewLocalLabel("dgram-create-err");
            string doneLabel = NewLocalLabel("dgram-create-done");
            EmitSocketStartup();
            EmitSocketCreate(fdSlot, errLabel, sockType: 2);
            // ioctlsocket(fd, FIONBIO=0x8004667E, &one) — non-blocking.
            EmitMovRegFromMem(Rcx, fdSlot);
            EmitSubRsp(72);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(40, Rax);              // one at [rsp+40]
            EmitMovRegImm64(Rdx, 0x8004667E);
            EmitLeaRegRspDisp(R8, 40);
            EmitBinderCall("ioctlsocket");
            EmitAddRsp(72);
            EmitAllocRaw(0, DgramMagic, 96);
            EmitMovMemFromReg(objSlot, Rax);
            EmitMovRegFromMem(Rcx, fdSlot);
            EmitMovMemDispFromReg(16, Rax, Rcx);     // obj.fd
            // Link into blob+200 list now (Node auto-binds ephemeral ports on
            // first send, so unbound sockets must still receive replies;
            // the step skips sockets without the bound bit).
            EmitMovRegImm64(Rcx, 4);
            EmitMovMemDispFromReg(32, Rax, Rcx);     // state = linked(4)
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 200);
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovMemDispFromReg(40, Rax, Rcx);     // obj.next = head
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, objSlot);
            EmitMovMemDispFromReg(200, Rax, Rcx);    // head = obj
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovMemFromReg(resultSlot, Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(errLabel);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("WSAGetLastError");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitDgramNegErrnoResult(resultSlot);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Build a sockaddr_in scratch (64B heap) in bufSlot from a
        /// port value slot and an ANSI host C-string slot (0 = INADDR_ANY).
        /// Dgram-local variant of EmitSocketBuildSockAddrIn (which expects a
        /// runtime string and skips its 16-byte header).</summary>
        private void EmitDgramBuildSockAddr(int bufSlot, int portSlot, int ansiHostSlot)
        {
            string anyAddrLabel = NewLocalLabel("dgram-anyaddr");
            EmitMovRegImm64(Rdx, 64);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(bufSlot, Rax);
            Emit(0x66, 0xC7, 0x00, 0x02, 0x00);        // AF_INET
            EmitMovRegFromMem(Rax, portSlot);
            Emit(0x66, 0xC1, 0xC0, 0x08);              // rol ax, 8 (BE port)
            EmitMovRegFromMem(Rcx, bufSlot);
            Emit(0x66, 0x89, 0x41, 0x02);              // mov [rcx+2], ax
            Emit(0xC7, 0x41, 0x04, 0, 0, 0, 0);        // addr = 0 (INADDR_ANY default)
            Emit(0xC7, 0x41, 0x08, 0, 0, 0, 0);
            Emit(0xC7, 0x41, 0x0C, 0, 0, 0, 0);
            EmitMovRegFromMem(Rax, ansiHostSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, anyAddrLabel);           // je anyAddr
            EmitRegReg(0x89, Rcx, Rax);                // mov rcx, rax (ANSI ptr, no header skip)
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("inet_addr");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovRegFromMem(Rcx, bufSlot);
            EmitMovMemDispFromReg(4, Rcx, Rax);        // [buf+4] = addr (network order)
            MarkLocalLabel(anyAddrLabel);
        }

        /// <summary>Convert the runtime host string in hostSlot to an ANSI
        /// scratch string ($pathSeg), leaving the ANSI ptr in hostSlot.
        /// Null host stays null.</summary>
        private void EmitDgramConvertHost(int hostSlot)
        {
            string doneLabel = NewLocalLabel("dgram-host-done");
            EmitMovRegFromMem(Rax, hostSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneLabel);            // je done (null host)
            EmitWideCharToScratch(hostSlot);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovMemFromReg(hostSlot, Rax);
            MarkLocalLabel(doneLabel);
        }

        private void EmitDgramBind(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 3) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int objSlot = SlotOffset("$sigNode");
            int portSlot = SlotOffset("$sigId");
            int hostSlot = SlotOffset("$concatL");
            int saSlot = SlotOffset("$pathBase");
            string errLabel = NewLocalLabel("dgram-bind-err");
            string doneLabel = NewLocalLabel("dgram-bind-done");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$nodeDgramBind");
            EmitMovMemFromReg(objSlot, Rax);
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, "$nodeDgramBind");
            EmitMovMemFromReg(portSlot, Rax);
            LoadIntOperand(instruction.Arguments[2].Operand, Rax, "$nodeDgramBind");
            EmitMovMemFromReg(hostSlot, Rax);
            EmitDgramConvertHost(hostSlot);
            EmitDgramBuildSockAddr(saSlot, portSlot, hostSlot);
            // bind(fd, sa, 16)
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);
            EmitMovRegFromMem(Rdx, saSlot);
            EmitMovRegImm64(R8, 16);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("bind");
            Emit(0x48, 0x83, 0xC4, 0x20);
            Emit(0x83, 0xF8, 0xFF);                  // cmp eax, -1
            EmitJccLocal(0x4, errLabel);             // je err
            // bound port via getsockname (handles requested port 0).
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax); // namelen = 0 (overwritten)
            EmitMovRegImm64(Rax, 16);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);
            EmitMovRegFromMem(Rdx, saSlot);
            EmitLeaRegRspDisp(R8, SlotOffset("$fsSize"));
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("getsockname");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovRegFromMem(Rax, saSlot);
            EmitMovzxRegFromMemDisp(Rcx, Rax, 2);    // port BE word
            Emit(0x66, 0xC1, 0xC1, 0x08);            // rol cx, 8
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);     // obj.boundPort
            // state |= bound(1)|linked(4); link into blob+200 list once.
            EmitMovRegFromMemDisp(Rcx, Rax, 32);
            EmitMovRegImm64(Rdx, 1);
            EmitRegReg(0x09, Rcx, Rdx);              // or rcx, rdx
            EmitMovMemDispFromReg(32, Rax, Rcx);
            string linkedLabel = NewLocalLabel("dgram-bind-linked");
            EmitMovRegImm64(Rdx, 4);
            EmitRegReg(0x21, Rcx, Rdx);
            EmitJccLocal(0x5, linkedLabel);          // jne linked (already in list)
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 32);
            Emit(0x48, 0x83, 0xC9, 0x04);            // or rcx, 4
            EmitMovMemDispFromReg(32, Rax, Rcx);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 200);
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovMemDispFromReg(40, Rax, Rcx);     // obj.next = head
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, objSlot);
            EmitMovMemDispFromReg(200, Rax, Rcx);    // head = obj
            MarkLocalLabel(linkedLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(resultSlot, Rax);      // 0 = success
            EmitJmp(doneLabel);
            MarkLocalLabel(errLabel);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("WSAGetLastError");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitDgramNegErrnoResult(resultSlot);
            MarkLocalLabel(doneLabel);
        }

        private void EmitDgramSend(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 4) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int objSlot = SlotOffset("$sigNode");
            int bufSlot = SlotOffset("$sigCb");
            int portSlot = SlotOffset("$sigId");
            int hostSlot = SlotOffset("$concatL");
            int saSlot = SlotOffset("$pathBase");
            string errLabel = NewLocalLabel("dgram-send-err");
            string doneLabel = NewLocalLabel("dgram-send-done");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$nodeDgramSend");
            EmitMovMemFromReg(objSlot, Rax);
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, "$nodeDgramSend");
            EmitMovMemFromReg(bufSlot, Rax);
            LoadIntOperand(instruction.Arguments[2].Operand, Rax, "$nodeDgramSend");
            EmitMovMemFromReg(portSlot, Rax);
            LoadIntOperand(instruction.Arguments[3].Operand, Rax, "$nodeDgramSend");
            EmitMovMemFromReg(hostSlot, Rax);
            EmitDgramConvertHost(hostSlot);
            EmitDgramBuildSockAddr(saSlot, portSlot, hostSlot);
            // sendto(fd, buf+16, [buf]len, 0, sa, 16)
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);     // fd
            EmitMovRegFromMem(Rdx, bufSlot);
            EmitMovRegFromMemDisp(R8, Rdx, 0);       // len = [buf]
            Emit(0x48, 0x83, 0xC2, 0x10);            // rdx = payload
            EmitXor32(R9);                           // flags = 0
            EmitMovRegFromMem(R10, saSlot);
            EmitSubRsp(48);
            EmitMovMemFromReg(32, R10);              // to = sa (arg5)
            EmitMovRegImm64(Rax, 16);
            EmitMovMemFromReg(40, Rax);              // tolen = 16 (arg6)
            EmitBinderCall("sendto");
            EmitAddRsp(48);
            Emit(0x83, 0xF8, 0xFF);                  // cmp eax, -1
            EmitJccLocal(0x4, errLabel);             // je err
            EmitMovMemFromReg(resultSlot, Rax);      // bytes sent
            // Implicit bind (Node semantics): first successful send assigns
            // an ephemeral port; mark everSent(8) and refresh bound port so
            // replies are delivered and address() reports the real port.
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 32);
            Emit(0x48, 0x83, 0xC9, 0x08);            // or rcx, 8
            EmitMovMemDispFromReg(32, Rax, Rcx);
            EmitMovRegImm64(Rdx, 1);
            EmitRegReg(0x21, Rcx, Rdx);
            string boundLabel = NewLocalLabel("dgram-send-bound");
            EmitJccLocal(0x5, boundLabel);           // jne bound (already bound)
            EmitAllocRaw(0, 0, 64);
            EmitMovMemFromReg(SlotOffset("$concatR"), Rax);
            EmitDgramRefreshBoundPort(objSlot, SlotOffset("$concatR"));
            MarkLocalLabel(boundLabel);
            EmitJmp(doneLabel);
            MarkLocalLabel(errLabel);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("WSAGetLastError");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitDgramNegErrnoResult(resultSlot);
            MarkLocalLabel(doneLabel);
        }

        private void EmitDgramClose(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int objSlot = SlotOffset("$sigNode");
            int curSlot = SlotOffset("$pathSeg");
            int prevSlot = SlotOffset("$sigPrev");
            string loopLabel = NewLocalLabel("dgram-close-loop");
            string foundLabel = NewLocalLabel("dgram-close-found");
            string notFoundLabel = NewLocalLabel("dgram-close-notfound");
            string unlinkHeadLabel = NewLocalLabel("dgram-close-head");
            string doneLabel = NewLocalLabel("dgram-close-done");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$nodeDgramClose");
            EmitMovMemFromReg(objSlot, Rax);
            // Unlink from blob+200 if linked.
            EmitXor32(Rax);
            EmitMovMemFromReg(prevSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rax, Rax, 200);
            EmitMovMemFromReg(curSlot, Rax);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, curSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, notFoundLabel);        // je notFound (list done)
            EmitMovRegFromMem(Rcx, objSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x4, foundLabel);           // je found
            EmitMovRegFromMem(Rax, curSlot);
            EmitMovMemFromReg(prevSlot, Rax);
            EmitMovRegFromMemDisp(Rax, Rax, 40);     // cur = cur.next
            EmitMovMemFromReg(curSlot, Rax);
            EmitJmp(loopLabel);
            MarkLocalLabel(foundLabel);
            EmitMovRegFromMem(Rax, curSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 40);     // rcx = next
            EmitMovRegFromMem(Rax, prevSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, unlinkHeadLabel);      // je head unlink
            EmitMovMemDispFromReg(40, Rax, Rcx);     // prev.next = next
            EmitJmp(notFoundLabel);
            MarkLocalLabel(unlinkHeadLabel);
            EmitLeaString(Rax, 0);
            EmitMovMemDispFromReg(200, Rax, Rcx);    // head = next
            MarkLocalLabel(notFoundLabel);
            // closesocket(fd) if open; state |= closed(2), fd = 0.
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, doneLabel);            // je done (already closed)
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("closesocket");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovRegFromMem(Rax, objSlot);
            EmitXor32(Rcx);
            EmitMovMemDispFromReg(16, Rax, Rcx);     // fd = 0
            EmitMovRegFromMemDisp(Rcx, Rax, 32);
            Emit(0x48, 0x83, 0xC9, 0x02);            // or rcx, 2
            EmitMovMemDispFromReg(32, Rax, Rcx);
            MarkLocalLabel(doneLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(resultSlot, Rax);
        }

        private void EmitDgramSetCallback(IrInstruction instruction)
        {
            if (instruction.Arguments.Count != 3) throw Unsupported(instruction);
            int rawSlot = SlotOffset("$sigNode");
            int kindSlot = SlotOffset("$sigId");
            int cbSlot = SlotOffset("$sigCb");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$nodeDgramSetCallback");
            EmitMovMemFromReg(rawSlot, Rax);
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, "$nodeDgramSetCallback");
            EmitMovMemFromReg(kindSlot, Rax);
            LoadIntOperand(instruction.Arguments[2].Operand, Rax, "$nodeDgramSetCallback");
            EmitMovMemFromReg(cbSlot, Rax);
            EmitMovRegFromMem(Rax, rawSlot);
            EmitMovRegFromMem(Rcx, kindSlot);
            Emit(0x48, 0xC1, 0xE1, 0x03);            // shl rcx, 3
            Emit(0x48, 0x83, 0xC1, 0x30);            // add rcx, 48 (cb base)
            EmitRegReg(0x01, Rax, Rcx);              // rax += rcx
            EmitMovRegFromMem(Rcx, cbSlot);
            Emit(0x48, 0x89, 0x08);                  // mov [rax], rcx
            if (instruction.Result is not null)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        private void EmitDgramGetBoundPort(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$nodeDgramGetBoundPort");
            EmitMovRegFromMemDisp(Rax, Rax, 24);
            EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
        }

        private void EmitDgramGetAddress(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int objSlot = SlotOffset("$sigNode");
            int saSlot = SlotOffset("$pathBase");
            int textSlot = SlotOffset("$concatR"); // not $pathSeg: ascii helper uses it as cursor
            int lenSlot = SlotOffset("$fsSize");
            string doneLabel = NewLocalLabel("dgram-getaddr-done");
            string zeroLabel = NewLocalLabel("dgram-getaddr-zero");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$nodeDgramGetAddress");
            EmitMovMemFromReg(objSlot, Rax);
            EmitMovRegImm64(Rdx, 64);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(saSlot, Rax);
            EmitMovRegImm64(Rax, 16);
            EmitMovMemFromReg(lenSlot, Rax);
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);     // fd
            EmitMovRegFromMem(Rdx, saSlot);
            EmitLeaRegRspDisp(R8, lenSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("getsockname");
            Emit(0x48, 0x83, 0xC4, 0x20);
            Emit(0x83, 0xF8, 0xFF);                  // cmp eax, -1
            EmitJccLocal(0x4, zeroLabel);            // je zero
            // inet_ntop(AF_INET, sa+4, text, 46)
            EmitAllocRaw(0, 0, 64);
            EmitMovMemFromReg(textSlot, Rax);
            EmitMovRegImm64(Rcx, 2);
            EmitMovRegFromMem(Rax, saSlot);
            EmitLeaRegDisp(Rdx, Rax, 4);
            EmitMovRegFromMem(R8, textSlot);
            EmitMovRegImm64(R9, 46);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("inet_ntop");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, zeroLabel);            // je zero (NULL = failure)
            EmitAsciiToRuntimeString(textSlot, resultSlot);
            EmitJmp(doneLabel);
            MarkLocalLabel(zeroLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(resultSlot, Rax);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Convert the NUL-terminated ASCII string at srcSlot to a
        /// runtime (UTF-16) string stored in resultSlot.</summary>
        private void EmitAsciiToRuntimeString(int srcSlot, int resultSlot)
        {
            int lenSlot = SlotOffset("$pathSegLen");
            int cursorSlot = SlotOffset("$pathSeg");
            int dstSlot = SlotOffset("$pathDst");
            int idxSlot = SlotOffset("$pathIdx");
            string countLoop = NewLocalLabel("ascii-count");
            string countDone = NewLocalLabel("ascii-count-done");
            string copyLoop = NewLocalLabel("ascii-copy");
            string copyDone = NewLocalLabel("ascii-copy-done");
            EmitMovRegFromMem(Rax, srcSlot);
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(lenSlot, Rax);
            MarkLocalLabel(countLoop);
            EmitMovRegFromMem(Rax, cursorSlot);
            Emit(0x0F, 0xB6, ModRm(0, Rdx, Rax));    // movzx edx, byte [rax]
            EmitRegReg(0x85, Rdx, Rdx);
            EmitJccLocal(0x4, countDone);            // je done (NUL)
            Emit(0x48, 0x83, 0xC0, 0x01);            // inc rax (cursor)
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitIncSlot("$pathSegLen");
            EmitJmp(countLoop);
            MarkLocalLabel(countDone);
            // alloc(len*2 + 18)
            EmitMovRegFromMem(Rdx, lenSlot);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12);            // add rdx, 18
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(resultSlot, Rax);
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);      // header[0] = chars
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);      // header[8] = bytes
            EmitMovRegFromMem(Rax, resultSlot);
            Emit(0x48, 0x83, 0xC0, 0x10);            // dst = base+16
            EmitMovMemFromReg(dstSlot, Rax);
            EmitMovRegFromMem(Rax, srcSlot);
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(idxSlot, Rax);
            MarkLocalLabel(copyLoop);
            EmitMovRegFromMem(Rax, idxSlot);
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitRegReg(0x39, Rax, Rcx);              // cmp idx, len
            EmitJccLocal(0x3, copyDone);             // jae done
            EmitMovRegFromMem(Rax, cursorSlot);
            Emit(0x0F, 0xB6, ModRm(0, Rdx, Rax));    // movzx edx, byte [rax]
            EmitMovRegFromMem(Rax, dstSlot);
            Emit(0x66, Rex(w: false, r: false, x: false, b: false), 0x89, ModRm(0, Rdx, Rax)); // mov [rax], dx
            Emit(0x48, 0x83, 0xC0, 0x02);            // dst += 2
            EmitMovMemFromReg(dstSlot, Rax);
            EmitMovRegFromMem(Rax, cursorSlot);
            Emit(0x48, 0x83, 0xC0, 0x01);            // src += 1
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitIncSlot("$pathIdx");
            EmitJmp(copyLoop);
            MarkLocalLabel(copyDone);
        }

        /// <summary>Dgram step (TR-064): walk the blob+200 list; per bound
        /// socket, non-blocking recvfrom; deliver (Buffer, rinfo) to the
        /// message callback and errors to the error callback. Sleeps 1ms
        /// when nothing arrived.</summary>
        private void EmitDgramStep(string loopLabel)
        {
            int curSlot = SlotOffset("$sigNode");
            int prevSlot = SlotOffset("$sigPrev");
            int progressSlot = SlotOffset("$sigId");
            int bufSlot = SlotOffset("$argvStr");
            int saSlot = SlotOffset("$pathBase");
            int nameLenSlot = SlotOffset("$pathSeg");
            int bytesSlot = SlotOffset("$pathTotal");
            int lenSlot = SlotOffset("$fsSize");
            int errSlot = SlotOffset("$sigHandle"); // peek buffer ptr (survives ascii helper slots)
            int rinfoSlot = SlotOffset("$sigReg");
            int addrStrSlot = SlotOffset("$concatR");
            int portTmpSlot = SlotOffset("$concatL");
            string curLoopLabel = NewLocalLabel("dgram-step-loop");
            string nextLabel = NewLocalLabel("dgram-step-next");
            string afterWalkLabel = NewLocalLabel("dgram-step-after");
            string noDataLabel = NewLocalLabel("dgram-step-nodata");
            string errLabel = NewLocalLabel("dgram-step-err");
            string haveDataLabel = NewLocalLabel("dgram-step-have");

            EmitXor32(Rax);
            EmitMovMemFromReg(progressSlot, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(prevSlot, Rax);
            // sockaddr scratch (64B) in saSlot + peek buffer (64B) in errSlot
            // for the whole step.
            EmitAllocRaw(0, 0, 64);
            EmitMovMemFromReg(saSlot, Rax);
            EmitAllocRaw(0, 0, 64);
            EmitMovMemFromReg(errSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rax, Rax, 200);
            EmitMovMemFromReg(curSlot, Rax);
            MarkLocalLabel(curLoopLabel);
            EmitMovRegFromMem(Rax, curSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, afterWalkLabel);       // je after (list done)
            // state: skip closed(2); require bound(1) or everSent(8)
            // (implicit bind on first send — replies must be delivered).
            EmitMovRegFromMemDisp(Rax, Rax, 32);
            EmitMovRegImm64(Rcx, 2);
            EmitRegReg(0x21, Rax, Rcx);              // and rax, 2
            EmitJccLocal(0x5, nextLabel);            // jne next (closed)
            EmitMovRegFromMem(Rax, curSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 32);
            EmitMovRegImm64(Rcx, 9);
            EmitRegReg(0x21, Rax, Rcx);              // and rax, 9 (bound|everSent)
            EmitJccLocal(0x4, nextLabel);            // je next (neither)
            // Peek first (MSG_PEEK): detects a pending datagram without
            // consuming it or allocating the 64KB buffer on empty passes.
            EmitXor32(Rax);
            EmitMovMemFromReg(nameLenSlot, Rax);
            EmitMovRegImm64(Rax, 16);
            EmitMovMemFromReg(nameLenSlot, Rax);
            EmitMovRegFromMem(Rax, curSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);     // fd
            EmitMovRegFromMem(Rdx, errSlot);         // peek buf (64B scratch)
            EmitMovRegImm64(R8, 64);
            EmitMovRegImm64(R9, 2);                  // MSG_PEEK
            EmitMovRegFromMem(R10, saSlot);
            EmitLeaRegRspDisp(R11, nameLenSlot);
            EmitSubRsp(48);
            EmitMovMemFromReg(32, R10);              // addr (arg5)
            EmitMovMemFromReg(40, R11);              // addrlen ptr (arg6)
            EmitBinderCall("recvfrom");
            EmitAddRsp(48);
            Emit(0x83, 0xF8, 0xFF);                  // cmp eax, -1
            EmitJccLocal(0x4, errLabel);             // je err
            EmitJmp(haveDataLabel);
            MarkLocalLabel(errLabel);
            // WSAGetLastError: 10035 (would-block) = no data; else error event.
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("WSAGetLastError");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovMemFromReg(bytesSlot, Rax);       // save WSA code
            EmitMovRegImm64(Rcx, 10035);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x4, noDataLabel);          // je nodata
            {
                string resetL = NewLocalLabel("dgram-err-reset");
                string hostUnreachL = NewLocalLabel("dgram-err-hostunreach");
                string fireErrL = NewLocalLabel("dgram-err-fire");
                EmitMovRegImm64(Rcx, 10054);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x4, resetL);           // je reset
                EmitMovRegImm64(Rcx, 10065);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x4, hostUnreachL);     // je hostunreach
                EmitFsErrorObject("ECONNREFUSED", "recvfrom ECONNREFUSED");
                EmitJmp(fireErrL);
                MarkLocalLabel(resetL);
                EmitFsErrorObject("ECONNRESET", "recvfrom ECONNRESET");
                EmitJmp(fireErrL);
                MarkLocalLabel(hostUnreachL);
                EmitFsErrorObject("EHOSTUNREACH", "recvfrom EHOSTUNREACH");
                MarkLocalLabel(fireErrL);
                EmitMovMemFromReg(addrStrSlot, Rax); // err obj ptr (EmitFsErrorObject leaves rax=ptr)
                EmitFireChildCallbackIfSet(64, 1, [addrStrSlot]);
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(progressSlot, Rax);
            }
            MarkLocalLabel(noDataLabel);
            EmitJmp(nextLabel);
            MarkLocalLabel(haveDataLabel);
            // Real recvfrom into a fresh 64KB Buffer.
            EmitMovRegImm64(Rax, 65536);
            EmitMovMemFromReg(lenSlot, Rax);
            EmitAllocBufferSized(lenSlot, bufSlot);
            EmitXor32(Rax);
            EmitMovMemFromReg(nameLenSlot, Rax);
            EmitMovRegImm64(Rax, 16);
            EmitMovMemFromReg(nameLenSlot, Rax);
            EmitMovRegFromMem(Rax, curSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);     // fd
            EmitMovRegFromMem(Rdx, bufSlot);
            Emit(0x48, 0x83, 0xC2, 0x10);            // payload
            EmitMovRegImm64(R8, 65536);
            EmitXor32(R9);                           // flags = 0
            EmitMovRegFromMem(R10, saSlot);
            EmitLeaRegRspDisp(R11, nameLenSlot);
            EmitSubRsp(48);
            EmitMovMemFromReg(32, R10);              // addr (arg5)
            EmitMovMemFromReg(40, R11);              // addrlen ptr (arg6)
            EmitBinderCall("recvfrom");
            EmitAddRsp(48);
            Emit(0x83, 0xF8, 0xFF);                  // cmp eax, -1
            EmitJccLocal(0x4, errLabel);             // je err
            EmitMovMemFromReg(bytesSlot, Rax);       // bytes = rax
            // [buf] = bytes; rinfo = {address, port, family, size}.
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovRegFromMem(Rcx, bytesSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitAllocRaw(0, 0, 48);
            EmitMovMemFromReg(rinfoSlot, Rax);
            EmitMovRegImm64(Rdx, 64);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            // ntop buffer in portTmpSlot (reused later for the port value):
            // inet_ntop(2, sa+4, buf, 46)
            EmitMovMemFromReg(portTmpSlot, Rax);
            EmitMovRegImm64(Rcx, 2);
            EmitMovRegFromMem(Rax, saSlot);
            EmitLeaRegDisp(Rdx, Rax, 4);
            EmitMovRegFromMem(R8, portTmpSlot);
            EmitMovRegImm64(R9, 46);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("inet_ntop");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitAsciiToRuntimeString(portTmpSlot, addrStrSlot);
            EmitFsDynStoreString(rinfoSlot, "family", "IPv4");
            EmitFsDynStore(rinfoSlot, "address", addrStrSlot);
            EmitMovRegFromMem(Rax, saSlot);
            EmitMovzxRegFromMemDisp(Rcx, Rax, 2);    // port BE
            Emit(0x66, 0xC1, 0xC1, 0x08);            // rol cx, 8
            EmitMovMemFromReg(portTmpSlot, Rcx);
            EmitFsDynStore(rinfoSlot, "port", portTmpSlot);
            EmitFsDynStore(rinfoSlot, "size", bytesSlot);
            EmitFireChildCallbackIfSet(48, 2, [bufSlot, rinfoSlot]);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(progressSlot, Rax);
            MarkLocalLabel(nextLabel);
            EmitMovRegFromMem(Rax, curSlot);
            EmitMovMemFromReg(prevSlot, Rax);
            EmitMovRegFromMemDisp(Rax, Rax, 40);     // cur = cur.next
            EmitMovMemFromReg(curSlot, Rax);
            EmitJmp(curLoopLabel);
            MarkLocalLabel(afterWalkLabel);
            string awakeLabel = NewLocalLabel("dgram-step-awake");
            EmitMovRegFromMem(Rax, progressSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, awakeLabel);           // jne awake (progress)
            EmitMovRegImm64(Rcx, 1);
            EmitSubRsp(32);
            EmitBinderCall("Sleep");
            EmitAddRsp(32);
            MarkLocalLabel(awakeLabel);
            EmitJmp(loopLabel);
        }
    }
}
