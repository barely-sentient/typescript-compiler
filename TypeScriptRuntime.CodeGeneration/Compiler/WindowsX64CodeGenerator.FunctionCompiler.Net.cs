// <summary>
// WindowsX64CodeGenerator.FunctionCompiler.Net.cs — socket primitives & net
//
// Part of the FunctionCompiler partial class: the layered-SDK socket
// primitives (startup/socket/bind/listen/resolve/connect/send/recv/close),
// net.createServer/connect socket objects, the epilogue socket driver
// (accept + recv pumping), and the server listen/close/address emitters
// shared with net servers. Winsock and Linux syscall adapters plug into
// EmitBinderCall behind these shapes (ADR-0001).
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
        /// <summary>WSAStartup(0x0202, stack data) — no-op thunk on Linux.</summary>
        private void EmitSocketStartup()
        {
            EmitSubRsp(416);
            EmitMovRegImm64(Rcx, 0x0202);
            EmitLeaRegRspDisp(Rdx, 32);
            EmitBinderCall("WSAStartup");
            EmitAddRsp(416);
        }

        /// <summary>socket(AF_INET=2, type (1=STREAM, 2=DGRAM), 0) into
        /// sockSlot; jumps to errLabel on INVALID_SOCKET.</summary>
        private void EmitSocketCreate(int sockSlot, string errLabel, long sockType = 1)
        {
            EmitMovRegImm64(Rcx, 2);
            EmitMovRegImm64(Rdx, sockType);
            EmitXor32(R8);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("socket");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovMemFromReg(sockSlot, Rax);
            Emit(0x48, 0x83, 0xF8, 0xFF);              // cmp rax, -1
            EmitJccLocal(0x4, errLabel);               // je err
        }

        /// <summary>setsockopt(sock, SOL_SOCKET=1, SO_REUSEADDR=2, &one, 4).</summary>
        private void EmitSocketSetReuseAddr(int sockSlot)
        {
            EmitMovRegFromMem(Rcx, sockSlot);          // load before subbing (frame-relative slots)
            EmitSubRsp(72);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(40, Rax);                // one at [rsp+40]
            EmitMovRegImm64(Rdx, 1);
            EmitMovRegImm64(R8, 2);
            EmitLeaRegRspDisp(R9, 40);
            EmitMovRegImm64(Rax, 4);
            EmitMovMemFromReg(32, Rax);                // optlen stack arg
            EmitBinderCall("setsockopt");
            EmitAddRsp(72);
        }

        /// <summary>Build a sockaddr_in scratch (64B heap) in bufSlot:
        /// AF_INET, BE port from portSlot, address = inet_addr(hostSlot
        /// UTF-16 chars) or INADDR_ANY when hostSlot is 0.</summary>
        private void EmitSocketBuildSockAddrIn(int bufSlot, int portSlot, int hostSlot)
        {
            string anyAddrLabel = NewLocalLabel("sock-anyaddr");
            EmitMovRegImm64(Rdx, 64);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(bufSlot, Rax);
            Emit(0x66, 0xC7, 0x00, 0x02, 0x00);        // mov word [rax], AF_INET
            EmitMovRegFromMem(Rax, portSlot);
            Emit(0x66, 0xC1, 0xC0, 0x08);              // rol ax, 8 (port BE)
            EmitMovRegFromMem(Rcx, bufSlot);
            Emit(0x66, 0x89, 0x41, 0x02);              // mov [rcx+2], ax
            Emit(0xC7, 0x41, 0x04, 0, 0, 0, 0);        // mov dword [rcx+4], 0
            Emit(0xC7, 0x41, 0x08, 0, 0, 0, 0);
            Emit(0xC7, 0x41, 0x0C, 0, 0, 0, 0);
            EmitMovRegFromMem(Rax, hostSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, anyAddrLabel);           // je anyAddr (INADDR_ANY)
            Emit(0x48, 0x83, 0xC0, 0x10);              // add rax, 16
            EmitRegReg(0x89, Rcx, Rax);                // mov rcx, rax
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("inet_addr");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovRegFromMem(Rcx, bufSlot);
            EmitMovMemDispFromReg(4, Rcx, Rax);        // [buf+4] = addr
            MarkLocalLabel(anyAddrLabel);
        }

        /// <summary>bind(sock, buf, 16) + listen(sock, 128); jumps to
        /// errLabel on SOCKET_ERROR.</summary>
        private void EmitSocketBindListen(int sockSlot, int bufSlot, string errLabel)
        {
            EmitMovRegFromMem(Rcx, sockSlot);
            EmitMovRegFromMem(Rdx, bufSlot);
            EmitMovRegImm64(R8, 16);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("bind");
            Emit(0x48, 0x83, 0xC4, 0x20);
            Emit(0x83, 0xF8, 0xFF);                    // cmp eax, -1 (SOCKET_ERROR)
            EmitJccLocal(0x4, errLabel);               // je err
            EmitMovRegFromMem(Rcx, sockSlot);
            EmitMovRegImm64(Rdx, 128);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("listen");
            Emit(0x48, 0x83, 0xC4, 0x20);
            Emit(0x83, 0xF8, 0xFF);                    // cmp eax, -1
            EmitJccLocal(0x4, errLabel);               // je err
        }

        /// <summary>getaddrinfo(hostC, portC, hints, &amp;res): sockaddr of
        /// the first result into sockaddrSlot; resPtrSlot keeps the list
        /// head for freeaddrinfo. Jumps to errLabel on failure. Hints are
        /// fully zeroed (ai_next included — getaddrinfo validates it).</summary>
        private void EmitSocketResolve(int hostCApiSlot, int portCApiSlot, int resCellSlot, int resPtrSlot, int sockaddrSlot, string errLabel)
        {
            EmitMovRegFromMem(Rcx, hostCApiSlot);
            EmitMovRegFromMem(Rdx, portCApiSlot);
            EmitMovRegFromMem(R9, resCellSlot);
            EmitSubRsp(96);
            EmitLeaRegRspDisp(R8, 40);
            EmitXor32(Rax);
            EmitMovMemFromReg(40, Rax);
            EmitMovMemFromReg(48, Rax);
            EmitMovMemFromReg(56, Rax);
            EmitMovMemFromReg(64, Rax);
            EmitMovMemFromReg(72, Rax);
            EmitMovMemFromReg(80, Rax);                // ai_next = 0
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(48, Rax);                // ai_socktype = 1 at hint+8
            Emit(0x66, 0xC7, 0x44, 0x24, 0x2C, 0x02, 0x00); // word [rsp+44] = AF_INET (hint+4)
            EmitBinderCall("getaddrinfo");
            EmitAddRsp(96);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, errLabel);               // jne err
            EmitMovRegFromMem(Rax, resCellSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 0);        // addrinfo head = *resCell
            EmitMovMemFromReg(resPtrSlot, Rax);
            EmitMovRegFromMemDisp(Rax, Rax, linuxMode ? 24 : 32); // ai_addr
            EmitMovMemFromReg(sockaddrSlot, Rax);
        }

        /// <summary>connect(sock, sockaddr, 16); jumps to errLabel on
        /// SOCKET_ERROR.</summary>
        private void EmitSocketConnect(int sockSlot, int sockaddrSlot, string errLabel)
        {
            EmitMovRegFromMem(Rcx, sockSlot);
            EmitMovRegFromMem(Rdx, sockaddrSlot);
            EmitMovRegImm64(R8, 16);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("connect");
            Emit(0x48, 0x83, 0xC4, 0x20);
            Emit(0x83, 0xF8, 0xFF);                    // cmp eax, -1
            EmitJccLocal(0x4, errLabel);               // je err
        }

        /// <summary>closesocket when the handle in sockSlot is nonzero.</summary>
        private void EmitSocketCloseGuarded(int sockSlot)
        {
            string doneLabel = NewLocalLabel("sock-close-done");
            EmitMovRegFromMem(Rax, sockSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneLabel);            // je done (0 = already closed)
            EmitMovRegFromMem(Rcx, sockSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("closesocket");
            Emit(0x48, 0x83, 0xC4, 0x20);
            MarkLocalLabel(doneLabel);
        }

        // ---------- net module (layered SDK: socket objects) ----------
        // net is the primitive module http/https compose on. Socket and
        // server objects are dyn objects with magics; the epilogue socket
        // driver (EmitSocketStep) accepts connections and pumps reads.

        private const long NetSocketMagic = 0x4E4554534F434B01;
        private const long NetServerMagic = 0x4E45545652563001;

        /// <summary>Decimal port → C string scratch (64B heap, NUL at +32);
        /// cursorSlot ends pointing at the first digit.</summary>
        private void EmitSocketPortCString(int portSlot, int bufSlot, int cursorSlot)
        {
            string itoaLoop = NewLocalLabel("sock-portloop");
            string itoaDone = NewLocalLabel("sock-portdone");
            string nonzero = NewLocalLabel("sock-portnz");
            EmitMovRegImm64(Rdx, 64);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(bufSlot, Rax);
            EmitMovRegFromMem(Rax, bufSlot);
            Emit(0x48, 0x83, 0xC0, 0x20);              // rax = buf+32 (digit end)
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitMovRegFromMem(Rax, bufSlot);
            Emit(0xC6, 0x40, 0x20, 0x00);              // mov byte [rax+32], 0
            EmitMovRegFromMem(Rax, portSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, nonzero);                // jne nonzero
            EmitMovRegFromMem(Rax, cursorSlot);
            Emit(0x48, 0x83, 0xE8, 0x01);              // sub rax, 1
            EmitMovMemFromReg(cursorSlot, Rax);
            Emit(0xC6, 0x00, (byte)'0');               // mov byte [rax], '0'
            EmitJmp(itoaDone);
            MarkLocalLabel(nonzero);
            MarkLocalLabel(itoaLoop);
            EmitMovRegFromMem(Rax, portSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, itoaDone);               // je done
            EmitXor32(Rdx);
            EmitMovRegImm64(Rcx, 10);
            Emit(0x48, 0xF7, 0xF1);                    // div rcx
            Emit(0x80, 0xC2, (byte)'0');               // add dl, '0'
            EmitMovMemFromReg(portSlot, Rax);
            EmitMovRegFromMem(Rcx, cursorSlot);
            Emit(0x48, 0x83, 0xE9, 0x01);              // sub rcx, 1
            EmitMovMemFromReg(cursorSlot, Rcx);
            Emit(0x88, 0x11);                          // mov [rcx], dl
            EmitJmp(itoaLoop);
            MarkLocalLabel(itoaDone);
        }

        /// <summary>Allocate a net socket dyn object (magic) with zeroed
        /// props; handle goes to _sock, state to _state (1=open,
        /// 5=connect-pending, 2=closed, 9=error-pending).</summary>
        private void EmitNetNewSocket(int resultSlot, int sockHandleSlot, int stateSlot, int objSlot)
        {
            int zeroSlot = SlotOffset("$fsSize");
            EmitAllocRaw(0, NetSocketMagic, 32);
            EmitMovMemFromReg(objSlot, Rax);
            EmitFsDynStore(objSlot, "_sock", sockHandleSlot);
            EmitFsDynStore(objSlot, "_state", stateSlot);
            EmitXor32(Rax);
            EmitMovMemFromReg(zeroSlot, Rax);
            foreach (string prop in new[] { "_dataCb", "_endCb", "_errorCb", "_connectCb", "_closeCb", "_errObj" })
                EmitFsDynStore(objSlot, prop, zeroSlot);
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovMemFromReg(resultSlot, Rax);
        }

        /// <summary>Link a net socket node {obj@16, next@24, sock@32} at
        /// blob+176 (the epilogue socket list).</summary>
        private void EmitNetLinkSocket(int sockObjSlot, int sockHandleSlot)
        {
            EmitAllocRaw(0, 0, 40);
            EmitMovMemFromReg(ArrTmp2Slot, Rax);
            EmitMovRegFromMem(Rcx, sockObjSlot);
            EmitMovMemDispFromReg(16, Rax, Rcx);
            EmitMovRegFromMem(Rcx, sockHandleSlot);
            EmitMovMemDispFromReg(32, Rax, Rcx);
            EmitLeaString(Rdx, 0);
            EmitMovRegFromMemDisp(Rcx, Rdx, 176);    // old head
            EmitMovMemDispFromReg(24, Rax, Rcx);     // node.next = old head
            EmitLeaString(Rdx, 0);
            EmitMovRegFromMem(Rcx, ArrTmp2Slot);
            EmitMovMemDispFromReg(176, Rdx, Rcx);    // head = node
        }

        /// <summary>Unlink the blob+176 node whose obj (@16) equals *objSlot.</summary>
        private void EmitNetUnlinkSocket(int objSlot)
        {
            int prevSlot = SlotOffset("$pathBase");
            int cursorSlot = SlotOffset("$pathDst");
            string loopLabel = NewLocalLabel("net-unlink-loop");
            string doneLabel = NewLocalLabel("net-unlink-done");
            EmitXor32(Rax);
            EmitMovMemFromReg(prevSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 176);
            EmitMovMemFromReg(cursorSlot, Rcx);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneLabel);            // je done
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);     // node.obj
            EmitMovRegFromMem(Rdx, objSlot);
            EmitRegReg(0x39, Rcx, Rdx);
            string unlinkLabel = NewLocalLabel("net-unlink-hit");
            string setPrevLabel = NewLocalLabel("net-unlink-setprev");
            EmitJccLocal(0x4, unlinkLabel);          // je unlink
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovMemFromReg(prevSlot, Rax);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 24);
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitJmp(loopLabel);
            MarkLocalLabel(unlinkLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 24);     // next
            EmitMovRegFromMem(Rax, prevSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, setPrevLabel);         // jne setPrev
            EmitLeaString(Rax, 0);
            EmitMovMemDispFromReg(176, Rax, Rcx);    // head = next
            EmitJmp(doneLabel);
            MarkLocalLabel(setPrevLabel);
            EmitMovRegFromMem(Rax, prevSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);     // prev.next = next
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Park a net socket error {name,message,code} and mark
        /// error-pending (_state=9); the driver delivers _errorCb.</summary>
        private void EmitNetSetError(int sockObjSlot, string code, string message)
        {
            EmitFsErrorObject(code, message);
            EmitFsDynStore(sockObjSlot, "_errObj", SlotOffset("$fsErr"));
            EmitMovRegImm64(Rax, 9);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(sockObjSlot, "_state", SlotOffset("$fsSize"));
        }

        /// <summary>net.createServer([connectionListener]): server dyn
        /// object (NetServerMagic) with _connCb/_sock/_port/_listenCb.</summary>
        private void EmitNetCreateServer(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            string op = OperationName(instruction);
            int serverSlot = ArrObjSlot;
            int zeroSlot = SlotOffset("$fsSize");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            EmitAllocRaw(0, NetServerMagic, 32);
            EmitMovMemFromReg(serverSlot, Rax);
            EmitFsDynStore(serverSlot, "_connCb", SlotOffset("$concatL"));
            EmitXor32(Rax);
            EmitMovMemFromReg(zeroSlot, Rax);
            EmitFsDynStore(serverSlot, "_sock", zeroSlot);
            EmitFsDynStore(serverSlot, "_port", zeroSlot);
            EmitFsDynStore(serverSlot, "_listenCb", zeroSlot);
            EmitMovRegFromMem(Rax, serverSlot);
            EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
        }

        /// <summary>net.connect(port[, host][, cb]) / net.createConnection:
        /// synchronous resolve+connect via socket primitives; the socket
        /// is returned in connect-pending state (5) — failures park at
        /// state 9 with an Error for the driver to deliver via _errorCb.</summary>
        private void EmitNetConnect(IrInstruction instruction)
        {
            if (instruction.Result is null) throw Unsupported(instruction);
            string op = OperationName(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int sockObjSlot = ArrObjSlot;
            int sockSlot = SlotOffset("$fsHandle");
            int portSlot = SlotOffset("$fsSize");
            int hostSlot = SlotOffset("$concatL");
            int cbSlot = SlotOffset("$concatR");
            int hostCApiSlot = SlotOffset("$arrRes");
            int portBufSlot = SlotOffset("$pathSegLen");
            int portCApiSlot = SlotOffset("$strRepl");
            int resCellSlot = SlotOffset("$fsErr");
            int resPtrSlot = SlotOffset("$pathDst");
            int sockaddrSlot = SlotOffset("$strArg");
            string gaddrErr = NewLocalLabel("net-connect-gaddrerr");
            string connErr = NewLocalLabel("net-connect-connerr");
            string sockErr = NewLocalLabel("net-connect-sockerr");
            string doneLabel = NewLocalLabel("net-connect-done");

            // Classify args at runtime: string -> host, heap -> callback, else port.
            EmitMovRegImm64(Rax, 80);
            EmitMovMemFromReg(portSlot, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(hostSlot, Rax);
            EmitMovMemFromReg(cbSlot, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(sockSlot, Rax);
            for (int ai = 0; ai < instruction.Arguments.Count; ai++)
            {
                IrOperand arg = instruction.Arguments[ai].Operand;
                string notStr = NewLocalLabel("net-connect-notstr");
                string isPort = NewLocalLabel("net-connect-isport");
                string nextArg = NewLocalLabel("net-connect-nextarg");
                LoadIntOperand(arg, Rax, op);
                EmitMovMemFromReg(SlotOffset("$arrAcc"), Rax);
                EmitJumpIfNotStringShaped(notStr);
                EmitMovMemFromReg(hostSlot, Rax);
                EmitJmp(nextArg);
                MarkLocalLabel(notStr);
                EmitMovRegFromMem(Rax, SlotOffset("$arrAcc"));
                EmitJumpIfNotHeapShaped(isPort);
                EmitMovMemFromReg(cbSlot, Rax);
                EmitJmp(nextArg);
                MarkLocalLabel(isPort);
                EmitMovMemFromReg(portSlot, Rax);
                MarkLocalLabel(nextArg);
            }
            // Default host "localhost" when none supplied.
            EmitMovRegFromMem(Rax, hostSlot);
            EmitRegReg(0x85, Rax, Rax);
            string hostOk = NewLocalLabel("net-connect-hostok");
            EmitJccLocal(0x5, hostOk);
            EmitLeaString(Rax, internStringBlob("localhost"));
            EmitMovMemFromReg(hostSlot, Rax);
            MarkLocalLabel(hostOk);
            // Port + host C strings.
            EmitSocketPortCString(portSlot, portBufSlot, portCApiSlot);
            EmitWideCharToScratch(hostSlot);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovMemFromReg(hostCApiSlot, Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitXor32(Rdx);
            Emit(0x88, 0x14, 0x08);                    // mov [rax+rcx], dl (NUL)
            // resCell (8 bytes) for getaddrinfo out-param.
            EmitMovRegImm64(Rdx, 8);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(resCellSlot, Rax);
            EmitSocketStartup();
            EmitSocketResolve(hostCApiSlot, portCApiSlot, resCellSlot, resPtrSlot, sockaddrSlot, gaddrErr);
            EmitSocketCreate(sockSlot, sockErr);
            EmitSocketConnect(sockSlot, sockaddrSlot, connErr);
            // freeaddrinfo(res)
            EmitMovRegFromMem(Rcx, resPtrSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("freeaddrinfo");
            Emit(0x48, 0x83, 0xC4, 0x20);
            // Socket object, connect-pending (5), linked for the driver.
            EmitMovRegImm64(Rax, 5);
            EmitMovMemFromReg(portSlot, Rax);         // state park (port C string done)
            EmitNetNewSocket(resultSlot, sockSlot, portSlot, sockObjSlot);
            EmitFsDynStore(sockObjSlot, "_connectCb", cbSlot);
            EmitNetLinkSocket(sockObjSlot, sockSlot);
            EmitJmp(doneLabel);
            MarkLocalLabel(gaddrErr);
            EmitXor32(Rax);
            EmitMovMemFromReg(sockSlot, Rax);
            EmitMovRegImm64(Rax, 9);
            EmitMovMemFromReg(portSlot, Rax);
            EmitNetNewSocket(resultSlot, sockSlot, portSlot, sockObjSlot);
            EmitFsDynStore(sockObjSlot, "_connectCb", cbSlot);
            EmitNetSetError(sockObjSlot, "ENOTFOUND", "getaddrinfo ENOTFOUND");
            EmitNetLinkSocket(sockObjSlot, sockSlot);
            EmitJmp(doneLabel);
            MarkLocalLabel(sockErr);
            EmitXor32(Rax);
            EmitMovMemFromReg(sockSlot, Rax);
            EmitMovRegImm64(Rax, 9);
            EmitMovMemFromReg(portSlot, Rax);
            EmitNetNewSocket(resultSlot, sockSlot, portSlot, sockObjSlot);
            EmitFsDynStore(sockObjSlot, "_connectCb", cbSlot);
            EmitNetSetError(sockObjSlot, "ECONNREFUSED", "socket failed");
            EmitNetLinkSocket(sockObjSlot, sockSlot);
            EmitJmp(doneLabel);
            MarkLocalLabel(connErr);
            EmitSocketCloseGuarded(sockSlot);
            EmitXor32(Rax);
            EmitMovMemFromReg(sockSlot, Rax);
            EmitMovRegImm64(Rax, 9);
            EmitMovMemFromReg(portSlot, Rax);
            EmitNetNewSocket(resultSlot, sockSlot, portSlot, sockObjSlot);
            EmitFsDynStore(sockObjSlot, "_connectCb", cbSlot);
            EmitNetSetError(sockObjSlot, "ECONNREFUSED", "connect ECONNREFUSED");
            EmitNetLinkSocket(sockObjSlot, sockSlot);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Socket.write(data): Buffer raw or stringified UTF-8,
        /// sent immediately via the socket send-all loop. Returns true.</summary>
        private void EmitNetSocketWrite(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            int sockObjSlot = ArrObjSlot;
            int sockSlot = SlotOffset("$fsHandle");
            string notBuffer = NewLocalLabel("net-write-notbuf");
            string haveBytes = NewLocalLabel("net-write-havebytes");
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(sockObjSlot, Rax);
            EmitStreamLoadProp(sockObjSlot, "_sock", sockSlot);
            if (instruction.Arguments.Count == 0) return;
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            EmitJumpIfNotHeapShaped(notBuffer);
            EmitRegReg(0x89, Rcx, Rax);
            Emit(0x48, 0x83, 0xE1, 0x07);              // and rcx, 7
            EmitJccLocal(0x5, notBuffer);
            EmitMovRegFromMemDisp(Rcx, Rax, 8);
            EmitMovRegImm64(Rdx, BufferMagic);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, notBuffer);             // header8 != BufferMagic
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitMovRegFromMemDisp(Rcx, Rax, 0);       // byte length
            EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rcx);
            Emit(0x48, 0x83, 0xC0, 0x10);             // payload at +16
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitJmp(haveBytes);
            MarkLocalLabel(notBuffer);
            EmitConvertToString(IrOperand.Variable("$concatL"), SlotOffset("$concatR"), instruction);
            EmitWideCharToScratch(SlotOffset("$concatR")); // $pathSeg/$pathSegLen set
            MarkLocalLabel(haveBytes);
            EmitSocketSendAll(sockSlot, SlotOffset("$pathSeg"), SlotOffset("$pathSegLen"));
            if (instruction.Result is not null)
            {
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>Socket.end(): close the handle, unlink from the socket
        /// list, mark closed. Returns the socket.</summary>
        private void EmitNetSocketEnd(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            int sockObjSlot = ArrObjSlot;
            int sockSlot = SlotOffset("$fsHandle");
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(sockObjSlot, Rax);
            EmitStreamLoadProp(sockObjSlot, "_sock", sockSlot);
            EmitSocketCloseGuarded(sockSlot);
            EmitNetUnlinkSocket(sockObjSlot);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(sockObjSlot, "_sock", SlotOffset("$fsSize"));
            EmitMovRegImm64(Rax, 2);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(sockObjSlot, "_state", SlotOffset("$fsSize"));
            if (instruction.Result is not null)
            {
                EmitMovRegFromMem(Rax, sockObjSlot);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>Socket.on(event, cb): 'data'/'end'/'error'/'connect'/
        /// 'close' stored by runtime first/second-char dispatch. Returns socket.</summary>
        private void EmitNetSocketOn(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            int sockObjSlot = ArrObjSlot;
            string dataLabel = NewLocalLabel("net-on-data");
            string endLabel = NewLocalLabel("net-on-end");
            string errorLabel = NewLocalLabel("net-on-error");
            string connectLabel = NewLocalLabel("net-on-connect");
            string closeLabel = NewLocalLabel("net-on-close");
            string doneLabel = NewLocalLabel("net-on-done");
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(sockObjSlot, Rax);
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitMovzxRegFromMemDisp(Rax, Rax, 16);   // first char
            EmitCmpRegImm8ForHttp(Rax, 'd');
            EmitJccLocal(0x4, dataLabel);            // je data
            EmitCmpRegImm8ForHttp(Rax, 'e');
            string notE = NewLocalLabel("net-on-note");
            EmitJccLocal(0x5, notE);                 // jne notE
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitMovzxRegFromMemDisp(Rax, Rax, 18);   // second char
            EmitCmpRegImm8ForHttp(Rax, 'n');
            EmitJccLocal(0x4, endLabel);             // je end
            EmitCmpRegImm8ForHttp(Rax, 'r');
            EmitJccLocal(0x5, doneLabel);            // jne done
            EmitJmp(errorLabel);
            MarkLocalLabel(notE);
            EmitCmpRegImm8ForHttp(Rax, 'c');
            EmitJccLocal(0x5, doneLabel);            // jne done (unknown)
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitMovzxRegFromMemDisp(Rax, Rax, 18);   // second char
            EmitCmpRegImm8ForHttp(Rax, 'o');
            EmitJccLocal(0x4, connectLabel);         // je connect
            EmitCmpRegImm8ForHttp(Rax, 'l');
            EmitJccLocal(0x5, doneLabel);            // jne done
            EmitJmp(closeLabel);
            MarkLocalLabel(dataLabel);
            EmitFsDynStore(sockObjSlot, "_dataCb", SlotOffset("$fsSize"));
            EmitJmp(doneLabel);
            MarkLocalLabel(endLabel);
            EmitFsDynStore(sockObjSlot, "_endCb", SlotOffset("$fsSize"));
            EmitJmp(doneLabel);
            MarkLocalLabel(errorLabel);
            EmitFsDynStore(sockObjSlot, "_errorCb", SlotOffset("$fsSize"));
            EmitJmp(doneLabel);
            MarkLocalLabel(connectLabel);
            EmitFsDynStore(sockObjSlot, "_connectCb", SlotOffset("$fsSize"));
            EmitJmp(doneLabel);
            MarkLocalLabel(closeLabel);
            EmitFsDynStore(sockObjSlot, "_closeCb", SlotOffset("$fsSize"));
            MarkLocalLabel(doneLabel);
            if (instruction.Result is not null)
            {
                EmitMovRegFromMem(Rax, sockObjSlot);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>http.createServer(handler): server dyn object (magic
        /// header) with _handler/_sock/_port/_listenCb dynamic props.</summary>
        private void EmitHttpListen(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            int serverSlot = ArrObjSlot;
            int sockSlot = SlotOffset("$fsHandle");
            int hostSlot = SlotOffset("$pathSeg");
            int cbSlot = SlotOffset("$pathDst");
            string errLabel = NewLocalLabel("http-listen-error");
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(serverSlot, Rax);

            // Classify extra args at runtime: string-shaped => host,
            // heap-shaped => callback, small int => backlog (ignored).
            EmitXor32(Rax);
            EmitMovMemFromReg(hostSlot, Rax);
            EmitMovMemFromReg(cbSlot, Rax);
            for (int ai = 1; ai < instruction.Arguments.Count; ai++)
            {
                IrOperand arg = instruction.Arguments[ai].Operand;
                string isCbLabel = NewLocalLabel("http-listen-cb");
                string nextLabel = NewLocalLabel("http-listen-next");
                LoadIntOperand(arg, Rax, op);
                EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
                EmitJumpIfNotStringShaped(isCbLabel);
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitMovMemFromReg(hostSlot, Rax);
                EmitJmp(nextLabel);
                MarkLocalLabel(isCbLabel);
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitJumpIfNotHeapShaped(nextLabel);
                EmitMovMemFromReg(cbSlot, Rax);
                MarkLocalLabel(nextLabel);
            }

            EmitSocketStartup();
            EmitSocketCreate(sockSlot, errLabel);
            EmitSocketSetReuseAddr(sockSlot);
            int bufSlot = SlotOffset("$pathBase");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);   // port park for sockaddr build
            EmitSocketBuildSockAddrIn(bufSlot, SlotOffset("$fsSize"), hostSlot);
            EmitSocketBindListen(sockSlot, bufSlot, errLabel);

            // _sock + _port (getsockname when port arg is 0).
            EmitFsDynStore(serverSlot, "_sock", sockSlot);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitRegReg(0x85, Rax, Rax);
            string portKnownLabel = NewLocalLabel("http-listen-portknown");
            EmitJccLocal(0x5, portKnownLabel);         // jne portKnown
            // getsockname(sock, buf, &len): len at [rsp+40] within a 72-byte frame.
            // Load register args BEFORE subbing (slot offsets are frame-relative).
            EmitMovRegFromMem(Rcx, sockSlot);
            EmitMovRegFromMem(Rdx, bufSlot);
            EmitSubRsp(72);
            EmitMovRegImm64(Rax, 16);
            EmitMovMemFromReg(40, Rax);                // len = 16
            EmitLeaRegRspDisp(R8, 40);
            EmitBinderCall("getsockname");
            EmitAddRsp(72);
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovzxRegFromMemDisp(Rax, Rax, 2);      // port BE word
            Emit(0x66, 0xC1, 0xC0, 0x08);              // rol ax, 8
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            MarkLocalLabel(portKnownLabel);
            EmitFsDynStore(serverSlot, "_port", SlotOffset("$fsSize"));
            EmitFsDynStore(serverSlot, "_listenCb", cbSlot);

            // Link listen node {server@16, next@24} at blob+160.
            EmitAllocRaw(0, 0, 32);
            EmitMovMemFromReg(SlotOffset("$arrTmp2"), Rax);
            EmitMovRegFromMem(Rax, serverSlot);
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$arrTmp2"));
            EmitMovRegFromMem(Rcx, SlotOffset("$concatL"));
            EmitMovMemDispFromReg(16, Rax, Rcx);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 160);      // old head
            EmitMovRegFromMem(Rax, SlotOffset("$arrTmp2"));
            EmitMovMemDispFromReg(24, Rax, Rcx);       // node.next = old head
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, SlotOffset("$arrTmp2"));
            EmitMovMemDispFromReg(160, Rax, Rcx);      // head = node

            // Invoke listen callback (if any) with this = server.
            EmitMovRegFromMem(Rax, cbSlot);
            EmitRegReg(0x85, Rax, Rax);
            string skipCbLabel = NewLocalLabel("http-listen-nocb");
            EmitJccLocal(0x4, skipCbLabel);            // je skipCb
            EmitInvokeHttpHandler(cbSlot, serverSlot, -1, -1);
            MarkLocalLabel(skipCbLabel);

            if (instruction.Result is not null)
            {
                EmitMovRegFromMem(Rax, serverSlot);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
            string doneLabel = NewLocalLabel("http-listen-done");
            EmitJmp(doneLabel);
            MarkLocalLabel(errLabel);
            EmitFsErrorObject("EADDRINUSE", "listen EADDRINUSE: address already in use");
            EmitFsThrowError();
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Invoke a stored http handler/callback value (closure or
        /// legacy code pointer) with (this, arg0, arg1) placement by
        /// $this-expectation identity dispatch (TR-054). Slots hold values;
        /// -1 selects a zero argument.</summary>
        private void EmitInvokeHttpHandler(int handlerSlot, int thisSlot, int arg0Slot, int arg1Slot)
        {
            int envOff = _slotOffsets.GetValueOrDefault("$envSelf", -1);
            string legacyLabel = NewLocalLabel("http-invoke-legacy");
            string storeLabel = NewLocalLabel("http-invoke-store");
            string trapLabel = NewLocalLabel("http-invoke-trap");
            string shiftedLabel = NewLocalLabel("http-invoke-shifted");
            string doneLabel = NewLocalLabel("http-invoke-done");
            EmitMovRegFromMem(Rax, handlerSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, trapLabel);            // je trap (null handler)
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovRegImm64(Rdx, 2);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, legacyLabel);          // jne legacy
            EmitMovRegFromMemDisp(Rcx, Rax, 8);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, legacyLabel);          // jne legacy
            EmitMovRegFromMemDisp(R10, Rax, 24);     // closure env
            EmitMovRegFromMemDisp(Rax, Rax, 16);     // closure code
            EmitJmp(storeLabel);
            MarkLocalLabel(legacyLabel);
            if (envOff >= 0) EmitMovRegFromMem(R10, envOff);
            MarkLocalLabel(storeLabel);
            EmitMovMemFromReg(ArrTmpSlot, Rax);      // park code pointer
            EmitJumpIfCallableExpectsThis(shiftedLabel);
            // plain: rcx=arg0, rdx=arg1
            if (arg0Slot >= 0) EmitMovRegFromMem(Rcx, arg0Slot); else EmitXor32(Rcx);
            if (arg1Slot >= 0) EmitMovRegFromMem(Rdx, arg1Slot); else EmitXor32(Rdx);
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            Emit(0xFF, 0xD0);                        // call rax
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitJmp(doneLabel);
            MarkLocalLabel(shiftedLabel);
            // $this-first: rcx=this, rdx=arg0, r8=arg1
            EmitMovRegFromMem(Rcx, thisSlot);
            if (arg0Slot >= 0) EmitMovRegFromMem(Rdx, arg0Slot); else EmitXor32(Rdx);
            if (arg1Slot >= 0) EmitMovRegFromMem(R8, arg1Slot); else EmitXor32(R8);
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            Emit(0xFF, 0xD0);                        // call rax
            Emit(0x48, 0x83, 0xC4, 0x20);
            MarkLocalLabel(doneLabel);
            string afterTrapLabel = NewLocalLabel("http-invoke-aftertrap");
            EmitJmp(afterTrapLabel);
            MarkLocalLabel(trapLabel);
            Emit(0x0F, 0x0B);                        // ud2: null http handler
            MarkLocalLabel(afterTrapLabel);
        }

        /// <summary>server.close([callback]): unlink the listen node,
        /// close the socket, invoke the optional callback. Returns server.</summary>
        private void EmitHttpClose(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            int serverSlot = ArrObjSlot;
            int prevSlot = SlotOffset("$pathBase");
            int cursorSlot = SlotOffset("$pathDst");
            string loopLabel = NewLocalLabel("http-close-loop");
            string doneLabel = NewLocalLabel("http-close-done");
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(serverSlot, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(prevSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 160);
            EmitMovMemFromReg(cursorSlot, Rcx);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneLabel);            // je done (list exhausted)
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);     // node.server
            EmitMovRegFromMem(Rdx, serverSlot);
            EmitRegReg(0x39, Rcx, Rdx);
            string unlinkLabel = NewLocalLabel("http-close-unlink");
            EmitJccLocal(0x4, unlinkLabel);          // je unlink
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovMemFromReg(prevSlot, Rax);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 24);     // next
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitJmp(loopLabel);
            MarkLocalLabel(unlinkLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 24);     // next
            EmitMovRegFromMem(Rax, prevSlot);
            EmitRegReg(0x85, Rax, Rax);
            string setPrevLabel = NewLocalLabel("http-close-setprev");
            EmitJccLocal(0x5, setPrevLabel);         // jne setPrev
            EmitLeaString(Rax, 0);
            EmitMovMemDispFromReg(160, Rax, Rcx);    // head = next
            EmitJmp(doneLabel);
            MarkLocalLabel(setPrevLabel);
            EmitMovRegFromMem(Rax, prevSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);     // prev.next = next
            MarkLocalLabel(doneLabel);
            // closesocket(_sock) when open
            EmitStreamLoadProp(serverSlot, "_sock", SlotOffset("$fsHandle"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsHandle"));
            EmitRegReg(0x85, Rax, Rax);
            string skipCloseLabel = NewLocalLabel("http-close-skip");
            EmitJccLocal(0x4, skipCloseLabel);       // je skipClose (0 = already closed)
            EmitMovRegFromMem(Rcx, SlotOffset("$fsHandle"));
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("closesocket");
            Emit(0x48, 0x83, 0xC4, 0x20);
            MarkLocalLabel(skipCloseLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(serverSlot, "_sock", SlotOffset("$fsSize"));
            // optional callback(argument) with this = server
            if (instruction.Arguments.Count > 0)
            {
                LoadIntOperand(instruction.Arguments[0].Operand, Rax, op);
                EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
                EmitInvokeHttpHandler(SlotOffset("$concatL"), serverSlot, -1, -1);
            }
            if (instruction.Result is not null)
            {
                EmitMovRegFromMem(Rax, serverSlot);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>server.address(): {address, family, port} from
        /// getsockname, or null when not listening.</summary>
        private void EmitHttpAddress(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            int serverSlot = ArrObjSlot;
            int bufSlot = SlotOffset("$pathBase");
            string nullLabel = NewLocalLabel("http-address-null");
            string doneLabel = NewLocalLabel("http-address-done");
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(serverSlot, Rax);
            EmitStreamLoadProp(serverSlot, "_sock", SlotOffset("$fsHandle"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsHandle"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, nullLabel);            // je null (not listening)
            // buf = VirtualAllocRaw(64)
            EmitMovRegImm64(Rdx, 64);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(bufSlot, Rax);
            // getsockname(sock, buf, &len16) with len at [rsp+40] in a 72-byte frame.
            // Load register args BEFORE subbing (slot offsets are frame-relative).
            EmitMovRegFromMem(Rcx, SlotOffset("$fsHandle"));
            EmitMovRegFromMem(Rdx, bufSlot);
            EmitSubRsp(72);
            EmitMovRegImm64(Rax, 16);
            EmitMovMemFromReg(40, Rax);
            EmitLeaRegRspDisp(R8, 40);
            EmitBinderCall("getsockname");
            EmitAddRsp(72);
            Emit(0x83, 0xF8, 0xFF);                    // cmp eax, -1
            string failLabel = NewLocalLabel("http-address-fail");
            EmitJccLocal(0x4, failLabel);              // je fail (null)
            // result object
            EmitAllocRaw(0, 0, 32);
            EmitMovMemFromReg(ArrResSlot, Rax);
            // port = swapped word at buf+2
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovzxRegFromMemDisp(Rax, Rax, 2);
            Emit(0x66, 0xC1, 0xC0, 0x08);              // rol ax, 8
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(ArrResSlot, "port", SlotOffset("$fsSize"));
            // family = "IPv4"
            EmitLeaString(Rax, internStringBlob("IPv4"));
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(ArrResSlot, "family", SlotOffset("$fsSize"));
            // address = inet_ntop(AF_INET, buf+4, stackbuf, 16) -> C string -> wide convert
            // Load the sockaddr ptr BEFORE subbing (frame-relative slots).
            EmitMovRegFromMem(Rdx, bufSlot);
            Emit(0x48, 0x83, 0xC2, 0x04);              // rdx = buf+4 (addr bytes)
            EmitSubRsp(96);
            EmitMovRegImm64(Rcx, 2);                   // AF_INET
            EmitLeaRegRspDisp(R8, 32);
            EmitMovRegImm64(R9, 16);
            EmitBinderCall("inet_ntop");
            EmitLeaRegRspDisp(Rax, 32);
            EmitAddRsp(96);
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitConvertUtf8SlotToWide();
            EmitConvertWideToRuntimeString();
            EmitMovRegFromMem(Rax, SlotOffset("$argvStr"));
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(ArrResSlot, "address", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, ArrResSlot);
            if (instruction.Result is not null)
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(failLabel);
            MarkLocalLabel(nullLabel);
            EmitXor32(Rax);
            if (instruction.Result is not null)
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Send all bytes (looping over partial sends); sock in
        /// sockSlot, buffer ptr in bufSlot, length in lenSlot.</summary>
        private void EmitSocketSendAll(int sockSlot, int bufSlot, int lenSlot)
        {
            string loopLabel = NewLocalLabel("http-send-loop");
            string doneLabel = NewLocalLabel("http-send-done");
            int cursorSlot = SlotOffset("$pathSeg");
            int remainSlot = SlotOffset("$pathTotal");
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitMovRegFromMem(Rax, lenSlot);
            EmitMovMemFromReg(remainSlot, Rax);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, remainSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xE, doneLabel);            // jle done
            EmitMovRegFromMem(Rcx, sockSlot);
            EmitMovRegFromMem(Rdx, cursorSlot);
            EmitMovRegFromMem(R8, remainSlot);
            EmitXor32(R9);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("send");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitRegReg(0x85, Rax, Rax);
            string advLabel = NewLocalLabel("http-send-adv");
            EmitJccLocal(0x5, advLabel);             // jne adv (sent > 0)
            EmitJmp(doneLabel);                      // <= 0: stop (error/closed)
            MarkLocalLabel(advLabel);
            EmitMovRegFromMem(Rcx, cursorSlot);
            EmitRegReg(0x01, Rcx, Rax);              // cursor += sent (rcx currently holds ?? corrected below)
            EmitMovMemFromReg(cursorSlot, Rcx);
            EmitMovRegFromMem(Rcx, remainSlot);
            EmitRegReg(0x29, Rcx, Rax);              // remain -= sent
            EmitMovMemFromReg(remainSlot, Rcx);
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Append an ASCII literal to the buffer at $pathBase
        /// (cursor slot value advanced per byte).</summary>
        private void EmitAppendAscii(string literal)
        {
            int cursorSlot = SlotOffset("$pathBase");
            foreach (char ch in literal)
            {
                EmitMovRegFromMem(Rax, cursorSlot);
                Emit(0xC6, 0x00, (byte)ch);          // mov byte [rax], imm8
                EmitIncSlot("$pathBase");
            }
        }

        /// <summary>Convert the runtime string in strSlot to UTF-8 into a
        /// fresh scratch buffer ($pathSeg = ptr, $pathSegLen = byte count).</summary>
        private void EmitWideCharToScratch(int strSlot)
        {
            int scratchSlot = SlotOffset("$pathSeg");
            EmitMovRegImm64(Rdx, 8192);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(scratchSlot, Rax);
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, strSlot);
            Emit(0x49, 0x83, 0xC0, 0x10);            // add r8, 16
            EmitMovRegFromMem(R9, strSlot);
            EmitMovRegFromMemDisp(R9, R9, 0);        // char count
            EmitMovRegFromMem(Rax, scratchSlot);
            EmitSubRsp(80);
            EmitMovMemFromReg(32, Rax);
            EmitMovRegImm64(Rax, 4096);
            EmitMovMemFromReg(40, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(48, Rax);
            EmitMovMemFromReg(56, Rax);
            EmitBinderCall("WideCharToMultiByte");
            EmitAddRsp(80);
            EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
        }

        /// <summary>Send the runtime string in strSlot as UTF-8 bytes on the
        /// socket in sockSlot (via the WideChar scratch conversion).</summary>
        private void EmitAppendRuntimeString(int strSlot)
        {
            EmitWideCharToScratch(strSlot);
            int cursorSlot = SlotOffset("$pathBase");
            EmitMovRegFromMem(Rsi, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rdi, cursorSlot);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            Emit(0xFC);                              // cld
            Emit(0xF3, 0xA4);                        // rep movsb
            EmitMovMemFromReg(cursorSlot, Rdi);
        }

        /// <summary>res.writeHead(status[, reason][, headers]): stores
        /// statusCode (dyn mirror), optional reason, and merges a headers
        /// object argument into the response header store.</summary>
        /// <summary>Deliver parked net socket transitions: _state=5 fires
        /// _connectCb and opens (_state=1); _state=9 fires _errorCb(_errObj)
        /// then closes/unlinks. Runs at the head of every socket step.</summary>
        private void EmitNetDeliverPending()
        {
            int nodePark = ArrTmp2Slot;
            int nextPark = SlotOffset("$arrElem");
            int objPark = SlotOffset("$strArg");
            int handlerSlot = SlotOffset("$concatL");
            int errSlot = SlotOffset("$fsSize");
            string loop = NewLocalLabel("net-pend-loop");
            string doneAll = NewLocalLabel("net-pend-done");
            string advanceCursor = NewLocalLabel("net-pend-next");
            string doErr = NewLocalLabel("net-pend-err");
            string doConnect = NewLocalLabel("net-pend-conn");
            string noHandler = NewLocalLabel("net-pend-nohandler");
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 176);
            EmitMovMemFromReg(nodePark, Rcx);
            MarkLocalLabel(loop);
            EmitMovRegFromMem(Rax, nodePark);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneAll);              // je doneAll
            EmitMovRegFromMem(Rax, nodePark);
            EmitMovRegFromMemDisp(Rax, Rax, 24);     // next
            EmitMovMemFromReg(nextPark, Rax);
            EmitMovRegFromMem(Rax, nodePark);
            EmitMovRegFromMemDisp(Rax, Rax, 16);     // obj
            EmitMovMemFromReg(objPark, Rax);
            EmitStreamLoadProp(objPark, "_state", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            Emit(0x48, 0x83, 0xE8, 0x09);            // sub rax, 9
            EmitJccLocal(0x4, doErr);                // je doErr (state 9)
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            Emit(0x48, 0x83, 0xE8, 0x05);            // sub rax, 5
            EmitJccLocal(0x4, doConnect);            // je doConnect (state 5)
            EmitJmp(advanceCursor);
            MarkLocalLabel(doConnect);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(objPark, "_state", SlotOffset("$fsSize"));
            EmitStreamLoadProp(objPark, "_connectCb", handlerSlot);
            EmitMovRegFromMem(Rax, handlerSlot);
            EmitRegReg(0x85, Rax, Rax);
            string noConnect = NewLocalLabel("net-pend-noconnect");
            EmitJccLocal(0x4, noConnect);
            EmitInvokeHttpHandler(handlerSlot, objPark, -1, -1);
            MarkLocalLabel(noConnect);
            EmitJmp(advanceCursor);
            MarkLocalLabel(doErr);
            EmitStreamLoadProp(objPark, "_errObj", errSlot);
            EmitStreamLoadProp(objPark, "_errorCb", handlerSlot);
            EmitMovRegFromMem(Rax, handlerSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, noHandler);
            EmitInvokeHttpHandler(handlerSlot, objPark, errSlot, -1);
            MarkLocalLabel(noHandler);
            EmitMovRegFromMem(Rax, nodePark);
            EmitMovRegFromMemDisp(Rax, Rax, 32);     // sock handle (node field)
            EmitMovMemFromReg(SlotOffset("$fsHandle"), Rax);
            EmitSocketCloseGuarded(SlotOffset("$fsHandle"));
            EmitNetUnlinkSocket(objPark);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(objPark, "_sock", SlotOffset("$fsSize"));
            EmitMovRegImm64(Rax, 2);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(objPark, "_state", SlotOffset("$fsSize"));
            MarkLocalLabel(advanceCursor);
            EmitMovRegFromMem(Rax, nextPark);
            EmitMovMemFromReg(nodePark, Rax);
            EmitJmp(loop);
            MarkLocalLabel(doneAll);
        }

        private void EmitCmpRegImm8ForHttp(int reg, int imm) =>
            Emit(0x48, 0x83, (byte)(0xF8 + (reg & 7)), (byte)imm);

        private void EmitSocketStep(string loopLabel, string doneLabel, string? childStepLabel = null, string? dgramStepLabel = null)
        {
            string noWorkLabel = NewLocalLabel("sock-step-nowork");
            string haveWorkLabel = NewLocalLabel("sock-step-havework");
            string builtLabel = NewLocalLabel("sock-step-built");
            string timeoutDoneLabel = NewLocalLabel("sock-step-tdone");
            string errorLabel = NewLocalLabel("sock-step-error");
            string readyLoopLabel = NewLocalLabel("sock-step-readyloop");
            string matchLoopLabel = NewLocalLabel("sock-step-matchloop");
            string nextFdLabel = NewLocalLabel("sock-step-nextfd");
            string acceptFoundLabel = NewLocalLabel("sock-step-accept");
            string socketWalkLabel = NewLocalLabel("sock-step-sockwalk");
            string tlsWalkLabel = NewLocalLabel("sock-step-tlswalk");
            string socketProcessLabel = NewLocalLabel("sock-step-sockproc");
            int fdSetSlot = SlotOffset("$pathBase");       // heap fd_set buffer (640B)
            int countSlot = SlotOffset("$pathTotal");
            int cursorSlot = SlotOffset("$pathDst");
            int fdCursorSlot = SlotOffset("$pathSeg");
            int remainSlot = SlotOffset("$fsSize");
            int matchCursorSlot = ArrTmp2Slot;
            int fdSlot = SlotOffset("$concatL");
            EmitNetDeliverPending();
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 160);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x5, haveWorkLabel);        // jne haveWork
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 176);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x5, haveWorkLabel);        // jne haveWork
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 168);    // tls socket list head
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, noWorkLabel);          // je noWork
            EmitJmp(haveWorkLabel);
            MarkLocalLabel(noWorkLabel);
            if (childStepLabel is not null)
            {
                // Children (TR-062) may still keep the loop alive.
                EmitLeaString(Rax, 0);
                EmitMovRegFromMemDisp(Rcx, Rax, 192); // child list head?
                EmitRegReg(0x85, Rcx, Rcx);
                EmitJccLocal(0x5, childStepLabel);    // jne childStep
            }
            if (dgramStepLabel is not null)
            {
                // Dgram sockets (TR-064) may still keep the loop alive.
                EmitLeaString(Rax, 0);
                EmitMovRegFromMemDisp(Rcx, Rax, 200); // dgram list head?
                EmitRegReg(0x85, Rcx, Rcx);
                EmitJccLocal(0x5, dgramStepLabel);    // jne dgramStep
            }
            EmitJmp(doneLabel);
            MarkLocalLabel(haveWorkLabel);
            // fd_set buffer in heap: count@+0 (dword), fds@+8 (64x8), timeval@+520.
            EmitMovRegImm64(Rdx, 640);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(fdSetSlot, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(countSlot, Rax);
            // Listen walk: servers' _sock handles.
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 160);
            EmitMovMemFromReg(cursorSlot, Rcx);
            string walkLoopLabel = NewLocalLabel("sock-step-walk");
            string walkNextLabel = NewLocalLabel("sock-step-walknext");
            MarkLocalLabel(walkLoopLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, socketWalkLabel);      // je socketWalk
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 16);     // server
            EmitMovMemFromReg(SlotOffset("$concatR"), Rax);
            EmitStreamLoadProp(SlotOffset("$concatR"), "_sock", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, walkNextLabel);        // je walkNext (closed server)
            EmitMovRegFromMem(Rax, countSlot);
            Emit(0x48, 0x83, 0xF8, 0x40);            // cmp rax, 64
            EmitJccLocal(0x3, builtLabel);           // jae built (fd_set full)
            EmitMovRegFromMem(Rax, fdSetSlot);
            Emit(0x48, 0x83, 0xC0, 0x08);
            EmitMovRegFromMem(Rcx, countSlot);
            Emit(0x48, 0xC1, 0xE1, 0x03);
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovRegFromMem(Rcx, SlotOffset("$fsSize"));
            Emit(0x48, 0x89, 0x08);                  // mov [rax], rcx
            EmitMovRegFromMem(Rax, countSlot);
            Emit(0x48, 0x83, 0xC0, 0x01);
            EmitMovMemFromReg(countSlot, Rax);
            MarkLocalLabel(walkNextLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 24);     // next node
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitJmp(walkLoopLabel);
            // Socket walk: open/pending sockets' handles (node+32).
            MarkLocalLabel(socketWalkLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 176);
            EmitMovMemFromReg(cursorSlot, Rcx);
            string swalkLoopLabel = NewLocalLabel("sock-step-swalk");
            string swalkNextLabel = NewLocalLabel("sock-step-swalknext");
            string swalkAdd = NewLocalLabel("sock-step-swalkadd");
            MarkLocalLabel(swalkLoopLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, tlsWalkLabel);         // je tlsWalk (net walk exhausted)
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 16);     // obj
            EmitMovMemFromReg(SlotOffset("$concatR"), Rax);
            EmitStreamLoadProp(SlotOffset("$concatR"), "_state", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            Emit(0x48, 0x83, 0xE8, 0x01);            // sub rax, 1
            EmitCmpRegImm8ForHttp(Rax, 4);
            EmitJccLocal(0x6, swalkAdd);             // jbe swalkAdd (state 1 or 5)
            EmitJmp(swalkNextLabel);
            MarkLocalLabel(swalkAdd);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 32);     // sock handle (node field)
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, swalkNextLabel);       // je next (no sock)
            EmitMovRegFromMem(Rax, countSlot);
            Emit(0x48, 0x83, 0xF8, 0x40);            // cmp rax, 64
            EmitJccLocal(0x3, builtLabel);           // jae built (fd_set full)
            EmitMovRegFromMem(Rax, fdSetSlot);
            Emit(0x48, 0x83, 0xC0, 0x08);
            EmitMovRegFromMem(Rcx, countSlot);
            Emit(0x48, 0xC1, 0xE1, 0x03);
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovRegFromMem(Rcx, SlotOffset("$fsSize"));
            Emit(0x48, 0x89, 0x08);                  // mov [rax], rcx
            EmitMovRegFromMem(Rax, countSlot);
            Emit(0x48, 0x83, 0xC0, 0x01);
            EmitMovMemFromReg(countSlot, Rax);
            MarkLocalLabel(swalkNextLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 24);     // next node
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitJmp(swalkLoopLabel);
            // TLS walk: server-side tls sockets (blob+168) with raw fds.
            MarkLocalLabel(tlsWalkLabel);
            if (!linuxMode && moduleUsesTls)
            {
                string twLoop = NewLocalLabel("sock-step-twloop");
                string twNext = NewLocalLabel("sock-step-twnext");
                EmitLeaString(Rax, 0);
                EmitMovRegFromMemDisp(Rcx, Rax, 168);
                EmitMovMemFromReg(cursorSlot, Rcx);
                MarkLocalLabel(twLoop);
                EmitMovRegFromMem(Rax, cursorSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, builtLabel);       // je built
                EmitMovRegFromMem(Rax, cursorSlot);
                EmitMovRegFromMemDisp(Rax, Rax, 16); // obj
                EmitMovMemFromReg(SlotOffset("$concatR"), Rax);
                EmitStreamLoadProp(SlotOffset("$concatR"), "_fd", SlotOffset("$fsSize"));
                EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, twNext);           // je next (client socket, no fd)
                EmitMovRegFromMem(Rax, countSlot);
                Emit(0x48, 0x83, 0xF8, 0x40);        // cmp rax, 64
                EmitJccLocal(0x3, builtLabel);       // jae built (fd_set full)
                EmitMovRegFromMem(Rax, fdSetSlot);
                Emit(0x48, 0x83, 0xC0, 0x08);
                EmitMovRegFromMem(Rcx, countSlot);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovRegFromMem(Rcx, SlotOffset("$fsSize"));
                Emit(0x48, 0x89, 0x08);              // mov [rax], rcx
                EmitMovRegFromMem(Rax, countSlot);
                Emit(0x48, 0x83, 0xC0, 0x01);
                EmitMovMemFromReg(countSlot, Rax);
                MarkLocalLabel(twNext);
                EmitMovRegFromMem(Rax, cursorSlot);
                EmitMovRegFromMemDisp(Rax, Rax, 24);
                EmitMovMemFromReg(cursorSlot, Rax);
                EmitJmp(twLoop);
            }
            MarkLocalLabel(builtLabel);
            // store count dword at fd_set+0 (buffer MEMORY, not the slot holding its ptr)
            EmitMovRegFromMem(Rax, countSlot);
            EmitMovRegFromMem(Rcx, fdSetSlot);
            EmitMovMemDispFromReg(0, Rcx, Rax);
            // timeout: timers pending -> timeval(wait) at buf+520, else NULL.
            string noTimeoutLabel = NewLocalLabel("sock-step-notimeout");
            string timeoutPtrLabel = NewLocalLabel("sock-step-timeoutptr");
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 112);    // timer head
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, noTimeoutLabel);       // je noTimeout
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetTickCount64");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovMemFromReg(SlotOffset("$concatR"), Rax); // now
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 112);
            EmitMovRegFromMemDisp(Rax, Rcx, 8);      // expiry
            EmitMovRegFromMem(Rcx, SlotOffset("$concatR"));
            EmitRegReg(0x29, Rax, Rcx);              // wait = expiry - now
            EmitCmpRegImm8ForHttp(Rax, 0);
            string waitClampLabel = NewLocalLabel("sock-step-waitpos");
            EmitJccLocal(0xD, waitClampLabel);       // jge waitClamp
            EmitXor32(Rax);
            MarkLocalLabel(waitClampLabel);
            EmitXor32(Rdx);
            EmitMovRegImm64(R8, 1000);
            Emit(0x49, 0xF7, 0xF0);                  // div r8 (rax=sec, rdx=rem)
            EmitMovRegFromMem(Rcx, fdSetSlot);
            Emit(0x48, 0x81, 0xC1, 0x08, 0x02, 0x00, 0x00); // rcx = buf+520
            EmitMovMemDispFromReg(0, Rcx, Rax);      // [buf+520] = sec
            EmitRegReg(0x89, Rax, Rdx);              // rax = rem
            Emit(0x48, 0x69, 0xC0, 0xE8, 0x03, 0x00, 0x00); // imul rax, rax, 1000
            EmitMovMemDispFromReg(8, Rcx, Rax);      // [buf+528] = usec
            string tvDoneLabel = NewLocalLabel("sock-step-tv");
            EmitJmp(tvDoneLabel);
            MarkLocalLabel(noTimeoutLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$concatR"), Rax); // timeoutPtr = NULL
            EmitJmp(timeoutPtrLabel);
            MarkLocalLabel(tvDoneLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, fdSetSlot);
            Emit(0x48, 0x81, 0xC1, 0x08, 0x02, 0x00, 0x00); // rcx = buf+520
            EmitRegReg(0x89, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$concatR"), Rax);
            MarkLocalLabel(timeoutPtrLabel);
            // TLS-only programs have no fds to wait on: select with an empty
            // fd_set and NULL timeout would block forever (tls pumping is
            // synchronous WinHTTP, driven below at socketProcessLabel).
            EmitMovRegFromMem(Rax, countSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, socketProcessLabel);   // je socketProcess (no fds)
            // select(0, fdset, NULL, NULL, timeoutPtr)
            EmitXor32(Rcx);
            EmitMovRegFromMem(Rdx, fdSetSlot);
            EmitXor32(R8);
            EmitXor32(R9);
            EmitMovRegFromMem(Rax, SlotOffset("$concatR")); // timeout ptr (BEFORE subbing)
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitMovMemFromReg(32, Rax);              // stack arg5 timeout
            EmitBinderCall("select");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, timeoutDoneLabel);     // je timeout (loop)
            EmitCmpRegImm8ForHttp(Rax, 0);
            EmitJccLocal(0xC, errorLabel);           // jl error
            // walk ready fds: cursor = fdset+8, remaining = count
            EmitMovRegFromMem(Rax, fdSetSlot);
            Emit(0x48, 0x83, 0xC0, 0x08);
            EmitMovMemFromReg(fdCursorSlot, Rax);
            EmitMovRegFromMem(Rax, countSlot);
            EmitMovMemFromReg(remainSlot, Rax);
            MarkLocalLabel(readyLoopLabel);
            EmitMovRegFromMem(Rax, remainSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, socketProcessLabel);   // je socketProcess (no listen match left)
            EmitMovRegFromMem(Rax, fdCursorSlot);
            EmitMovRegFromMemDisp(Rdx, Rax, 0);      // fd
            EmitMovMemFromReg(fdSlot, Rdx);
            // match listen nodes
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 160);
            EmitMovMemFromReg(matchCursorSlot, Rcx);
            MarkLocalLabel(matchLoopLabel);
            EmitMovRegFromMem(Rax, matchCursorSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, nextFdLabel);          // je nextFd (not a listen fd)
            EmitMovRegFromMem(Rax, matchCursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 16);     // server
            EmitMovMemFromReg(SlotOffset("$concatR"), Rax);
            EmitStreamLoadProp(SlotOffset("$concatR"), "_sock", SlotOffset("$arrAcc"));
            EmitMovRegFromMem(Rax, fdSlot);
            EmitMovRegFromMem(Rcx, ArrAccSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x4, acceptFoundLabel);     // je acceptFound
            EmitMovRegFromMem(Rax, matchCursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 24);
            EmitMovMemFromReg(matchCursorSlot, Rax);
            EmitJmp(matchLoopLabel);
            MarkLocalLabel(nextFdLabel);
            EmitMovRegFromMem(Rax, fdCursorSlot);
            Emit(0x48, 0x83, 0xC0, 0x08);            // cursor += 8
            EmitMovMemFromReg(fdCursorSlot, Rax);
            EmitMovRegFromMem(Rax, remainSlot);
            Emit(0x48, 0x83, 0xE8, 0x01);            // remaining--
            EmitMovMemFromReg(remainSlot, Rax);
            EmitJmp(readyLoopLabel);
            MarkLocalLabel(acceptFoundLabel);
            // accept(fd, NULL, NULL)
            EmitMovRegFromMem(Rcx, fdSlot);
            EmitXor32(Rdx);
            EmitXor32(R8);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("accept");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovMemFromReg(SlotOffset("$fsHandle"), Rax);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, timeoutDoneLabel);     // je timeoutDone (spurious)
            EmitCmpRegImm8ForHttp(Rax, 0);
            EmitJccLocal(0xC, timeoutDoneLabel);     // jl timeoutDone
            // server = [matchNode+16] is in $concatR already (from match loop).
            if (!linuxMode && moduleUsesTls)
            {
                // TlsServer receivers: Schannel accept instead of net socket.
                string netPath = NewLocalLabel("sock-accept-netpath");
                EmitMovRegFromMem(Rax, SlotOffset("$concatR"));
                EmitMovRegFromMemDisp(Rcx, Rax, 8);
                EmitMovRegImm64(Rdx, TlsServerMagic);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, netPath);            // jne net path
                EmitTlsAcceptSocket(SlotOffset("$concatR"), SlotOffset("$fsHandle"), SlotOffset("$strArg"));
                EmitJmp(socketProcessLabel);
                MarkLocalLabel(netPath);
            }
            {
                int sockObjSlot = SlotOffset("$strArg");
                int serverSlot2 = SlotOffset("$concatR");
                int stateSlot2 = SlotOffset("$fsSize");
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(stateSlot2, Rax);
                EmitNetNewSocket(sockObjSlot, SlotOffset("$fsHandle"), stateSlot2, sockObjSlot);
                EmitNetLinkSocket(sockObjSlot, SlotOffset("$fsHandle"));
                EmitStreamLoadProp(serverSlot2, "_connCb", SlotOffset("$concatL"));
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitRegReg(0x85, Rax, Rax);
                string skipConn = NewLocalLabel("sock-accept-noconncb");
                EmitJccLocal(0x4, skipConn);
                EmitInvokeHttpHandler(SlotOffset("$concatL"), serverSlot2, sockObjSlot, -1);
                MarkLocalLabel(skipConn);
            }
            MarkLocalLabel(socketProcessLabel);
            // EmitNetProcessSockets ends in an unconditional jump back to
            // the drain loop, so the tls pump must run before it. The pump
            // is emitted only for tls-using Windows builds (its WinHTTP
            // binder calls must not leak Linux thunks or PE imports).
            if (!linuxMode && moduleUsesTls) EmitTlsProcessSockets();
            EmitNetProcessSockets(fdSetSlot, loopLabel);
            MarkLocalLabel(timeoutDoneLabel);
            EmitJmp(loopLabel);
            MarkLocalLabel(errorLabel);
            EmitMovRegImm64(Rcx, 1);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("Sleep");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitJmp(loopLabel);
        }

        /// <summary>EmitNetDeliverPending error-invoke tail is inlined above
        /// via the isConnect split; this helper pumps ready sockets:
        /// recv once per ready socket, fire data/end, park errors.</summary>
        private void EmitNetProcessSockets(int fdSetSlot, string loopLabel)
        {
            int fdSetPark = SlotOffset("$arrRes");
            int nodePark = ArrTmp2Slot;
            int nextPark = SlotOffset("$arrElem");
            int objPark = SlotOffset("$strArg");
            int sockSlot = SlotOffset("$fsHandle");
            int bufSlot = SlotOffset("$concatR");
            string loop = NewLocalLabel("net-proc-loop");
            string doneAll = NewLocalLabel("net-proc-done");
            string trySock = NewLocalLabel("net-proc-trysock");
            string doRecv = NewLocalLabel("net-proc-dorecv");
            string advanceCursor = NewLocalLabel("net-proc-next");
            string scanLoop = NewLocalLabel("net-proc-fdscan");
            string notFound = NewLocalLabel("net-proc-fdnotfound");
            string recvData = NewLocalLabel("net-proc-data");
            string recvEof = NewLocalLabel("net-proc-eof");
            string recvErr = NewLocalLabel("net-proc-err");
            string afterRecv = NewLocalLabel("net-proc-afterrecv");
            EmitMovRegFromMem(Rax, fdSetSlot);
            EmitMovMemFromReg(fdSetPark, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 176);
            EmitMovMemFromReg(nodePark, Rcx);
            MarkLocalLabel(loop);
            EmitMovRegFromMem(Rax, nodePark);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneAll);              // je doneAll
            EmitMovRegFromMem(Rax, nodePark);
            EmitMovRegFromMemDisp(Rax, Rax, 24);     // next
            EmitMovMemFromReg(nextPark, Rax);
            EmitMovRegFromMem(Rax, nodePark);
            EmitMovRegFromMemDisp(Rax, Rax, 16);     // obj
            EmitMovMemFromReg(objPark, Rax);
            EmitStreamLoadProp(objPark, "_state", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            Emit(0x48, 0x83, 0xE8, 0x01);            // sub rax, 1
            EmitCmpRegImm8ForHttp(Rax, 4);
            EmitJccLocal(0x6, trySock);              // jbe trySock (state 1 or 5)
            EmitJmp(advanceCursor);
            MarkLocalLabel(trySock);
            EmitMovRegFromMem(Rax, nodePark);
            EmitMovRegFromMemDisp(Rax, Rax, 32);     // sock handle (node field)
            EmitMovMemFromReg(sockSlot, Rax);
            // membership: scan fd_set[0..readyCount) for sock
            EmitMovRegFromMem(Rcx, fdSetPark);
            Emit(0x8B, 0x01);                        // mov eax, dword [rcx]
            EmitMovMemFromReg(SlotOffset("$arrAcc"), Rax);
            EmitRegReg(0x89, Rdx, Rcx);              // mov rdx, rcx
            Emit(0x48, 0x83, 0xC2, 0x08);            // add rdx, 8
            EmitMovRegFromMem(R8, sockSlot);
            MarkLocalLabel(scanLoop);
            EmitMovRegFromMem(Rax, SlotOffset("$arrAcc"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, notFound);             // je notFound
            Emit(0x4C, 0x39, 0x02);                  // cmp qword [rdx], r8
            EmitJccLocal(0x4, doRecv);               // je doRecv
            Emit(0x48, 0x83, 0xC2, 0x08);            // add rdx, 8
            EmitMovRegFromMem(Rax, SlotOffset("$arrAcc"));
            Emit(0x48, 0x83, 0xE8, 0x01);            // sub rax, 1
            EmitMovMemFromReg(SlotOffset("$arrAcc"), Rax);
            EmitJmp(scanLoop);
            MarkLocalLabel(notFound);
            EmitJmp(advanceCursor);
            MarkLocalLabel(doRecv);
            // Buffer.alloc(16384) via sized helper (len parked in $fsSize).
            EmitMovRegImm64(Rax, 16384);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitAllocBufferSized(SlotOffset("$fsSize"), bufSlot);
            EmitMovRegFromMem(Rcx, sockSlot);
            EmitMovRegFromMem(Rdx, bufSlot);
            Emit(0x48, 0x83, 0xC2, 0x10);            // rdx += 16 (payload)
            EmitMovRegImm64(R8, 16384);
            EmitXor32(R9);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("recv");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovMemFromReg(SlotOffset("$arrAcc"), Rax); // n park (raw)
            EmitMovRegFromMem(Rax, SlotOffset("$arrAcc"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, recvData);             // jne recvData (n != 0 handled below)
            EmitJmp(recvEof);
            MarkLocalLabel(recvData);
            EmitMovRegFromMem(Rax, SlotOffset("$arrAcc"));
            EmitCmpRegImm8ForHttp(Rax, 0);
            EmitJccLocal(0xC, recvErr);              // jl recvErr
            Emit(0x89, 0xC0);                        // mov eax, eax (zero-extend count)
            EmitMovMemFromReg(SlotOffset("$arrAcc"), Rax);
            // header[0] = n
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovRegFromMem(Rcx, SlotOffset("$arrAcc"));
            EmitMovMemDispFromReg(0, Rax, Rcx);
            // fire _dataCb(buf) when set
            EmitStreamLoadProp(objPark, "_dataCb", SlotOffset("$concatL"));
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitRegReg(0x85, Rax, Rax);
            string noData = NewLocalLabel("net-proc-nodata");
            EmitJccLocal(0x4, noData);
            EmitInvokeHttpHandler(SlotOffset("$concatL"), objPark, bufSlot, -1);
            MarkLocalLabel(noData);
            EmitJmp(afterRecv);
            MarkLocalLabel(recvEof);
            // fire _endCb, close, unlink, _state=2, _sock=0
            EmitStreamLoadProp(objPark, "_endCb", SlotOffset("$concatL"));
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitRegReg(0x85, Rax, Rax);
            string noEnd = NewLocalLabel("net-proc-noend");
            EmitJccLocal(0x4, noEnd);
            EmitInvokeHttpHandler(SlotOffset("$concatL"), objPark, -1, -1);
            MarkLocalLabel(noEnd);
            EmitSocketCloseGuarded(sockSlot);
            EmitNetUnlinkSocket(objPark);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(objPark, "_sock", SlotOffset("$fsSize"));
            EmitMovRegImm64(Rax, 2);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(objPark, "_state", SlotOffset("$fsSize"));
            EmitJmp(afterRecv);
            MarkLocalLabel(recvErr);
            EmitSocketCloseGuarded(sockSlot);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(objPark, "_sock", SlotOffset("$fsSize"));
            EmitNetSetError(objPark, "ECONNRESET", "socket hang up");
            MarkLocalLabel(afterRecv);
            MarkLocalLabel(advanceCursor);
            EmitMovRegFromMem(Rax, nextPark);
            EmitMovMemFromReg(nodePark, Rax);
            EmitJmp(loop);
            MarkLocalLabel(doneAll);
            EmitJmp(loopLabel);
        }

    }
}
