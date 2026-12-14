// <summary>
// WindowsX64CodeGenerator.FunctionCompiler.Tls.cs — TLS transport (https).
//
// Part of the FunctionCompiler partial class: the `tls` provider behind
// stdlib/https.ts (layered SDK: http-shared.ts owns messages, this file
// owns encrypted bytes). Windows client transport is WinHTTP (the OS
// owns TLS, certificates, SNI): WinHttpOpen/Connect at connect() time,
// a codegen-side parse of the buffered request head at send time
// (WinHttpOpenRequest/SendRequest/ReceiveResponse), then a synthesized
// response head (QueryHeaders raw block) plus WinHttpReadData chunks
// delivered through the same dyn callbacks a net socket uses — so the
// shared HTTP decoder cannot tell the transports apart. The server side
// (Schannel) lives below the client emitters in this file.
//
// Linux mode has no libssl dynamic-linking path yet (the ELF emitter is
// static EXEC with no PT_DYNAMIC/PLT): every tls entry point fails at
// compile time with a clear unsupported-target diagnostic, which is the
// fallback TR-056-C/TR-057-D explicitly allow.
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
        /// <summary>Magic for tls socket objects (dyn header8).</summary>
        private const long TlsSocketMagic = 0x544C53534F434B01;
        /// <summary>Magic for tls server objects (dyn header8).</summary>
        private const long TlsServerMagic = 0x544C535356520001;

        // WinHTTP constants (winhttp.h values, kept inline so the emitter
        // stays dependency-free):
        //   WINHTTP_ACCESS_TYPE_NO_PROXY = 1
        //   WINHTTP_FLAG_SECURE = 0x00800000
        //   SECURITY_FLAG_IGNORE_UNKNOWN_CA = 0x00000100
        //   SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE = 0x00000200
        //   SECURITY_FLAG_IGNORE_CERT_CN_INVALID = 0x00001000
        //   SECURITY_FLAG_IGNORE_CERT_DATE_INVALID = 0x00002000
        //   WINHTTP_QUERY_RAW_HEADERS_CRLF = 22
        private const int WinHttpFlagSecure = 0x00800000;
        private const int WinHttpIgnoreCertErrors = 0x00000100 | 0x00000200 | 0x00001000 | 0x00002000;

        // SSPI/Schannel constants (TR-057 server): SECPKG_CRED_INBOUND=2,
        // ASC_REQ_STREAM=0x10000000, SECBUFFER types TOKEN=2/DATA=1/EMPTY=0,
        // SECPKG_ATTR_STREAM_SIZES=4, status codes SEC_E_OK=0,
        // SEC_I_CONTINUE_NEEDED=0x00090312, SEC_I_COMPLETE_NEEDED=0x00090313,
        // SEC_I_CONTEXT_EXPIRED=0x00090317, SEC_E_INCOMPLETE_MESSAGE=0x80090318.
        private const int Fionbio = unchecked((int)0x8004667E);
        private const int SecBufferEmpty = 0;
        private const int SecBufferData = 1;
        private const int SecBufferToken = 2;

        /// <summary>Embedded development-certificate PFX (base64), loaded
        /// once from the devcert.b64 embedded resource (TR-057-A).</summary>
        private static readonly string DevCertBase64 = LoadDevCertBase64();

        private static string LoadDevCertBase64()
        {
            using Stream? stream = typeof(WindowsX64CodeGenerator).Assembly.GetManifestResourceStream("devcert.b64");
            if (stream is null) return "";
            using var reader = new StreamReader(stream);
            string text = reader.ReadToEnd();
            var kept = new System.Text.StringBuilder(text.Length);
            foreach (char c in text)
                if (!char.IsWhiteSpace(c)) kept.Append(c);
            return kept.ToString();
        }

        /// <summary>Throw a JS Error {name,message,code} synchronously
        /// (createServer credential failures, TR-057-B).</summary>
        private void EmitTlsThrowError(string code, string message)
        {
            EmitFsErrorObject(code, message);
            EmitFsThrowError();
        }

        /// <summary>
        /// tls.connect(host, port, serverName, rejectUnauthorized):
        /// opens a WinHTTP session+connection and returns a tls socket in
        /// open state. Bytes written accumulate in _sendBuf; the request
        /// is sent by the epilogue driver once the head is complete
        /// (see EmitTlsBeginRequest), because WinHTTP needs the request
        /// line/headers structured — the byte-stream surface hides that.
        /// </summary>
        private void EmitTlsConnect(IrInstruction instruction)
        {
            if (linuxMode)
                throw Unsupported("tls.connect on the Linux target (libssl dynamic linking is not implemented)", instruction);
            if (instruction.Result is null || instruction.Arguments.Count != 4) throw Unsupported(instruction);
            string op = OperationName(instruction);
            int sockObjSlot = ArrObjSlot;
            int resultSlot = SlotOffset(instruction.Result);
            string errLabel = NewLocalLabel("tls-connect-err");
            string doneLabel = NewLocalLabel("tls-connect-done");

            EmitAllocRaw(0, TlsSocketMagic, 32);
            EmitMovMemFromReg(sockObjSlot, Rax);
            // Zeroed props first (one $fsSize=0 park feeds them all).
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            foreach (string prop in new[] { "_hSession", "_hConnect", "_hRequest", "_started", "_headSent", "_dataCb", "_endCb", "_errorCb", "_errObj", "_fd" })
                EmitFsDynStore(sockObjSlot, prop, SlotOffset("$fsSize"));
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(sockObjSlot, "_state", SlotOffset("$fsSize"));
            // rejectUnauthorized (arg3): stored 1/0 for SendRequest flags.
            LoadIntOperand(instruction.Arguments[3].Operand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$arrAcc"), Rax);
            EmitFsDynStore(sockObjSlot, "_rejectUnauth", SlotOffset("$arrAcc"));
            // Empty send buffer.
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitAllocBufferSized(SlotOffset("$fsSize"), SlotOffset("$arrAcc"));
            EmitFsDynStore(sockObjSlot, "_sendBuf", SlotOffset("$arrAcc"));

            // WinHttpOpen("tsexe", NO_PROXY, NULL, NULL, 0)
            EmitLeaString(Rcx, internStringBlob("tsexe"));
            Emit(0x48, 0x83, 0xC1, 0x10);             // wide payload (skip runtime header)
            EmitMovRegImm64(Rdx, 1);
            EmitXor32(R8);
            EmitXor32(R9);
            EmitSubRsp(48);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);
            EmitBinderCall("WinHttpOpen");
            EmitAddRsp(48);
            EmitMovMemFromReg(SlotOffset("$fsHandle"), Rax);
            EmitFsDynStore(sockObjSlot, "_hSession", SlotOffset("$fsHandle"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, errLabel);

            // WinHttpConnect(session, host, port, 0)
            EmitMovRegFromMem(Rcx, SlotOffset("$fsHandle"));
            LoadIntOperand(instruction.Arguments[2].Operand, Rdx, op);
            Emit(0x48, 0x83, 0xC2, 0x10);             // wide payload (skip runtime header)
            LoadIntOperand(instruction.Arguments[1].Operand, R8, op);
            EmitXor32(R9);
            EmitSubRsp(32);
            EmitBinderCall("WinHttpConnect");
            EmitAddRsp(32);
            EmitMovMemFromReg(SlotOffset("$fsHandle"), Rax);
            EmitFsDynStore(sockObjSlot, "_hConnect", SlotOffset("$fsHandle"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, errLabel);

            EmitTlsLinkSocket(sockObjSlot);
            EmitJmp(doneLabel);

            MarkLocalLabel(errLabel);
            EmitNetSetError(sockObjSlot, "ECONNREFUSED", "tls connect failed");
            EmitTlsLinkSocket(sockObjSlot);

            MarkLocalLabel(doneLabel);
            EmitMovRegFromMem(Rax, sockObjSlot);
            EmitMovMemFromReg(resultSlot, Rax);
        }

        /// <summary>Link a tls socket node {obj@16, next@24} at blob+168
        /// (the epilogue tls list; +168 was the legacy http-conn slot).</summary>
        private void EmitTlsLinkSocket(int sockObjSlot)
        {
            EmitAllocRaw(0, 0, 40);
            EmitMovMemFromReg(ArrTmp2Slot, Rax);
            EmitMovRegFromMem(Rcx, sockObjSlot);
            EmitMovMemDispFromReg(16, Rax, Rcx);
            EmitLeaString(Rdx, 0);
            EmitMovRegFromMemDisp(Rcx, Rdx, 168);    // old head
            EmitMovMemDispFromReg(24, Rax, Rcx);     // node.next = old head
            EmitLeaString(Rdx, 0);
            EmitMovRegFromMem(Rcx, ArrTmp2Slot);
            EmitMovMemDispFromReg(168, Rdx, Rcx);    // head = node
        }

        /// <summary>Unlink the blob+168 node whose obj (@16) equals *objSlot.</summary>
        private void EmitTlsUnlinkSocket(int objSlot)
        {
            int prevSlot = SlotOffset("$pathBase");
            int cursorSlot = SlotOffset("$pathDst");
            string loopLabel = NewLocalLabel("tls-unlink-loop");
            string doneLabel = NewLocalLabel("tls-unlink-done");
            EmitXor32(Rax);
            EmitMovMemFromReg(prevSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 168);
            EmitMovMemFromReg(cursorSlot, Rcx);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneLabel);            // je done
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);     // node.obj
            EmitMovRegFromMem(Rdx, objSlot);
            EmitRegReg(0x39, Rcx, Rdx);
            string unlinkLabel = NewLocalLabel("tls-unlink-hit");
            string setPrevLabel = NewLocalLabel("tls-unlink-setprev");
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
            EmitMovMemDispFromReg(168, Rax, Rcx);    // head = next
            EmitJmp(doneLabel);
            MarkLocalLabel(setPrevLabel);
            EmitMovRegFromMem(Rax, prevSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);     // prev.next = next
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Close any live WinHTTP handles on a tls socket (idempotent).</summary>
        private void EmitTlsCloseHandles(int sockObjSlot)
        {
            foreach (string prop in new[] { "_hRequest", "_hConnect", "_hSession" })
            {
                EmitStreamLoadProp(sockObjSlot, prop, SlotOffset("$fsHandle"));
                EmitMovRegFromMem(Rcx, SlotOffset("$fsHandle"));
                string skip = NewLocalLabel("tls-close-skip");
                EmitRegReg(0x85, Rcx, Rcx);
                EmitJccLocal(0x4, skip);             // je skip (no handle)
                EmitSubRsp(32);
                EmitBinderCall("WinHttpCloseHandle");
                EmitAddRsp(32);
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
                EmitFsDynStore(sockObjSlot, prop, SlotOffset("$fsSize"));
                MarkLocalLabel(skip);
            }
        }

        /// <summary>
        /// tlsSocket.write(data): appends to _sendBuf (the request is not
        /// sent until the epilogue driver sees a complete buffered head —
        /// WinHTTP needs method/path/headers structured, see the file
        /// header). Returns true, matching net socket write.
        /// </summary>
        private void EmitTlsSocketWrite(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            int sockObjSlot = ArrObjSlot;
            string notBuffer = NewLocalLabel("tls-write-notbuf");
            string haveBytes = NewLocalLabel("tls-write-havebytes");
            string copyOldLoop = NewLocalLabel("tls-write-oldloop");
            string copyOldDone = NewLocalLabel("tls-write-olddone");
            string copyNewLoop = NewLocalLabel("tls-write-newloop");
            string copyNewDone = NewLocalLabel("tls-write-newdone");
            string writeDone = NewLocalLabel("tls-write-done");
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(sockObjSlot, Rax);
            if (instruction.Arguments.Count == 0) return;

            // Source bytes first (conversion scratch $pathSeg/$pathSegLen):
            // Buffer raw, otherwise stringify then UTF-8 scratch (net pattern).
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$arrGrowLen"), Rax); // embedded-flag = 0
            EmitJumpIfNotHeapShaped(notBuffer);
            EmitRegReg(0x89, Rcx, Rax);
            Emit(0x48, 0x83, 0xE1, 0x07);              // and rcx, 7
            EmitJccLocal(0x5, notBuffer);
            EmitMovRegFromMemDisp(Rcx, Rax, 8);
            EmitMovRegImm64(Rdx, BufferMagic);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, notBuffer);             // header8 != BufferMagic
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            Emit(0x48, 0x83, 0xC0, 0x10);             // payload at +16
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitMovRegFromMemDisp(Rcx, Rax, 0);       // byte length
            EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rcx);
            EmitJmp(haveBytes);
            MarkLocalLabel(notBuffer);
            EmitConvertToString(IrOperand.Variable("$concatL"), SlotOffset("$concatR"), instruction);
            EmitWideCharToScratch(SlotOffset("$concatR")); // $pathSeg/$pathSegLen set
            MarkLocalLabel(haveBytes);

            // Server-side sockets (raw fd): encrypt now when the handshake
            // is done, otherwise queue plaintext in _sendBuf for the pump.
            // Client sockets fall through to the grow path below.
            {
                string clientWrite = NewLocalLabel("tls-write-client");
                string queuePlain = NewLocalLabel("tls-write-queue");
                EmitStreamLoadProp(sockObjSlot, "_fd", SlotOffset("$concatL"));
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, clientWrite);        // je client (no fd)
                EmitStreamLoadProp(sockObjSlot, "_svState", SlotOffset("$fsSize"));
                EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
                Emit(0x48, 0x83, 0xF8, 0x01);          // cmp rax, 1
                EmitJccLocal(0x5, queuePlain);         // jne queue (handshake not done)
                EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
                EmitTlsServerEncryptAppend(sockObjSlot, SlotOffset("$strBits"), SlotOffset("$pathSegLen"));
                EmitJmp(writeDone);
                MarkLocalLabel(queuePlain);
                EmitTlsAppendRawToProp(sockObjSlot, "_sendBuf", SlotOffset("$pathSeg"), SlotOffset("$pathSegLen"));
                EmitJmp(writeDone);
                MarkLocalLabel(clientWrite);
            }

            // Grow: newBuf = alloc(oldLen + srcLen); copy old, then new.
            EmitStreamLoadProp(sockObjSlot, "_sendBuf", SlotOffset("$arrRes"));
            EmitMovRegFromMem(Rax, SlotOffset("$arrRes"));
            EmitMovRegFromMemDisp(Rax, Rax, 0);       // oldLen
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x01, Rax, Rcx);               // total = oldLen + srcLen
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitAllocBufferSized(SlotOffset("$fsSize"), SlotOffset("$arrAcc"));
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$strJ"), Rax); // i = 0
            MarkLocalLabel(copyOldLoop);
            EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
            EmitMovRegFromMem(Rcx, SlotOffset("$concatL"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, copyOldDone);           // jae done
            EmitMovRegFromMem(Rcx, SlotOffset("$arrRes"));
            Emit(0x48, 0x83, 0xC1, 0x10);             // payload
            EmitMovRegFromMem(Rdx, SlotOffset("$strJ"));
            EmitLoadByteAtIndex(Rax, Rcx, Rdx);
            EmitMovRegFromMem(Rcx, SlotOffset("$arrAcc"));
            Emit(0x48, 0x83, 0xC1, 0x10);
            EmitMovRegFromMem(Rdx, SlotOffset("$strJ"));
            EmitStoreByteAtIndex(Rcx, Rdx, Rax);
            EmitIncSlot("$strJ");
            EmitJmp(copyOldLoop);
            MarkLocalLabel(copyOldDone);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$strJ"), Rax);
            MarkLocalLabel(copyNewLoop);
            EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, copyNewDone);           // jae done
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rdx, SlotOffset("$strJ"));
            EmitLoadByteAtIndex(Rax, Rcx, Rdx);
            EmitMovRegFromMem(Rcx, SlotOffset("$arrAcc"));
            Emit(0x48, 0x83, 0xC1, 0x10);
            EmitMovRegFromMem(Rdx, SlotOffset("$concatL"));
            EmitMovRegFromMem(R8, SlotOffset("$strJ"));
            EmitRegReg(0x01, Rdx, R8);                // idx = oldLen + i
            EmitStoreByteAtIndex(Rcx, Rdx, Rax);
            EmitIncSlot("$strJ");
            EmitJmp(copyNewLoop);
            MarkLocalLabel(copyNewDone);
            EmitFsDynStore(sockObjSlot, "_sendBuf", SlotOffset("$arrAcc"));
            MarkLocalLabel(writeDone);
            if (instruction.Result is not null)
            {
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>tlsSocket.end(): client sockets begin the buffered
        /// request when not started; server sockets (raw fd) send a
        /// close_notify token (when the handshake is done), flush, and
        /// close. Returns the socket.</summary>
        private void EmitTlsSocketEnd(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            int sockObjSlot = ArrObjSlot;
            string clientEnd = NewLocalLabel("tls-end-client");
            string endDone = NewLocalLabel("tls-end-done");
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(sockObjSlot, Rax);
            EmitStreamLoadProp(sockObjSlot, "_fd", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, clientEnd);              // je client (no fd)
            EmitTlsServerEnd(sockObjSlot);
            EmitJmp(endDone);
            MarkLocalLabel(clientEnd);
            EmitStreamLoadProp(sockObjSlot, "_started", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x85, Rax, Rax);
            string already = NewLocalLabel("tls-end-started");
            EmitJccLocal(0x5, already);
            EmitTlsBeginRequest(sockObjSlot);
            MarkLocalLabel(already);
            MarkLocalLabel(endDone);
            if (instruction.Result is not null)
            {
                EmitMovRegFromMem(Rax, sockObjSlot);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>Server-socket end(): flush queued ciphertext
        /// best-effort, then close the security context + fd, unlink, and
        /// park _state/_svState = 2. (No close_notify token: secur32 does
        /// not export ApplySecurityContextToken on this platform; peers
        /// observe a truncation close after the final record.)</summary>
        private void EmitTlsServerEnd(int sockObjSlot)
        {
            EmitTlsServerFlushOut(sockObjSlot);
            EmitTlsServerClose(sockObjSlot);
            EmitTlsUnlinkSocket(sockObjSlot);
            EmitMovRegImm64(Rax, 2);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(sockObjSlot, "_state", SlotOffset("$fsSize"));
            EmitFsDynStore(sockObjSlot, "_svState", SlotOffset("$fsSize"));
        }

        /// <summary>tlsSocket.on(event, cb): 'data'/'end'/'error' stored by
        /// first/second-char dispatch (same scheme as net sockets).</summary>
        private void EmitTlsSocketOn(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            int sockObjSlot = ArrObjSlot;
            string dataLabel = NewLocalLabel("tls-on-data");
            string endLabel = NewLocalLabel("tls-on-end");
            string errorLabel = NewLocalLabel("tls-on-error");
            string doneLabel = NewLocalLabel("tls-on-done");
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
            string notE = NewLocalLabel("tls-on-note");
            EmitJccLocal(0x5, notE);                 // jne notE
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitMovzxRegFromMemDisp(Rax, Rax, 18);   // second char
            EmitCmpRegImm8ForHttp(Rax, 'n');
            EmitJccLocal(0x4, endLabel);             // je end
            EmitCmpRegImm8ForHttp(Rax, 'r');
            EmitJccLocal(0x5, doneLabel);            // jne done
            EmitJmp(errorLabel);
            MarkLocalLabel(notE);
            EmitJmp(doneLabel);
            MarkLocalLabel(dataLabel);
            EmitFsDynStore(sockObjSlot, "_dataCb", SlotOffset("$fsSize"));
            EmitJmp(doneLabel);
            MarkLocalLabel(endLabel);
            EmitFsDynStore(sockObjSlot, "_endCb", SlotOffset("$fsSize"));
            EmitJmp(doneLabel);
            MarkLocalLabel(errorLabel);
            EmitFsDynStore(sockObjSlot, "_errorCb", SlotOffset("$fsSize"));
            MarkLocalLabel(doneLabel);
            if (instruction.Result is not null)
            {
                EmitMovRegFromMem(Rax, sockObjSlot);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>Append raw bytes ([srcPtrSlot] payload, [srcLenSlot]
        /// count) to a Buffer-valued dyn prop: grow + copy old + copy new
        /// (the EmitTlsSocketWrite grow pattern, prop-parameterized).
        /// Clobbers $arrRes/$concatL/$fsSize/$arrAcc/$strJ + Dyn slots;
        /// src slots must not alias those.</summary>
        private void EmitTlsAppendRawToProp(int sockObjSlot, string prop, int srcPtrSlot, int srcLenSlot)
        {
            string copyOldLoop = NewLocalLabel("tls-append-oldloop");
            string copyOldDone = NewLocalLabel("tls-append-olddone");
            string copyNewLoop = NewLocalLabel("tls-append-newloop");
            string copyNewDone = NewLocalLabel("tls-append-newdone");
            EmitStreamLoadProp(sockObjSlot, prop, SlotOffset("$arrRes"));
            EmitMovRegFromMem(Rax, SlotOffset("$arrRes"));
            EmitMovRegFromMemDisp(Rax, Rax, 0);       // oldLen
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            EmitMovRegFromMem(Rcx, srcLenSlot);
            EmitRegReg(0x01, Rax, Rcx);               // total
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitAllocBufferSized(SlotOffset("$fsSize"), SlotOffset("$arrAcc"));
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$strJ"), Rax); // i = 0
            MarkLocalLabel(copyOldLoop);
            EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
            EmitMovRegFromMem(Rcx, SlotOffset("$concatL"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, copyOldDone);           // jae done
            EmitMovRegFromMem(Rcx, SlotOffset("$arrRes"));
            Emit(0x48, 0x83, 0xC1, 0x10);
            EmitMovRegFromMem(Rdx, SlotOffset("$strJ"));
            EmitLoadByteAtIndex(Rax, Rcx, Rdx);
            EmitMovRegFromMem(Rcx, SlotOffset("$arrAcc"));
            Emit(0x48, 0x83, 0xC1, 0x10);
            EmitMovRegFromMem(Rdx, SlotOffset("$strJ"));
            EmitStoreByteAtIndex(Rcx, Rdx, Rax);
            EmitIncSlot("$strJ");
            EmitJmp(copyOldLoop);
            MarkLocalLabel(copyOldDone);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$strJ"), Rax);
            MarkLocalLabel(copyNewLoop);
            EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
            EmitMovRegFromMem(Rcx, srcLenSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, copyNewDone);           // jae done
            EmitMovRegFromMem(Rcx, srcPtrSlot);
            EmitMovRegFromMem(Rdx, SlotOffset("$strJ"));
            EmitLoadByteAtIndex(Rax, Rcx, Rdx);
            EmitMovRegFromMem(Rcx, SlotOffset("$arrAcc"));
            Emit(0x48, 0x83, 0xC1, 0x10);
            EmitMovRegFromMem(Rdx, SlotOffset("$concatL"));
            EmitMovRegFromMem(R8, SlotOffset("$strJ"));
            EmitRegReg(0x01, Rdx, R8);                // idx = oldLen + i
            EmitStoreByteAtIndex(Rcx, Rdx, Rax);
            EmitIncSlot("$strJ");
            EmitJmp(copyNewLoop);
            MarkLocalLabel(copyNewDone);
            EmitFsDynStore(sockObjSlot, prop, SlotOffset("$arrAcc"));
        }

        /// <summary>Replace a Buffer-valued dyn prop with a copy of raw
        /// bytes ([srcPtrSlot] payload, [srcLenSlot] count).</summary>
        private void EmitTlsReplaceBufWithCopy(int sockObjSlot, string prop, int srcPtrSlot, int srcLenSlot)
        {
            string loop = NewLocalLabel("tls-replace-loop");
            string done = NewLocalLabel("tls-replace-done");
            EmitMovRegFromMem(Rax, srcLenSlot);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitAllocBufferSized(SlotOffset("$fsSize"), SlotOffset("$arrAcc"));
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$strJ"), Rax);
            MarkLocalLabel(loop);
            EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
            EmitMovRegFromMem(Rcx, SlotOffset("$fsSize")); // bound parked at entry (srcLenSlot may alias $arrAcc)
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, done);                  // jae done
            EmitMovRegFromMem(Rcx, srcPtrSlot);
            EmitMovRegFromMem(Rdx, SlotOffset("$strJ"));
            EmitLoadByteAtIndex(Rax, Rcx, Rdx);
            EmitMovRegFromMem(Rcx, SlotOffset("$arrAcc"));
            Emit(0x48, 0x83, 0xC1, 0x10);
            EmitMovRegFromMem(Rdx, SlotOffset("$strJ"));
            EmitStoreByteAtIndex(Rcx, Rdx, Rax);
            EmitIncSlot("$strJ");
            EmitJmp(loop);
            MarkLocalLabel(done);
            EmitFsDynStore(sockObjSlot, prop, SlotOffset("$arrAcc"));
        }

        /// <summary>Server-socket teardown: DeleteSecurityContext when a
        /// context exists, closesocket when a raw fd exists, then _fd=0.
        /// No-ops on client sockets (both props absent/zero).</summary>
        private void EmitTlsServerClose(int sockObjSlot)
        {
            string skipCtx = NewLocalLabel("tls-srv-close-noctx");
            string skipFd = NewLocalLabel("tls-srv-close-nofd");
            EmitStreamLoadProp(sockObjSlot, "_ctxPtr", SlotOffset("$fsErr"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsErr"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, skipCtx);
            EmitMovRegFromMem(Rcx, SlotOffset("$fsErr"));
            EmitSubRsp(32);
            EmitBinderCall("DeleteSecurityContext");
            EmitAddRsp(32);
            MarkLocalLabel(skipCtx);
            EmitStreamLoadProp(sockObjSlot, "_fd", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, skipFd);
            EmitMovRegFromMem(Rcx, SlotOffset("$fsSize"));
            EmitSubRsp(32);
            EmitBinderCall("closesocket");
            EmitAddRsp(32);
            MarkLocalLabel(skipFd);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(sockObjSlot, "_fd", SlotOffset("$fsSize"));
        }

        /// <summary>Best-effort non-blocking flush of _outBuf (sent offset
        /// tracked in _outOff): sends until all sent or would-block.</summary>
        private void EmitTlsServerFlushOut(int sockObjSlot)
        {
            string loop = NewLocalLabel("tls-srv-flush-loop");
            string done = NewLocalLabel("tls-srv-flush-done");
            EmitStreamLoadProp(sockObjSlot, "_fd", SlotOffset("$fsHandle"));
            EmitStreamLoadProp(sockObjSlot, "_outBuf", SlotOffset("$arrRes"));
            EmitMovRegFromMem(Rax, SlotOffset("$arrRes"));
            EmitMovRegFromMemDisp(Rax, Rax, 0);       // len
            EmitMovMemFromReg(SlotOffset("$arrLen"), Rax);
            EmitStreamLoadProp(sockObjSlot, "_outOff", SlotOffset("$fsSize"));
            MarkLocalLabel(loop);
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));   // off
            EmitMovRegFromMem(Rcx, SlotOffset("$arrLen"));   // len
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, done);                  // jae done (off >= len)
            EmitMovRegFromMem(Rcx, SlotOffset("$fsHandle"));
            EmitMovRegFromMem(Rdx, SlotOffset("$arrRes"));
            Emit(0x48, 0x83, 0xC2, 0x10);             // payload
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x01, Rdx, Rax);               // ptr = payload + off
            EmitMovRegFromMem(Rax, SlotOffset("$arrLen"));
            EmitMovRegFromMem(R8, SlotOffset("$fsSize"));
            EmitRegReg(0x29, Rax, R8);                // remaining = len - off
            EmitRegReg(0x89, R8, Rax);
            EmitXor32(R9);
            EmitSubRsp(32);
            EmitBinderCall("send");
            EmitAddRsp(32);
            Emit(0x85, 0xC0);                          // test eax, eax (32-bit sign)
            EmitJccLocal(0x8, done);                  // js done (would-block/error: keep remainder)
            Emit(0x89, 0xC0);                         // mov eax, eax (zero-extend count)
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, done);                  // je done (0 sent)
            EmitMovRegFromMem(Rcx, SlotOffset("$fsSize"));
            EmitRegReg(0x01, Rcx, Rax);               // off += sent
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rcx);
            EmitJmp(loop);
            MarkLocalLabel(done);
            EmitFsDynStore(sockObjSlot, "_outOff", SlotOffset("$fsSize"));
        }

        /// <summary>Encrypt one plaintext chunk ([srcPtrSlot] payload ptr,
        /// [srcLenSlot] bytes — contract: $strBits/$pathSegLen) and append
        /// header+ciphertext+trailer to _outBuf. The plaintext is copied
        /// first (EncryptMessage works in place). Parks use only slots the
        /// append helper preserves; pump parks ($arrTmp2/$arrElem/$strArg)
        /// are never written.</summary>
        private void EmitTlsServerEncryptAppend(int sockObjSlot, int srcPtrSlot, int srcLenSlot)
        {
            string copyLoop = NewLocalLabel("tls-enc-copyloop");
            string copyDone = NewLocalLabel("tls-enc-copydone");
            string failLabel = NewLocalLabel("tls-enc-fail");
            string doneLabel = NewLocalLabel("tls-enc-done");
            int plainCopySlot = SlotOffset("$pathSeg");     // Buffer copy
            int plainPaySlot = SlotOffset("$arrIdx");       // copy payload ptr
            int hdrPtrSlot = SlotOffset("$pathDst");
            int trlPtrSlot = SlotOffset("$strNum2");
            int bufsPtrSlot = SlotOffset("$allElem");
            int descPtrSlot = SlotOffset("$arrTmp");
            int hdrLenSlot = SlotOffset("$arrLen");
            int trlLenSlot = SlotOffset("$arrGrowLen");

            // plainCopy = alloc(len); copy src -> copy+16
            EmitMovRegFromMem(Rax, srcLenSlot);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitAllocBufferSized(SlotOffset("$fsSize"), plainCopySlot);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$strJ"), Rax);
            MarkLocalLabel(copyLoop);
            EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
            EmitMovRegFromMem(Rcx, srcLenSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, copyDone);
            EmitMovRegFromMem(Rcx, srcPtrSlot);
            EmitMovRegFromMem(Rdx, SlotOffset("$strJ"));
            EmitLoadByteAtIndex(Rax, Rcx, Rdx);
            EmitMovRegFromMem(Rcx, plainCopySlot);
            Emit(0x48, 0x83, 0xC1, 0x10);
            EmitMovRegFromMem(Rdx, SlotOffset("$strJ"));
            EmitStoreByteAtIndex(Rcx, Rdx, Rax);
            EmitIncSlot("$strJ");
            EmitJmp(copyLoop);
            MarkLocalLabel(copyDone);
            EmitMovRegFromMem(Rax, plainCopySlot);
            Emit(0x48, 0x83, 0xC0, 0x10);
            EmitMovMemFromReg(plainPaySlot, Rax);

            // hdr/trl lens + buffers
            EmitStreamLoadProp(sockObjSlot, "_hdrLen", hdrLenSlot);
            EmitStreamLoadProp(sockObjSlot, "_trlLen", trlLenSlot);
            EmitMovRegFromMem(Rdx, hdrLenSlot);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(hdrPtrSlot, Rax);
            EmitMovRegFromMem(Rdx, trlLenSlot);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(trlPtrSlot, Rax);

            // bufs[3] = {cb,type,pv} x3 at alloc 48; desc {0,count,bufs} at 16
            EmitMovRegImm64(Rdx, 48);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(bufsPtrSlot, Rax);
            EmitMovRegImm64(Rdx, 16);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(descPtrSlot, Rax);
            // bufs[0] = TOKEN hdr
            EmitMovRegFromMem(Rax, bufsPtrSlot);
            EmitMovRegFromMem(Rcx, hdrLenSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);       // cbBuffer = capacity
            EmitMovRegImm64(Rcx, SecBufferToken);
            EmitMovMemDispFromReg(8, Rax, Rcx);       // (type@4 written below as dword pair)
            Emit(0x48, 0xC7, 0x40, 0x04); EmitInt32(SecBufferToken); // [rax+4] = TOKEN
            EmitMovRegFromMem(Rcx, hdrPtrSlot);
            EmitMovMemDispFromReg(8, Rax, Rcx);
            // bufs[1] = DATA plain
            EmitMovRegFromMem(Rcx, srcLenSlot);
            EmitMovMemDispFromReg(16, Rax, Rcx);
            Emit(0x48, 0xC7, 0x40, 0x14); EmitInt32(SecBufferData);  // [rax+20] = DATA
            EmitMovRegFromMem(Rcx, plainPaySlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);
            // bufs[2] = TOKEN trl
            EmitMovRegFromMem(Rcx, trlLenSlot);
            EmitMovMemDispFromReg(32, Rax, Rcx);
            Emit(0x48, 0xC7, 0x40, 0x24); EmitInt32(SecBufferToken); // [rax+36] = TOKEN
            EmitMovRegFromMem(Rcx, trlPtrSlot);
            EmitMovMemDispFromReg(40, Rax, Rcx);
            // desc = {version 0, count 3, bufs}
            EmitMovRegFromMem(Rax, descPtrSlot);
            EmitMovRegImm64(Rcx, 3);
            EmitMovMemDispFromReg(4, Rax, Rcx);       // cBuffers (dword store via qword: high bytes zeroed by alloc)
            EmitMovRegFromMem(Rcx, bufsPtrSlot);
            EmitMovMemDispFromReg(8, Rax, Rcx);

            // EncryptMessage(ctx, 0, desc, 0) — seqNo MUST be 0 (Schannel
            // manages sequencing internally; .NET passes 0 always).
            EmitStreamLoadProp(sockObjSlot, "_ctxPtr", SlotOffset("$fsErr"));
            EmitMovRegFromMem(Rcx, SlotOffset("$fsErr"));
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, descPtrSlot);
            EmitXor32(R9);
            EmitSubRsp(32);
            EmitBinderCall("EncryptMessage");
            EmitAddRsp(32);
            Emit(0x89, 0xC0);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, doneLabel);             // jne done (SEC_E_OK == 0; nonzero drops chunk)

            // append hdr (actual cb after call), plain, trl
            EmitMovRegFromMem(Rax, bufsPtrSlot);
            Emit(0x8B, 0x00);                         // hdr bytes written
            EmitMovMemFromReg(SlotOffset("$strNum"), Rax);
            EmitTlsAppendRawToProp(sockObjSlot, "_outBuf", hdrPtrSlot, SlotOffset("$strNum"));
            EmitTlsAppendRawToProp(sockObjSlot, "_outBuf", plainPaySlot, srcLenSlot);
            EmitMovRegFromMem(Rax, bufsPtrSlot);
            Emit(0x8B, 0x40, 0x20);                   // mov eax, [rax+32] trl cbBuffer (dword!)
            EmitMovMemFromReg(SlotOffset("$arrLen"), Rax);
            EmitTlsAppendRawToProp(sockObjSlot, "_outBuf", trlPtrSlot, SlotOffset("$arrLen"));
            MarkLocalLabel(doneLabel);
        }


        /// <summary>After DecryptMessage: Schannel repopulates the buffer
        /// array (header/data/trailer). Scan bufs[0..3] (ptr in $pathDst)
        /// for the SECBUFFER_DATA buffer; park its pvBuffer in $strBits
        /// and cbBuffer in $strNum (0/0 when absent). Clobbers
        /// $strJ/$strNum/$strBits + rax/rcx.</summary>
        private void EmitTlsScanDecryptedPlain()
        {
            string scanLoop = NewLocalLabel("tls-srv-decscan");
            string scanNext = NewLocalLabel("tls-srv-decscannext");
            string scanDone = NewLocalLabel("tls-srv-decscandone");
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$strJ"), Rax);       // i = 0
            EmitMovMemFromReg(SlotOffset("$strNum"), Rax);     // plainLen = 0
            MarkLocalLabel(scanLoop);
            EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
            EmitCmpRegImm8ForHttp(Rax, 4);
            EmitJccLocal(0x3, scanDone);                       // jae done
            EmitMovRegFromMem(Rax, SlotOffset("$pathDst"));
            EmitMovRegFromMem(Rcx, SlotOffset("$strJ"));
            Emit(0x48, 0xC1, 0xE1, 0x04);                      // shl rcx, 4
            EmitRegReg(0x01, Rax, Rcx);                        // rax = &bufs[i]
            Emit(0x83, 0x78, 0x04, 0x01);                      // cmp dword [rax+4], SECBUFFER_DATA(1)
            EmitJccLocal(0x5, scanNext);                       // jne next
            Emit(0x8B, 0x08);                                  // mov ecx, [rax] cbBuffer (dword!)
            EmitMovMemFromReg(SlotOffset("$strNum"), Rcx);     // plainLen
            EmitMovRegFromMemDisp(Rcx, Rax, 8);
            EmitMovMemFromReg(SlotOffset("$strBits"), Rcx);    // plainPtr
            EmitJmp(scanDone);
            MarkLocalLabel(scanNext);
            EmitIncSlot("$strJ");
            EmitJmp(scanLoop);
            MarkLocalLabel(scanDone);
        }

        /// <summary>Server-socket pump visit: flush output, recv into
        /// _inBuf, then run the Schannel handshake (state 0) or the
        /// decrypt loop (state 1). Failures close the socket and park
        /// _state=9 for the generic error delivery. Pump parks
        /// ($arrTmp2 node / $arrElem next / $strArg obj) are never written.</summary>
        private void EmitTlsServerPump(int sockObjSlot)
        {
            string hsLoop = NewLocalLabel("tls-srv-hsloop");
            string hsCont = NewLocalLabel("tls-srv-hscont");
            string hsOk = NewLocalLabel("tls-srv-hsok");
            string hsDone = NewLocalLabel("tls-srv-hsdone");
            string hsFail = NewLocalLabel("tls-srv-hsfail");
            string decInit = NewLocalLabel("tls-srv-decinit");
            string decLoop = NewLocalLabel("tls-srv-decloop");
            string decOk = NewLocalLabel("tls-srv-decok");
            string decExp = NewLocalLabel("tls-srv-decexp");
            string decDone = NewLocalLabel("tls-srv-decdone");
            string recvEof = NewLocalLabel("tls-srv-recveof");
            string recvDone = NewLocalLabel("tls-srv-recvdone");
            string pumpDone = NewLocalLabel("tls-srv-pumpdone");
            string decFail = NewLocalLabel("tls-srv-decfail");

            EmitTlsServerFlushOut(sockObjSlot);

            // ---- recv step -------------------------------------------------
            // tmp 16K buffer -> $arrRes; park len const 16384 in $fsSize first.
            EmitMovRegImm64(Rax, 16384);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitAllocBufferSized(SlotOffset("$fsSize"), SlotOffset("$arrRes"));
            EmitStreamLoadProp(sockObjSlot, "_fd", SlotOffset("$fsHandle"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rcx, SlotOffset("$fsHandle"));
            EmitMovRegFromMem(Rdx, SlotOffset("$arrRes"));
            Emit(0x48, 0x83, 0xC2, 0x10);               // payload
            EmitMovRegImm64(R8, 16384);
            EmitXor32(R9);
            EmitSubRsp(32);
            EmitBinderCall("recv");
            EmitAddRsp(32);
            Emit(0x85, 0xC0);                          // test eax, eax (32-bit: sign lives in eax)
            EmitJccLocal(0x8, recvDone);               // js -> would-block/other: process what we have
            Emit(0x89, 0xC0);                          // mov eax, eax
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, recvEof);                // je eof (recv == 0)
            EmitMovMemFromReg(SlotOffset("$arrLen"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$arrRes"));
            Emit(0x48, 0x83, 0xC0, 0x10);
            EmitMovMemFromReg(SlotOffset("$strBits"), Rax); // tmp payload ptr

            EmitTlsAppendRawToProp(sockObjSlot, "_inBuf", SlotOffset("$strBits"), SlotOffset("$arrLen"));
            EmitJmp(recvDone);

            MarkLocalLabel(recvEof);
            // EOF: ready -> graceful endCb + close; handshake -> silent close.
            EmitStreamLoadProp(sockObjSlot, "_svState", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            Emit(0x48, 0x83, 0xF8, 0x01);              // cmp rax, 1
            string eofSilent = NewLocalLabel("tls-srv-eofsilent");
            EmitJccLocal(0x5, eofSilent);              // jne silent (not ready)
            EmitStreamLoadProp(sockObjSlot, "_endCb", SlotOffset("$concatL"));
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitRegReg(0x85, Rax, Rax);
            string eofNoCb = NewLocalLabel("tls-srv-eofnocb");
            EmitJccLocal(0x4, eofNoCb);
            EmitInvokeHttpHandler(SlotOffset("$concatL"), sockObjSlot, -1, -1);
            MarkLocalLabel(eofNoCb);
            MarkLocalLabel(eofSilent);
            EmitTlsServerClose(sockObjSlot);
            EmitTlsUnlinkSocket(sockObjSlot);
            EmitMovRegImm64(Rax, 2);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(sockObjSlot, "_state", SlotOffset("$fsSize"));
            EmitFsDynStore(sockObjSlot, "_svState", SlotOffset("$fsSize"));
            EmitJmp(pumpDone);

            MarkLocalLabel(recvDone);
            EmitStreamLoadProp(sockObjSlot, "_svState", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            Emit(0x48, 0x83, 0xF8, 0x01);              // cmp rax, 1
            string toDecrypt = NewLocalLabel("tls-srv-todec");
            EmitJccLocal(0x4, toDecrypt);              // je decrypt (state 1)
            string toHsDone = NewLocalLabel("tls-srv-tohsdone");
            Emit(0x48, 0x83, 0xF8, 0x02);              // cmp rax, 2
            EmitJccLocal(0x4, toHsDone);               // je hsDone (state 2: nothing)
            string hsInit = NewLocalLabel("tls-srv-hsinit");
            EmitJmp(hsInit);                           // state 0: handshake

            // ---- handshake loop -------------------------------------------
            MarkLocalLabel(hsInit);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$arrGrowLen"), Rax); // iter = 0 ($arrGrowLen survives helpers)
            MarkLocalLabel(hsLoop);
            EmitMovRegFromMem(Rax, SlotOffset("$arrGrowLen"));
            EmitCmpRegImm8ForHttp(Rax, 16);
            EmitJccLocal(0x3, hsDone);                 // jae hsDone (budget spent)
            // inBuf -> $pathSeg, len -> $arrLen
            EmitStreamLoadProp(sockObjSlot, "_inBuf", SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovRegFromMemDisp(Rax, Rax, 0);
            EmitMovMemFromReg(SlotOffset("$arrLen"), Rax);
            // buffers alloc 32 -> $pathDst; desc alloc 16 -> $allElem
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, hsDone);                 // je hsDone (no input yet: Accept on an empty token fails SEC_E_INVALID_HANDLE)

            EmitMovRegImm64(Rdx, 32);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$pathDst"), Rax);
            EmitMovRegImm64(Rdx, 16);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$allElem"), Rax);
            // inBufs[0] = TOKEN inBuf; inBufs[1] = EMPTY
            EmitMovRegFromMem(Rax, SlotOffset("$pathDst"));
            EmitMovRegFromMem(Rcx, SlotOffset("$arrLen"));
            EmitMovMemDispFromReg(0, Rax, Rcx);
            Emit(0x48, 0xC7, 0x40, 0x04); EmitInt32(SecBufferToken);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSeg"));
            Emit(0x48, 0x83, 0xC1, 0x10);
            EmitMovMemDispFromReg(8, Rax, Rcx);
            // (inBufs[1] already zeroed: cb 0, type EMPTY, pv NULL)
            // desc = {0, 2, inBufs}
            EmitMovRegFromMem(Rax, SlotOffset("$allElem"));
            EmitMovRegImm64(Rcx, 2);
            EmitMovMemDispFromReg(4, Rax, Rcx);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathDst"));
            EmitMovMemDispFromReg(8, Rax, Rcx);
            // out token buffer 8192 -> $strBits; outBufs alloc 16 -> $concatR; outDesc alloc 16 -> $strNum2
            EmitMovRegImm64(Rdx, 8192);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
            EmitMovRegImm64(Rdx, 16);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$concatR"), Rax);
            EmitMovRegImm64(Rdx, 16);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$strNum2"), Rax);
            // outBufs[0] = TOKEN cap 8192 pv=strBits; outDesc = {0,1,outBufs}
            EmitMovRegFromMem(Rax, SlotOffset("$concatR"));
            EmitMovRegImm64(Rcx, 8192);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            Emit(0x48, 0xC7, 0x40, 0x04); EmitInt32(SecBufferToken);
            EmitMovRegFromMem(Rcx, SlotOffset("$strBits"));
            EmitMovMemDispFromReg(8, Rax, Rcx);
            EmitMovRegFromMem(Rax, SlotOffset("$strNum2"));
            EmitMovRegImm64(Rcx, 1);
            EmitMovMemDispFromReg(4, Rax, Rcx);
            EmitMovRegFromMem(Rcx, SlotOffset("$concatR"));
            EmitMovMemDispFromReg(8, Rax, Rcx);
            // attr (4 qwords) -> $arrIdx; timestamp (2 qwords) -> $arrTmp
            EmitMovRegImm64(Rdx, 16);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$arrIdx"), Rax);
            EmitMovRegImm64(Rdx, 16);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$arrTmp"), Rax);
            // AcceptSecurityContextW(cred, ctx, inDesc, ASC_REQ_STREAM, 0, outDesc, attr, ts)
            // Stack-arg pointer loads while subbed use compensated [rsp+off+64] reads
            // (slot offsets are frame-based; a plain slot load here reads 64 bytes low).
            EmitStreamLoadProp(sockObjSlot, "_credPtr", SlotOffset("$fsErr"));
            EmitStreamLoadProp(sockObjSlot, "_ctxPtr", SlotOffset("$fsHandle"));

            EmitMovRegFromMem(Rcx, SlotOffset("$fsErr"));
            EmitMovRegFromMem(R11, SlotOffset("$fsHandle")); // ctx struct ptr
            // phContext: NULL pointer while the context handle is still
            // zeroed (first call); the pointee afterwards.
            EmitRegReg(0x89, Rax, R11);
            EmitMovRegFromMemDisp(Rax, Rax, 0);
            EmitRegReg(0x85, Rax, Rax);
            string ctxHave = NewLocalLabel("tls-srv-ctxhave");
            string ctxSet = NewLocalLabel("tls-srv-ctxset");
            EmitJccLocal(0x5, ctxHave);
            EmitRegReg(0x89, Rax, R11);
            EmitMovRegFromMemDisp(Rax, Rax, 8);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, ctxHave);
            EmitXor32(Rdx);
            EmitJmp(ctxSet);
            MarkLocalLabel(ctxHave);
            EmitRegReg(0x89, Rdx, R11);
            MarkLocalLabel(ctxSet);
            EmitMovRegFromMem(R8, SlotOffset("$allElem"));
            EmitMovRegImm64(R9, 0x00010000);           // ASC_REQ_STREAM
            EmitMovRegFromMem(Rax, SlotOffset("$fsHandle")); // ctx ptr (phNewContext, pre-sub load)
            EmitSubRsp(80);
            EmitMovMemFromReg(40, Rax);                // phNewContext = ctx
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);                // targetDataRep = 0
            EmitMovRegFromMemDisp(Rax, Rsp, SlotOffset("$strNum2") + 80);
            EmitMovMemFromReg(48, Rax);                // outDesc
            EmitMovRegFromMemDisp(Rax, Rsp, SlotOffset("$arrIdx") + 80);
            EmitMovMemFromReg(56, Rax);                // attr
            EmitMovRegFromMemDisp(Rax, Rsp, SlotOffset("$arrTmp") + 80);
            EmitMovMemFromReg(64, Rax);                // timestamp
            EmitBinderCall("AcceptSecurityContext");
            EmitAddRsp(80);
            Emit(0x89, 0xC0);                          // mov eax, eax (zero-extend status)
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);

            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, hsOk);                   // je SEC_E_OK
            Emit(0x3D); EmitInt32(0x00090312);
            EmitJccLocal(0x4, hsCont);                 // je SEC_I_CONTINUE_NEEDED
            Emit(0x3D); EmitInt32(0x00090313);
            EmitJccLocal(0x4, hsCont);                 // je SEC_I_COMPLETE_NEEDED
            Emit(0x3D); EmitInt32(unchecked((int)0x80090318));
            EmitJccLocal(0x4, hsDone);                 // je SEC_E_INCOMPLETE_MESSAGE

            MarkLocalLabel(hsFail);
            EmitTlsServerClose(sockObjSlot);
            EmitNetSetError(sockObjSlot, "ECONNRESET", "tls handshake failed");
            EmitJmp(pumpDone);

            // ---- hsCont: send token, keep EXTRA leftover, loop --------------
            MarkLocalLabel(hsCont);
            EmitMovRegFromMem(Rax, SlotOffset("$concatR"));
            Emit(0x8B, 0x00);                          // out token bytes
            EmitMovMemFromReg(SlotOffset("$strNum"), Rax);

            EmitTlsAppendRawToProp(sockObjSlot, "_outBuf", SlotOffset("$strBits"), SlotOffset("$strNum"));
            EmitMovRegFromMem(Rax, SlotOffset("$pathDst"));
            Emit(0x8B, 0x40, 0x10);                    // mov eax, [inBufs+16] (extra cb)
            EmitMovMemFromReg(SlotOffset("$arrLen"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$pathDst"));
            EmitMovRegFromMemDisp(Rax, Rax, 24);       // extra pv
            EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
            EmitTlsReplaceBufWithCopy(sockObjSlot, "_inBuf", SlotOffset("$strBits"), SlotOffset("$arrLen"));
            EmitIncSlot("$arrGrowLen");
            EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
            EmitMovRegFromMem(Rcx, SlotOffset("$arrLen"));
            EmitRegReg(0x01, Rax, Rcx);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, hsDone);                 // je hsDone (no progress)
            EmitJmp(hsLoop);

            // ---- hsOk: token, leftover, stream sizes, drain, decrypt --------
            MarkLocalLabel(hsOk);
            EmitMovRegFromMem(Rax, SlotOffset("$concatR"));
            Emit(0x8B, 0x00);
            EmitMovMemFromReg(SlotOffset("$strNum"), Rax);
            EmitTlsAppendRawToProp(sockObjSlot, "_outBuf", SlotOffset("$strBits"), SlotOffset("$strNum"));
            EmitMovRegFromMem(Rax, SlotOffset("$pathDst"));
            Emit(0x8B, 0x40, 0x10);
            EmitMovMemFromReg(SlotOffset("$arrLen"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$pathDst"));
            EmitMovRegFromMemDisp(Rax, Rax, 24);
            EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
            EmitTlsReplaceBufWithCopy(sockObjSlot, "_inBuf", SlotOffset("$strBits"), SlotOffset("$arrLen"));
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(sockObjSlot, "_svState", SlotOffset("$fsSize"));
            // QueryContextAttributesW(ctx, SECPKG_ATTR_STREAM_SIZES=4, sizes16)
            EmitMovRegImm64(Rdx, 16);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$arrAcc"), Rax); // sizes ptr
            EmitStreamLoadProp(sockObjSlot, "_ctxPtr", SlotOffset("$fsErr"));
            EmitMovRegFromMem(Rcx, SlotOffset("$fsErr"));
            EmitMovRegImm64(Rdx, 4);
            EmitMovRegFromMem(R8, SlotOffset("$arrAcc"));
            EmitSubRsp(32);
            EmitBinderCall("QueryContextAttributesW");
            EmitAddRsp(32);
            EmitMovRegFromMem(Rax, SlotOffset("$arrAcc"));
            Emit(0x8B, 0x00);                          // cbHeader
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(sockObjSlot, "_hdrLen", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$arrAcc"));
            Emit(0x8B, 0x40, 0x04);                    // cbTrailer
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(sockObjSlot, "_trlLen", SlotOffset("$fsSize"));
            // drain plaintext queued before ready (_sendBuf)
            EmitStreamLoadProp(sockObjSlot, "_sendBuf", SlotOffset("$arrRes"));
            EmitMovRegFromMem(Rax, SlotOffset("$arrRes"));
            EmitMovRegFromMemDisp(Rax, Rax, 0);
            EmitRegReg(0x85, Rax, Rax);
            string noDrain = NewLocalLabel("tls-srv-nodrain");
            EmitJccLocal(0x4, noDrain);
            EmitMovRegFromMem(Rax, SlotOffset("$arrRes"));
            Emit(0x48, 0x83, 0xC0, 0x10);
            EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$arrRes"));
            EmitMovRegFromMemDisp(Rax, Rax, 0);
            EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
            EmitTlsServerEncryptAppend(sockObjSlot, SlotOffset("$strBits"), SlotOffset("$pathSegLen"));
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitAllocBufferSized(SlotOffset("$fsSize"), SlotOffset("$arrAcc"));
            EmitFsDynStore(sockObjSlot, "_sendBuf", SlotOffset("$arrAcc"));
            MarkLocalLabel(noDrain);
            EmitJmp(decInit);

            MarkLocalLabel(hsDone);
            EmitTlsServerFlushOut(sockObjSlot);
            EmitJmp(pumpDone);

            // ---- decrypt loop ------------------------------------------------
            MarkLocalLabel(toDecrypt);
            EmitJmp(decInit);
            MarkLocalLabel(decInit);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$arrGrowLen"), Rax); // iter = 0
            MarkLocalLabel(decLoop);
            EmitMovRegFromMem(Rax, SlotOffset("$arrGrowLen"));
            EmitCmpRegImm8ForHttp(Rax, 32);
            EmitJccLocal(0x3, decDone);                // jae decDone (budget spent)
            EmitStreamLoadProp(sockObjSlot, "_inBuf", SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovRegFromMemDisp(Rax, Rax, 0);
            EmitMovMemFromReg(SlotOffset("$arrLen"), Rax);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, decDone);                // je decDone (empty)
            // bufs alloc 64 -> $pathDst; desc alloc 16 -> $allElem
            EmitMovRegImm64(Rdx, 64);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$pathDst"), Rax);
            EmitMovRegImm64(Rdx, 16);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$allElem"), Rax);
            // bufs[0] = DATA inBuf; bufs[1..3] = EMPTY (zeroed): Schannel
            // repopulates them on return (header/data/trailer) — the
            // plaintext is found by scanning for SECBUFFER_DATA.
            EmitMovRegFromMem(Rax, SlotOffset("$pathDst"));
            EmitMovRegFromMem(Rcx, SlotOffset("$arrLen"));
            EmitMovMemDispFromReg(0, Rax, Rcx);
            Emit(0x48, 0xC7, 0x40, 0x04); EmitInt32(SecBufferData);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSeg"));
            Emit(0x48, 0x83, 0xC1, 0x10);
            EmitMovMemDispFromReg(8, Rax, Rcx);
            // (bufs[1..3] stay zeroed EMPTY — see above.)
            // desc = {0, 4, bufs}
            EmitMovRegFromMem(Rax, SlotOffset("$allElem"));
            EmitMovRegImm64(Rcx, 4);
            EmitMovMemDispFromReg(4, Rax, Rcx);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathDst"));
            EmitMovMemDispFromReg(8, Rax, Rcx);
            // DecryptMessage(ctx, desc, 0, &qopScratch): MessageSeqNo MUST
            // be 0 — Schannel manages sequencing internally (nonzero fails
            // SEC_E_OUT_OF_SEQUENCE; probe-verified, matches .NET).
            EmitStreamLoadProp(sockObjSlot, "_ctxPtr", SlotOffset("$fsErr"));
            EmitMovRegFromMem(Rcx, SlotOffset("$fsErr"));
            EmitMovRegFromMem(Rdx, SlotOffset("$allElem"));
            EmitXor32(R8);
            EmitLeaRegRspDisp(R9, SlotOffset("$arrAcc")); // &qop scratch (slot itself)
            EmitSubRsp(32);
            EmitBinderCall("DecryptMessage");
            EmitAddRsp(32);
            Emit(0x89, 0xC0);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, decOk);                  // je SEC_E_OK
            Emit(0x3D); EmitInt32(unchecked((int)0x80090318));
            EmitJccLocal(0x4, decDone);                // je SEC_E_INCOMPLETE_MESSAGE
            Emit(0x3D); EmitInt32(0x00090317);
            EmitJccLocal(0x4, decExp);                 // je SEC_I_CONTEXT_EXPIRED
            EmitJmp(decFail);

            MarkLocalLabel(decOk);
            EmitTlsScanDecryptedPlain();
            EmitTlsDeliverPlain(sockObjSlot, SlotOffset("$strBits"));
            EmitIncSlot("$arrGrowLen");
            // Leftover = _inBuf bytes past this record (5 + BE16 length).
            EmitStreamLoadProp(sockObjSlot, "_inBuf", SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovRegFromMemDisp(Rax, Rax, 0);
            EmitMovMemFromReg(SlotOffset("$arrLen"), Rax);     // inLen (reload)
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            Emit(0x48, 0x83, 0xC0, 0x10);                      // payload
            EmitMovzxRegFromMemDisp(Rax, Rax, 3);              // record length (BE word)
            Emit(0x0F, 0xC8);                                  // bswap eax
            Emit(0x48, 0x83, 0xC0, 0x05);                      // + 5-byte header
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);     // recordTotal
            EmitMovRegFromMem(Rcx, SlotOffset("$arrLen"));
            EmitRegReg(0x29, Rcx, Rax);                        // leftoverLen = inLen - recordTotal
            EmitCmpRegImm8ForHttp(Rcx, 0);
            string noLeft = NewLocalLabel("tls-srv-noleft");
            EmitJccLocal(0xC, noLeft);                         // jl -> empty
            EmitMovMemFromReg(SlotOffset("$arrAcc"), Rcx);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            Emit(0x48, 0x83, 0xC0, 0x10);
            EmitMovRegFromMem(Rcx, SlotOffset("$fsSize"));
            EmitRegReg(0x01, Rax, Rcx);                        // payload + recordTotal
            EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
            EmitTlsReplaceBufWithCopy(sockObjSlot, "_inBuf", SlotOffset("$strBits"), SlotOffset("$arrAcc"));
            EmitJmp(decLoop);
            MarkLocalLabel(noLeft);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$arrAcc"), Rax);
            EmitTlsReplaceBufWithCopy(sockObjSlot, "_inBuf", SlotOffset("$strBits"), SlotOffset("$arrAcc"));
            EmitJmp(decLoop);

            MarkLocalLabel(decExp);
            // final plaintext (if any) then graceful EOF close
            EmitTlsScanDecryptedPlain();
            EmitTlsDeliverPlain(sockObjSlot, SlotOffset("$strBits"));
            EmitStreamLoadProp(sockObjSlot, "_endCb", SlotOffset("$concatL"));
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitRegReg(0x85, Rax, Rax);
            string expNoCb = NewLocalLabel("tls-srv-expnocb");
            EmitJccLocal(0x4, expNoCb);
            EmitInvokeHttpHandler(SlotOffset("$concatL"), sockObjSlot, -1, -1);
            MarkLocalLabel(expNoCb);
            EmitTlsServerClose(sockObjSlot);
            EmitTlsUnlinkSocket(sockObjSlot);
            EmitMovRegImm64(Rax, 2);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(sockObjSlot, "_state", SlotOffset("$fsSize"));
            EmitFsDynStore(sockObjSlot, "_svState", SlotOffset("$fsSize"));
            EmitJmp(pumpDone);

            MarkLocalLabel(decFail);
            EmitTlsServerClose(sockObjSlot);
            EmitNetSetError(sockObjSlot, "ECONNRESET", "tls decrypt failed");
            EmitJmp(pumpDone);

            MarkLocalLabel(decDone);
            EmitJmp(hsDone);

            MarkLocalLabel(toHsDone);
            EmitJmp(hsDone);
            MarkLocalLabel(pumpDone);
        }

        /// <summary>Deliver decrypted plaintext at srcPtrSlot[0..$strNum)
        /// to _dataCb as a fresh Buffer (decOk/decExp common tail).</summary>
        private void EmitTlsDeliverPlain(int sockObjSlot, int srcPtrSlot)
        {
            string noPlain = NewLocalLabel("tls-srv-noplain");
            string noCb = NewLocalLabel("tls-srv-plainnocb");
            string loop = NewLocalLabel("tls-srv-plainloop");
            string done = NewLocalLabel("tls-srv-plaindone");
            EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, noPlain);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitAllocBufferSized(SlotOffset("$fsSize"), SlotOffset("$arrRes"));
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$strJ"), Rax);
            MarkLocalLabel(loop);
            EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
            EmitMovRegFromMem(Rcx, SlotOffset("$strNum"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, done);
            EmitMovRegFromMem(Rcx, srcPtrSlot);
            EmitMovRegFromMem(Rdx, SlotOffset("$strJ"));
            EmitLoadByteAtIndex(Rax, Rcx, Rdx);
            EmitMovRegFromMem(Rcx, SlotOffset("$arrRes"));
            Emit(0x48, 0x83, 0xC1, 0x10);
            EmitMovRegFromMem(Rdx, SlotOffset("$strJ"));
            EmitStoreByteAtIndex(Rcx, Rdx, Rax);
            EmitIncSlot("$strJ");
            EmitJmp(loop);
            MarkLocalLabel(done);
            EmitStreamLoadProp(sockObjSlot, "_dataCb", SlotOffset("$concatL"));
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, noCb);
            EmitInvokeHttpHandler(SlotOffset("$concatL"), sockObjSlot, SlotOffset("$arrRes"), -1);
            MarkLocalLabel(noCb);
            MarkLocalLabel(noPlain);
        }

        /// <summary>
        /// Allocates a NUL-terminated wide buffer from a UTF-8 slice of an
        /// existing buffer: result pointer to <paramref name="resultSlot"/>,
        /// char count (without NUL) to $pathSegLen. Two-pass via
        /// MultiByteToWideChar (count first, then convert).
        /// </summary>
        private void EmitTlsWideFromUtf8Slice(int baseSlot, int startSlot, int lenSlot, int resultSlot)
        {
            // charCount = MultiByteToWideChar(65001, 0, src, len, NULL, 0)
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, baseSlot);
            Emit(0x49, 0x83, 0xC0, 0x10);            // payload (r8)
            EmitMovRegFromMem(R9, startSlot);
            EmitRegReg(0x01, R8, R9);                // src = base+16+start
            EmitMovRegFromMem(R9, lenSlot);
            EmitXor32(Rax);
            EmitSubRsp(48);
            EmitMovMemFromReg(32, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(40, Rax);
            EmitBinderCall("MultiByteToWideChar");
            EmitAddRsp(48);
            EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax); // char count (park)
            // alloc (chars+1)*2 bytes
            EmitRegReg(0x89, Rdx, Rax);
            Emit(0x48, 0x83, 0xC2, 0x01);            // chars+1
            Emit(0x48, 0xC1, 0xE2, 0x01);            // *2
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(resultSlot, Rax);
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovMemFromReg(SlotOffset("$concatR"), Rax);
            // convert into buffer
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, baseSlot);
            Emit(0x49, 0x83, 0xC0, 0x10);            // payload (r8)
            EmitMovRegFromMem(R9, startSlot);
            EmitRegReg(0x01, R8, R9);
            EmitMovRegFromMem(R9, lenSlot);
            EmitMovRegFromMem(Rax, SlotOffset("$concatR"));
            EmitMovRegFromMem(R11, SlotOffset("$pathSegLen")); // chars (loaded BEFORE sub: slot offsets are frame-based)
            EmitSubRsp(48);
            EmitMovMemFromReg(32, Rax);
            EmitMovMemFromReg(40, R11);
            EmitBinderCall("MultiByteToWideChar");
            EmitAddRsp(48);
            // NUL-terminate at buf[chars]
            EmitMovRegFromMem(Rcx, SlotOffset("$concatR"));
            EmitMovRegFromMem(Rdx, SlotOffset("$pathSegLen"));
            Emit(0x48, 0xC1, 0xE2, 0x01);            // shl rdx,1
            EmitRegReg(0x01, Rcx, Rdx);
            Emit(0x66, 0xC7, 0x01, 0x00, 0x00);      // mov word [rcx], 0
        }







        /// <summary>
        /// Parses the buffered request head (_sendBuf) and drives WinHTTP:
        /// OpenRequest(method, path, SECURE|cert-flags) → SendRequest
        /// (headers block + buffered body) → ReceiveResponse. On any
        /// failure the socket parks at _state=9 for the driver to deliver
        /// via _errorCb. Slot parks: buf=$arrRes, total=$concatL,
        /// headEnd=$fsSize, lineEnd=$arrIdx, sp1=$strNum2, sp2=$strBits,
        /// methodW=$pathDst, pathW=$allElem, headersW=$fsErr,
        /// headersChars=$arrLen, bodyLen=$arrGrowLen.
        /// </summary>
        private void EmitTlsBeginRequest(int sockObjSlot)
        {
            string failLabel = NewLocalLabel("tls-begin-fail");
            string doneLabel = NewLocalLabel("tls-begin-done");
            string scanHeadLoop = NewLocalLabel("tls-begin-scanhead");
            string scanHeadNext = NewLocalLabel("tls-begin-headnext");
            string scanHeadDone = NewLocalLabel("tls-begin-headdone");
            string scanLineLoop = NewLocalLabel("tls-begin-scanline");
            string scanLineNext = NewLocalLabel("tls-begin-linenext");
            string scanLineDone = NewLocalLabel("tls-begin-linedone");
            string scanSp1Loop = NewLocalLabel("tls-begin-spscan1");
            string scanSp1Next = NewLocalLabel("tls-begin-sp1next");
            string scanSp1Done = NewLocalLabel("tls-begin-sp1done");
            string scanSp2Loop = NewLocalLabel("tls-begin-spscan2");
            string scanSp2Next = NewLocalLabel("tls-begin-sp2next");
            string scanSp2Done = NewLocalLabel("tls-begin-sp2done");
            int iSlot = SlotOffset("$strJ");
            EmitStreamLoadProp(sockObjSlot, "_sendBuf", SlotOffset("$arrRes"));
            EmitMovRegFromMem(Rax, SlotOffset("$arrRes"));
            EmitMovRegFromMemDisp(Rax, Rax, 0);       // total length
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax); // headEnd = total (default)

            // Scan for CRLFCRLF -> headEnd = i+4.
            EmitXor32(Rax);
            EmitMovMemFromReg(iSlot, Rax);
            MarkLocalLabel(scanHeadLoop);
            EmitMovRegFromMem(Rax, iSlot);
            Emit(0x48, 0x83, 0xC0, 0x03);             // i+3
            EmitMovRegFromMem(Rcx, SlotOffset("$concatL"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, scanHeadDone);          // jae done (no terminator; headEnd stays total)
            for (int k = 0; k < 4; k++)
            {
                EmitMovRegFromMem(Rcx, SlotOffset("$arrRes"));
                Emit(0x48, 0x83, 0xC1, 0x10);         // payload base
                EmitMovRegFromMem(Rdx, iSlot);
                if (k > 0) Emit(0x48, 0x83, 0xC2, (byte)k);
                EmitLoadByteAtIndex(Rax, Rcx, Rdx);
                EmitCmpRegImm8ForHttp(Rax, k % 2 == 0 ? 13 : 10);
                EmitJccLocal(0x5, scanHeadNext);      // jne next
            }
            EmitMovRegFromMem(Rax, iSlot);
            Emit(0x48, 0x83, 0xC0, 0x04);             // headEnd = i+4
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitJmp(scanHeadDone);
            MarkLocalLabel(scanHeadNext);
            EmitIncSlot("$strJ");
            EmitJmp(scanHeadLoop);
            MarkLocalLabel(scanHeadDone);

            // Scan first CRLF -> lineEnd ($arrIdx), bounded by headEnd.
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitMovMemFromReg(SlotOffset("$arrIdx"), Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(iSlot, Rax);
            MarkLocalLabel(scanLineLoop);
            EmitMovRegFromMem(Rax, iSlot);
            Emit(0x48, 0x83, 0xC0, 0x01);             // i+1
            EmitMovRegFromMem(Rcx, SlotOffset("$fsSize"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, scanLineDone);          // jae done
            EmitMovRegFromMem(Rcx, SlotOffset("$arrRes"));
            Emit(0x48, 0x83, 0xC1, 0x10);
            EmitMovRegFromMem(Rdx, iSlot);
            EmitLoadByteAtIndex(Rax, Rcx, Rdx);
            EmitCmpRegImm8ForHttp(Rax, 13);
            EmitJccLocal(0x5, scanLineNext);          // jne next
            EmitMovRegFromMem(Rcx, SlotOffset("$arrRes"));
            Emit(0x48, 0x83, 0xC1, 0x10);
            EmitMovRegFromMem(Rdx, iSlot);
            Emit(0x48, 0x83, 0xC2, 0x01);
            EmitLoadByteAtIndex(Rax, Rcx, Rdx);
            EmitCmpRegImm8ForHttp(Rax, 10);
            EmitJccLocal(0x5, scanLineNext);          // jne next
            EmitMovRegFromMem(Rax, iSlot);
            EmitMovMemFromReg(SlotOffset("$arrIdx"), Rax);
            EmitJmp(scanLineDone);
            MarkLocalLabel(scanLineNext);
            EmitIncSlot("$strJ");
            EmitJmp(scanLineLoop);
            MarkLocalLabel(scanLineDone);

            // sp1: first space in [0, lineEnd) -> $strNum2 (default lineEnd).
            EmitMovRegFromMem(Rax, SlotOffset("$arrIdx"));
            EmitMovMemFromReg(SlotOffset("$strNum2"), Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(iSlot, Rax);
            MarkLocalLabel(scanSp1Loop);
            EmitMovRegFromMem(Rax, iSlot);
            EmitMovRegFromMem(Rcx, SlotOffset("$arrIdx"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, scanSp1Done);           // jae done
            EmitMovRegFromMem(Rcx, SlotOffset("$arrRes"));
            Emit(0x48, 0x83, 0xC1, 0x10);
            EmitMovRegFromMem(Rdx, iSlot);
            EmitLoadByteAtIndex(Rax, Rcx, Rdx);
            EmitCmpRegImm8ForHttp(Rax, 32);
            EmitJccLocal(0x5, scanSp1Next);           // jne next
            EmitMovRegFromMem(Rax, iSlot);
            EmitMovMemFromReg(SlotOffset("$strNum2"), Rax);
            EmitJmp(scanSp1Done);
            MarkLocalLabel(scanSp1Next);
            EmitIncSlot("$strJ");
            EmitJmp(scanSp1Loop);
            MarkLocalLabel(scanSp1Done);

            // sp2: next space in (sp1, lineEnd) -> $strBits (default lineEnd).
            EmitMovRegFromMem(Rax, SlotOffset("$arrIdx"));
            EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$strNum2"));
            Emit(0x48, 0x83, 0xC0, 0x01);
            EmitMovMemFromReg(iSlot, Rax);
            MarkLocalLabel(scanSp2Loop);
            EmitMovRegFromMem(Rax, iSlot);
            EmitMovRegFromMem(Rcx, SlotOffset("$arrIdx"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, scanSp2Done);           // jae done
            EmitMovRegFromMem(Rcx, SlotOffset("$arrRes"));
            Emit(0x48, 0x83, 0xC1, 0x10);
            EmitMovRegFromMem(Rdx, iSlot);
            EmitLoadByteAtIndex(Rax, Rcx, Rdx);
            EmitCmpRegImm8ForHttp(Rax, 32);
            EmitJccLocal(0x5, scanSp2Next);           // jne next
            EmitMovRegFromMem(Rax, iSlot);
            EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
            EmitJmp(scanSp2Done);
            MarkLocalLabel(scanSp2Next);
            EmitIncSlot("$strJ");
            EmitJmp(scanSp2Loop);
            MarkLocalLabel(scanSp2Done);

            // methodW = utf16(buf[0, sp1)) -> $pathDst
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
            EmitTlsWideFromUtf8Slice(SlotOffset("$arrRes"), SlotOffset("$pathStart"), SlotOffset("$strNum2"), SlotOffset("$pathDst"));
            // pathW = utf16(buf[sp1+1, sp2)) -> $allElem; len = sp2-sp1-1 -> $strNum
            EmitMovRegFromMem(Rax, SlotOffset("$strNum2"));
            Emit(0x48, 0x83, 0xC0, 0x01);
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
            EmitMovRegFromMem(Rcx, SlotOffset("$strNum2"));
            EmitRegReg(0x29, Rax, Rcx);               // sp2 - sp1
            Emit(0x48, 0x83, 0xE8, 0x01);             // - 1
            EmitMovMemFromReg(SlotOffset("$strNum"), Rax);
            EmitTlsWideFromUtf8Slice(SlotOffset("$arrRes"), SlotOffset("$pathStart"), SlotOffset("$strNum"), SlotOffset("$allElem"));
            // headersW = utf16(buf[lineEnd+2, headEnd-2)) -> $fsErr; len = headEnd-lineEnd-4 -> $strNum
            EmitMovRegFromMem(Rax, SlotOffset("$arrIdx"));
            Emit(0x48, 0x83, 0xC0, 0x02);
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rcx, SlotOffset("$arrIdx"));
            EmitRegReg(0x29, Rax, Rcx);
            Emit(0x48, 0x83, 0xE8, 0x04);
            EmitRegReg(0x85, Rax, Rax);
            string lenOk = NewLocalLabel("tls-begin-lenok");
            EmitJccLocal(0xD, lenOk);                 // jge lenOk
            EmitXor32(Rax);
            MarkLocalLabel(lenOk);
            EmitMovMemFromReg(SlotOffset("$strNum"), Rax);
            EmitTlsWideFromUtf8Slice(SlotOffset("$arrRes"), SlotOffset("$pathStart"), SlotOffset("$strNum"), SlotOffset("$fsErr"));
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen")); // headers char count
            EmitMovMemFromReg(SlotOffset("$arrLen"), Rax);
            // bodyLen = total - headEnd -> $arrGrowLen
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitMovRegFromMem(Rcx, SlotOffset("$fsSize"));
            EmitRegReg(0x29, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$arrGrowLen"), Rax);

            // dwFlags for OpenRequest is SECURE only; the ignore-certificate
            // bits are NOT valid there (WinHttpOpenRequest dwFlags table) —
            // they are applied afterwards via WinHttpSetOption (31).
            EmitMovRegImm64(Rax, WinHttpFlagSecure);
            EmitMovMemFromReg(SlotOffset("$arrAcc"), Rax);
            // WinHttpOpenRequest(connect, method, path, NULL, NULL, NULL, flags)
            EmitStreamLoadProp(sockObjSlot, "_hConnect", SlotOffset("$fsHandle"));
            EmitMovRegFromMem(Rcx, SlotOffset("$fsHandle"));
            EmitMovRegFromMem(Rdx, SlotOffset("$pathDst"));
            EmitMovRegFromMem(R8, SlotOffset("$allElem"));
            EmitXor32(R9);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$arrIdx"), Rax); // stage=1 (open) — parked BEFORE sub (slot offsets are frame-based)
            EmitMovRegFromMem(Rax, SlotOffset("$arrAcc")); // flags (loaded BEFORE sub)
            EmitSubRsp(64);
            EmitMovMemFromReg(48, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);
            EmitMovMemFromReg(40, Rax);
            EmitBinderCall("WinHttpOpenRequest");
            EmitAddRsp(64);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, failLabel);
            EmitMovMemFromReg(SlotOffset("$fsHandle"), Rax);
            EmitFsDynStore(sockObjSlot, "_hRequest", SlotOffset("$fsHandle"));

            // rejectUnauthorized=false: WinHttpSetOption(req, SECURITY_FLAGS=31, &ignoreBits, 4)
            EmitStreamLoadProp(sockObjSlot, "_rejectUnauth", SlotOffset("$concatR"));
            EmitMovRegFromMem(Rax, SlotOffset("$concatR"));
            EmitRegReg(0x85, Rax, Rax);
            string setOptDone = NewLocalLabel("tls-begin-setoptdone");
            EmitJccLocal(0x5, setOptDone);            // jne done (validating)
            EmitMovRegImm64(Rax, WinHttpIgnoreCertErrors);
            EmitMovMemFromReg(SlotOffset("$arrAcc"), Rax); // DWORD scratch (slot holds the bits)
            EmitMovRegFromMem(Rcx, SlotOffset("$fsHandle"));
            EmitMovRegImm64(Rdx, 31);                     // WINHTTP_OPTION_SECURITY_FLAGS
            EmitLeaRegRspDisp(R8, SlotOffset("$arrAcc"));
            EmitMovRegImm64(R9, 4);
            EmitSubRsp(32);
            EmitBinderCall("WinHttpSetOption");
            EmitAddRsp(32);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, failLabel);
            MarkLocalLabel(setOptDone);
            // WinHttpSendRequest(req, headersW, headersChars, bodyPtr, bodyLen, bodyLen, 0)
            EmitMovRegFromMem(Rcx, SlotOffset("$fsHandle"));
            EmitMovRegFromMem(Rdx, SlotOffset("$fsErr"));
            EmitMovRegFromMem(R8, SlotOffset("$arrLen"));
            EmitMovRegFromMem(R9, SlotOffset("$arrRes"));
            Emit(0x49, 0x83, 0xC1, 0x10);             // bodyPtr = buf+16 (r9)
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x01, R9, Rax);                // += headEnd
            EmitMovRegImm64(Rax, 2);
            EmitMovMemFromReg(SlotOffset("$arrIdx"), Rax); // stage=2 (send) — parked BEFORE sub
            EmitMovRegFromMem(Rax, SlotOffset("$arrGrowLen")); // bodyLen (loaded BEFORE sub)
            EmitSubRsp(64);
            EmitMovMemFromReg(32, Rax);
            EmitMovMemFromReg(40, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(48, Rax);
            EmitBinderCall("WinHttpSendRequest");
            EmitAddRsp(64);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, failLabel);

            // WinHttpReceiveResponse(req, NULL)
            EmitMovRegFromMem(Rcx, SlotOffset("$fsHandle"));
            EmitXor32(Rdx);
            EmitMovRegImm64(Rax, 3);
            EmitMovMemFromReg(SlotOffset("$arrIdx"), Rax); // stage=3 (receive) — parked BEFORE sub
            EmitSubRsp(32);
            EmitBinderCall("WinHttpReceiveResponse");
            EmitAddRsp(32);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, failLabel);

            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(sockObjSlot, "_started", SlotOffset("$fsSize"));
            EmitJmp(doneLabel);

            MarkLocalLabel(failLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$arrIdx"));
            Emit(0x48, 0x83, 0xF8, 0x01);
            string stage1 = NewLocalLabel("tls-begin-stage1");
            string stage2 = NewLocalLabel("tls-begin-stage2");
            EmitJccLocal(0x4, stage1);                // je stage1 (open)
            Emit(0x48, 0x83, 0xF8, 0x01);
            EmitJccLocal(0x4, stage2);                // je stage2 (send)
            EmitNetSetError(sockObjSlot, "ECONNRESET", "tls receive failed");
            EmitJmp(doneLabel);
            MarkLocalLabel(stage1);
            EmitNetSetError(sockObjSlot, "ECONNRESET", "tls open failed");
            EmitJmp(doneLabel);
            MarkLocalLabel(stage2);
            EmitNetSetError(sockObjSlot, "ECONNRESET", "tls send failed");
            MarkLocalLabel(doneLabel);
        }


        /// <summary>
        /// Delivers the synthesized response head: WinHttpQueryHeaders
        /// (RAW_HEADERS_CRLF) returns the status line + headers as one
        /// wide block; converting it to a UTF-8 Buffer and feeding it to
        /// _dataCb makes the shared HTTP decoder parse it exactly like a
        /// net-socket head. Slot parks: rawW=$pathDst, sizeScratch=$arrAcc,
        /// chars=$fsSize, bytes=$arrLen, headBuf=$arrRes.
        /// </summary>
        private void EmitTlsDeliverHead(int sockObjSlot)
        {
            string failLabel = NewLocalLabel("tls-head-fail");
            string doneLabel = NewLocalLabel("tls-head-done");
            string noCb = NewLocalLabel("tls-head-nocb");

            // Raw wide headers buffer (32K chars) + DWORD size scratch.
            EmitMovRegImm64(Rdx, 65536);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$pathDst"), Rax);
            EmitAllocRaw(0, 0, 16);
            EmitMovMemFromReg(SlotOffset("$arrAcc"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$arrAcc"));
            EmitMovRegImm64(Rcx, 32768);
            EmitMovMemDispFromReg(0, Rax, Rcx);

            // WinHttpQueryHeaders(req, RAW_HEADERS_CRLF(22), NAME_BY_INDEX, buf, &sizeBytes, NULL)
            EmitStreamLoadProp(sockObjSlot, "_hRequest", SlotOffset("$fsHandle"));
            EmitMovRegFromMem(Rcx, SlotOffset("$fsHandle"));
            EmitMovRegImm64(Rdx, 22);
            EmitMovRegImm64(R8, -1);                    // pwszName = WINHTTP_HEADER_NAME_BY_INDEX
            EmitMovRegFromMem(R9, SlotOffset("$pathDst")); // lpBuffer
            EmitMovRegFromMem(Rax, SlotOffset("$arrAcc")); // &size scratch object (loaded BEFORE subbing)
            EmitSubRsp(48);
            EmitMovMemFromReg(32, Rax);               // lpdwBufferLength = &size
            EmitXor32(Rax);
            EmitMovMemFromReg(40, Rax);               // lpdwIndex = NULL
            EmitBinderCall("WinHttpQueryHeaders");
            EmitAddRsp(48);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, failLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$arrAcc"));
            Emit(0x8B, 0x00);                          // mov eax, [rax] (byte count)
            Emit(0x48, 0xC1, 0xE8, 0x01);              // shr rax, 1 (chars)
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);

            // byteCount = WideCharToMultiByte(65001, 0, raw, chars, NULL, 0, NULL, NULL)
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, SlotOffset("$pathDst"));
            EmitMovRegFromMem(R9, SlotOffset("$fsSize"));
            EmitXor32(Rax);
            EmitSubRsp(64);
            EmitMovMemFromReg(32, Rax);
            EmitMovMemFromReg(40, Rax);
            EmitMovMemFromReg(48, Rax);                 // lpDefaultChar = NULL
            EmitMovMemFromReg(56, Rax);                 // lpUsedDefaultChar = NULL
            EmitBinderCall("WideCharToMultiByte");
            EmitAddRsp(64);
            EmitMovMemFromReg(SlotOffset("$arrLen"), Rax);
            EmitAllocBufferSized(SlotOffset("$arrLen"), SlotOffset("$arrRes"));

            // convert into payload
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, SlotOffset("$pathDst"));
            EmitMovRegFromMem(R9, SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$arrRes"));
            Emit(0x48, 0x83, 0xC0, 0x10);             // payload
            EmitMovRegFromMem(R11, SlotOffset("$arrLen")); // bytes (loaded BEFORE sub)
            EmitSubRsp(64);
            EmitMovMemFromReg(32, Rax);
            EmitMovMemFromReg(40, R11);
            EmitXor32(Rax);
            EmitMovMemFromReg(48, Rax);                 // lpDefaultChar = NULL
            EmitMovMemFromReg(56, Rax);                 // lpUsedDefaultChar = NULL
            EmitBinderCall("WideCharToMultiByte");
            EmitAddRsp(64);

            EmitStreamLoadProp(sockObjSlot, "_dataCb", SlotOffset("$concatL"));
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, noCb);
            EmitInvokeHttpHandler(SlotOffset("$concatL"), sockObjSlot, SlotOffset("$arrRes"), -1);
            MarkLocalLabel(noCb);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(sockObjSlot, "_headSent", SlotOffset("$fsSize"));
            EmitJmp(doneLabel);

            MarkLocalLabel(failLabel);
            EmitNetSetError(sockObjSlot, "ECONNRESET", "tls response headers failed");
            MarkLocalLabel(doneLabel);
        }

        /// <summary>
        /// Read loop for a started tls socket: QueryDataAvailable /
        /// ReadData until EOF (both synchronous in WinHTTP, so this loop
        /// always terminates), delivering each chunk to _dataCb. EOF
        /// fires _endCb and closes/unlinks the socket.
        /// </summary>
        private void EmitTlsReadLoop(int sockObjSlot)
        {
            string loop = NewLocalLabel("tls-read-loop");
            string failLabel = NewLocalLabel("tls-read-fail");
            string eofLabel = NewLocalLabel("tls-read-eof");
            string doneLabel = NewLocalLabel("tls-read-done");
            string noData = NewLocalLabel("tls-read-nodata");
            string noEnd = NewLocalLabel("tls-read-noend");

            MarkLocalLabel(loop);
            // avail = 0; WinHttpQueryDataAvailable(req, &avail@$fsErr)
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsErr"), Rax);
            EmitStreamLoadProp(sockObjSlot, "_hRequest", SlotOffset("$fsHandle"));
            EmitMovRegFromMem(Rcx, SlotOffset("$fsHandle"));
            EmitLeaRegRspDisp(Rdx, SlotOffset("$fsErr"));
            EmitSubRsp(32);
            EmitBinderCall("WinHttpQueryDataAvailable");
            EmitAddRsp(32);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, failLabel);
            EmitLeaRegRspDisp(Rax, SlotOffset("$fsErr"));
            Emit(0x8B, 0x00);                          // mov eax, [rax] (avail)
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, eofLabel);              // avail==0 -> EOF

            EmitAllocBufferSized(SlotOffset("$fsSize"), SlotOffset("$arrRes"));
            // WinHttpReadData(req, buf+16, avail, &read@$concatR)
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$concatR"), Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$fsHandle"));
            EmitMovRegFromMem(Rdx, SlotOffset("$arrRes"));
            Emit(0x48, 0x83, 0xC2, 0x10);             // payload
            EmitMovRegFromMem(R8, SlotOffset("$fsSize"));
            EmitLeaRegRspDisp(R9, SlotOffset("$concatR"));
            EmitSubRsp(32);
            EmitBinderCall("WinHttpReadData");
            EmitAddRsp(32);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, failLabel);
            // header[0] = read count (dword at $concatR slot)
            EmitLeaRegRspDisp(Rax, SlotOffset("$concatR"));
            Emit(0x8B, 0x00);                          // mov eax,[rax]
            EmitMovRegFromMem(Rcx, SlotOffset("$arrRes"));
            EmitMovMemDispFromReg(0, Rcx, Rax);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, eofLabel);              // read==0 -> EOF

            EmitStreamLoadProp(sockObjSlot, "_dataCb", SlotOffset("$concatL"));
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, noData);
            EmitInvokeHttpHandler(SlotOffset("$concatL"), sockObjSlot, SlotOffset("$arrRes"), -1);
            MarkLocalLabel(noData);
            EmitJmp(loop);

            MarkLocalLabel(eofLabel);
            EmitStreamLoadProp(sockObjSlot, "_endCb", SlotOffset("$concatL"));
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, noEnd);
            EmitInvokeHttpHandler(SlotOffset("$concatL"), sockObjSlot, -1, -1);
            MarkLocalLabel(noEnd);
            EmitTlsCloseHandles(sockObjSlot);
            EmitTlsUnlinkSocket(sockObjSlot);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(sockObjSlot, "_started", SlotOffset("$fsSize"));
            EmitFsDynStore(sockObjSlot, "_state", SlotOffset("$fsSize"));
            EmitJmp(doneLabel);

            MarkLocalLabel(failLabel);
            EmitNetSetError(sockObjSlot, "ECONNRESET", "tls read failed");
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Accepted TLS connection (SocketStep accept): builds the
        /// server-side tls socket (TlsSocketMagic) on the accepted raw fd,
        /// non-blocking, linked at blob+168, then invokes the server's
        /// connection callback with it (serveConnection registers the
        /// message handlers; the handshake runs in the pump).</summary>
        private void EmitTlsAcceptSocket(int serverSlotIn, int fdSlot, int sockObjSlot)
        {
            int serverSlot = ArrObjSlot;

            string skipConn = NewLocalLabel("tls-accept-noconncb");
            EmitMovRegFromMem(Rax, serverSlotIn);
            EmitMovMemFromReg(serverSlot, Rax);
            EmitAllocRaw(0, TlsSocketMagic, 32);
            EmitMovMemFromReg(sockObjSlot, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            foreach (string prop in new[] { "_hSession", "_hConnect", "_hRequest", "_started", "_headSent", "_dataCb", "_endCb", "_errorCb", "_errObj", "_hdrLen", "_trlLen", "_outOff", "_svState", "_seqIn", "_seqOut" })
                EmitFsDynStore(sockObjSlot, prop, SlotOffset("$fsSize"));
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(sockObjSlot, "_state", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, fdSlot);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(sockObjSlot, "_fd", SlotOffset("$fsSize"));
            EmitStreamLoadProp(serverSlot, "_credPtr", SlotOffset("$fsSize"));
            EmitFsDynStore(sockObjSlot, "_credPtr", SlotOffset("$fsSize"));
            foreach (string prop in new[] { "_ctxPtr" })
            {
                EmitAllocRaw(0, 0, 16);
                EmitMovMemFromReg(SlotOffset("$arrAcc"), Rax);
                EmitFsDynStore(sockObjSlot, prop, SlotOffset("$arrAcc"));
            }
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            foreach (string prop in new[] { "_inBuf", "_outBuf", "_sendBuf" })
            {
                EmitAllocBufferSized(SlotOffset("$fsSize"), SlotOffset("$arrAcc"));
                EmitFsDynStore(sockObjSlot, prop, SlotOffset("$arrAcc"));
            }
            // ioctlsocket(fd, FIONBIO, &one)
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$arrAcc"), Rax);
            EmitMovRegFromMem(Rcx, fdSlot);
            EmitMovRegImm64(Rdx, Fionbio);
            EmitLeaRegRspDisp(R8, SlotOffset("$arrAcc"));
            EmitSubRsp(32);
            EmitBinderCall("ioctlsocket");
            EmitAddRsp(32);
            EmitTlsLinkSocket(sockObjSlot);
            EmitStreamLoadProp(serverSlot, "_connCb", SlotOffset("$concatL"));
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, skipConn);
            EmitInvokeHttpHandler(SlotOffset("$concatL"), serverSlot, sockObjSlot, -1);
            MarkLocalLabel(skipConn);
        }

        /// <summary>
        /// Epilogue tls pump: walks the blob+168 list once per socket
        /// step — delivers parked errors (state 9), begins buffered
        /// requests, delivers synthesized heads, and reads bodies.
        /// </summary>
        private void EmitTlsProcessSockets()
        {
            int nodePark = ArrTmp2Slot;
            int nextPark = SlotOffset("$arrElem");
            int objPark = SlotOffset("$strArg");
            string loop = NewLocalLabel("tls-proc-loop");
            string doneAll = NewLocalLabel("tls-proc-done");
            string advanceCursor = NewLocalLabel("tls-proc-next");
            string doErr = NewLocalLabel("tls-proc-err");
            string noErrCb = NewLocalLabel("tls-proc-noerrcb");
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 168);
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
            EmitJccLocal(0x4, doErr);                // je doErr
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            Emit(0x48, 0x83, 0xE8, 0x01);            // sub rax, 1
            EmitCmpRegImm8ForHttp(Rax, 0);
            EmitJccLocal(0x5, advanceCursor);        // jne advance (not open)

            // Server-side sockets carry a raw fd: Schannel pump instead.
            EmitStreamLoadProp(objPark, "_fd", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x85, Rax, Rax);
            string clientPath = NewLocalLabel("tls-proc-client");
            EmitJccLocal(0x4, clientPath);           // je client (no fd)
            EmitTlsServerPump(objPark);
            EmitJmp(advanceCursor);
            MarkLocalLabel(clientPath);

            EmitStreamLoadProp(objPark, "_started", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x85, Rax, Rax);
            string startedLabel = NewLocalLabel("tls-proc-started");
            EmitJccLocal(0x5, startedLabel);         // jne started
            // Not started: begin only when a non-empty request is buffered.
            EmitStreamLoadProp(objPark, "_sendBuf", SlotOffset("$arrRes"));
            EmitMovRegFromMem(Rax, SlotOffset("$arrRes"));
            EmitMovRegFromMemDisp(Rax, Rax, 0);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, advanceCursor);        // je advance (nothing buffered)
            EmitTlsBeginRequest(objPark);
            EmitStreamLoadProp(objPark, "_state", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            Emit(0x48, 0x83, 0xE8, 0x01);
            EmitCmpRegImm8ForHttp(Rax, 0);
            EmitJccLocal(0x5, advanceCursor);        // jne advance (failed -> delivered next step)
            MarkLocalLabel(startedLabel);
            EmitStreamLoadProp(objPark, "_headSent", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x85, Rax, Rax);
            string headDone = NewLocalLabel("tls-proc-headdone");
            EmitJccLocal(0x5, headDone);             // jne headDone
            EmitTlsDeliverHead(objPark);
            EmitStreamLoadProp(objPark, "_state", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            Emit(0x48, 0x83, 0xE8, 0x01);
            EmitCmpRegImm8ForHttp(Rax, 0);
            EmitJccLocal(0x5, advanceCursor);        // jne advance (failed)
            MarkLocalLabel(headDone);
            EmitTlsReadLoop(objPark);
            EmitJmp(advanceCursor);

            MarkLocalLabel(doErr);
            EmitStreamLoadProp(objPark, "_errObj", SlotOffset("$concatR"));
            EmitStreamLoadProp(objPark, "_errorCb", SlotOffset("$concatL"));
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, noErrCb);
            EmitInvokeHttpHandler(SlotOffset("$concatL"), objPark, SlotOffset("$concatR"), -1);
            MarkLocalLabel(noErrCb);
            EmitTlsServerClose(objPark);
            EmitTlsCloseHandles(objPark);
            EmitTlsUnlinkSocket(objPark);
            EmitMovRegImm64(Rax, 2);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(objPark, "_state", SlotOffset("$fsSize"));
            MarkLocalLabel(advanceCursor);
            EmitMovRegFromMem(Rax, nextPark);
            EmitMovMemFromReg(nodePark, Rax);
            EmitJmp(loop);
            MarkLocalLabel(doneAll);
        }

        /// <summary>tls.createServer(pfx, passphrase, connectionListener):
        /// Schannel server credential + listener object (TlsServerMagic)
        /// with _connCb/_sock/_port/_listenCb/_credPtr dyn props (net-server
        /// conventions). Credential material: PFX Buffer, PFX file path
        /// string, or (null) the embedded development certificate.
        /// Failures throw a JS Error synchronously (TR-057-B).</summary>
        private void EmitTlsCreateServer(IrInstruction instruction)
        {
            if (linuxMode)
                throw Unsupported("tls.createServer on the Linux target (libssl dynamic linking is not implemented)", instruction);
            if (instruction.Result is null || instruction.Arguments.Count != 3) throw Unsupported(instruction);
            string op = OperationName(instruction);
            int serverSlot = ArrObjSlot;
            string haveBlob = NewLocalLabel("tls-srv-haveblob");
            string bufferLabel = NewLocalLabel("tls-srv-pfxbuffer");
            string notBufferLabel = NewLocalLabel("tls-srv-pfxnotbuffer");
            string fileLabel = NewLocalLabel("tls-srv-pfxfile");
            string embeddedLabel = NewLocalLabel("tls-srv-pfxembedded");
            string throwReadLabel = NewLocalLabel("tls-srv-throwread");
            string throwEmbLabel = NewLocalLabel("tls-srv-throwemb");
            string throwImportLabel = NewLocalLabel("tls-srv-throwimport");
            string throwNoCertLabel = NewLocalLabel("tls-srv-thrownocert");
            string throwCredLabel = NewLocalLabel("tls-srv-throwcred");
            string passStringLabel = NewLocalLabel("tls-srv-passstring");
            string passEmptyLabel = NewLocalLabel("tls-srv-passempty");
            string passDoneLabel = NewLocalLabel("tls-srv-passdone");
            string doneLabel = NewLocalLabel("tls-srv-createdone");
            string readLoopLabel = NewLocalLabel("tls-srv-readloop");
            string readDoneLabel = NewLocalLabel("tls-srv-readdone");

            // Server object + connection callback (net-server pattern).
            LoadIntOperand(instruction.Arguments[2].Operand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            EmitAllocRaw(0, TlsServerMagic, 32);
            EmitMovMemFromReg(serverSlot, Rax);
            EmitFsDynStore(serverSlot, "_connCb", SlotOffset("$concatL"));
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            foreach (string prop in new[] { "_sock", "_port", "_listenCb", "_credPtr" })
                EmitFsDynStore(serverSlot, prop, SlotOffset("$fsSize"));

            // ---- PFX blob acquisition -> blob struct {cbData,pbData} in $fsErr
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            EmitJumpIfNotHeapShaped(embeddedLabel);
            EmitRegReg(0x89, Rcx, Rax);
            Emit(0x48, 0x83, 0xE1, 0x07);
            EmitJccLocal(0x5, notBufferLabel);
            EmitMovRegFromMemDisp(Rcx, Rax, 8);
            EmitMovRegImm64(Rdx, BufferMagic);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, notBufferLabel);         // header8 != BufferMagic
            EmitJmp(bufferLabel);
            MarkLocalLabel(notBufferLabel);
            EmitJumpIfStringLike(fileLabel);           // string-shaped -> file path
            EmitJmp(embeddedLabel);

            // Buffer pfx: blob = { [buf+0], buf+16 }
            MarkLocalLabel(bufferLabel);
            EmitAllocRaw(0, 0, 16);
            EmitMovMemFromReg(SlotOffset("$fsErr"), Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$fsErr"));
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            Emit(0x8B, 0x00);                          // mov eax, [buf] (byte len)
            Emit(0x89, 0x01);                          // mov [rcx], eax (cbData)
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            Emit(0x48, 0x83, 0xC0, 0x10);              // payload
            EmitMovMemDispFromReg(8, Rcx, Rax);
            EmitJmp(haveBlob);

            // File path pfx: read whole file into $arrRes.
            MarkLocalLabel(fileLabel);
            EmitMovRegFromMem(Rcx, SlotOffset("$concatL"));
            Emit(0x48, 0x83, 0xC1, 0x10);              // wide path
            EmitMovRegImm64(Rdx, 0x80000000);          // GENERIC_READ
            EmitMovRegImm64(R8, 3);                    // share read/write
            EmitXor32(R9);
            EmitSubRsp(64);
            EmitMovRegImm64(Rax, 3);                   // OPEN_EXISTING
            EmitMovMemFromReg(32, Rax);
            EmitMovRegImm64(Rax, 0x80);                // FILE_ATTRIBUTE_NORMAL
            EmitMovMemFromReg(40, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(48, Rax);                // template NULL
            EmitBinderCall("CreateFileW");
            EmitAddRsp(64);
            EmitMovMemFromReg(SlotOffset("$fsHandle"), Rax);
            Emit(0x48, 0x83, 0xF8, 0xFF);              // cmp rax, -1
            EmitJccLocal(0x4, throwReadLabel);         // je throw
            EmitAllocRaw(0, 0, 8);
            EmitMovMemFromReg(SlotOffset("$arrAcc"), Rax); // &size (8 bytes)
            EmitMovRegFromMem(Rcx, SlotOffset("$fsHandle"));
            EmitMovRegFromMem(Rdx, SlotOffset("$arrAcc"));
            EmitSubRsp(32);
            EmitBinderCall("GetFileSizeEx");
            EmitAddRsp(32);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, throwReadLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$arrAcc"));
            EmitMovRegFromMemDisp(Rax, Rax, 0);        // file size
            EmitMovMemFromReg(SlotOffset("$arrLen"), Rax);
            EmitAllocBufferSized(SlotOffset("$arrLen"), SlotOffset("$arrRes"));
            EmitAllocRaw(0, 0, 8);
            EmitMovMemFromReg(SlotOffset("$arrAcc"), Rax); // &readBytes
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$strNum"), Rax); // off = 0
            MarkLocalLabel(readLoopLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
            EmitMovRegFromMem(Rcx, SlotOffset("$arrLen"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, readDoneLabel);          // jae done
            EmitMovRegFromMem(Rcx, SlotOffset("$fsHandle"));
            EmitMovRegFromMem(Rdx, SlotOffset("$arrRes"));
            Emit(0x48, 0x83, 0xC2, 0x10);              // payload
            EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
            EmitRegReg(0x01, Rdx, Rax);                // + off
            EmitMovRegFromMem(Rax, SlotOffset("$arrLen"));
            EmitMovRegFromMem(R8, SlotOffset("$strNum"));
            EmitRegReg(0x29, Rax, R8);                 // remaining
            EmitRegReg(0x89, R8, Rax);
            EmitMovRegFromMem(R9, SlotOffset("$arrAcc")); // readBytes block ptr (value, pre-sub load)
            EmitSubRsp(48);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);                // overlapped NULL
            EmitBinderCall("ReadFile");
            EmitAddRsp(48);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, readDoneLabel);          // je done (read fail: import judges)
            EmitMovRegFromMem(Rax, SlotOffset("$arrAcc"));
            Emit(0x8B, 0x00);                          // readBytes dword
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, readDoneLabel);          // je done
            EmitMovRegFromMem(Rcx, SlotOffset("$strNum"));
            EmitRegReg(0x01, Rcx, Rax);
            EmitMovMemFromReg(SlotOffset("$strNum"), Rcx);
            EmitJmp(readLoopLabel);
            MarkLocalLabel(readDoneLabel);
            EmitMovRegFromMem(Rcx, SlotOffset("$fsHandle"));
            EmitSubRsp(32);
            EmitBinderCall("CloseHandle");
            EmitAddRsp(32);
            EmitAllocRaw(0, 0, 16);
            EmitMovMemFromReg(SlotOffset("$fsErr"), Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$fsErr"));
            EmitMovRegFromMem(Rax, SlotOffset("$arrLen"));
            Emit(0x89, 0x01);                          // mov [rcx], eax (cbData)
            EmitMovRegFromMem(Rax, SlotOffset("$arrRes"));
            Emit(0x48, 0x83, 0xC0, 0x10);
            EmitMovMemDispFromReg(8, Rcx, Rax);
            EmitJmp(haveBlob);

            // Embedded dev certificate: base64 (wide->narrow) -> PFX bytes.
            MarkLocalLabel(embeddedLabel);
            EmitAllocRaw(0, 0, 8);
            EmitMovMemFromReg(SlotOffset("$arrAcc"), Rax); // &cbNeeded
            EmitAllocRaw(0, 0, 8);
            EmitMovMemFromReg(SlotOffset("$strNum"), Rax); // &skip
            // narrowLen = WideCharToMultiByte(65001,0,wide,len,NULL,0,NULL,NULL) -> $arrLen
            EmitLeaString(R8, internStringBlob(DevCertBase64));
            Emit(0x49, 0x83, 0xC0, 0x10);              // r8 = wide payload
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitMovRegImm64(R9, DevCertBase64.Length);
            EmitXor32(Rax);
            EmitSubRsp(64);
            EmitMovMemFromReg(32, Rax);
            EmitMovMemFromReg(40, Rax);
            EmitMovMemFromReg(48, Rax);
            EmitMovMemFromReg(56, Rax);
            EmitBinderCall("WideCharToMultiByte");
            EmitAddRsp(64);
            EmitMovMemFromReg(SlotOffset("$arrLen"), Rax); // narrow byte count
            EmitMovMemFromReg(SlotOffset("$strBits"), Rax); // park narrowLen (survives cbNeeded reuse of $arrLen)
            EmitAllocBufferSized(SlotOffset("$arrLen"), SlotOffset("$arrRes")); // narrow buf (header0=len)
            // WideCharToMultiByte(..., narrowBuf+16, narrowLen, NULL, NULL)
            EmitLeaString(R8, internStringBlob(DevCertBase64));
            Emit(0x49, 0x83, 0xC0, 0x10);
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitMovRegImm64(R9, DevCertBase64.Length);
            EmitMovRegFromMem(Rax, SlotOffset("$arrRes"));
            Emit(0x48, 0x83, 0xC0, 0x10);              // payload
            EmitMovRegFromMem(R11, SlotOffset("$arrLen")); // narrowLen (pre-sub load)
            EmitSubRsp(64);
            EmitMovMemFromReg(32, Rax);
            EmitMovMemFromReg(40, R11);
            EmitXor32(Rax);
            EmitMovMemFromReg(48, Rax);
            EmitMovMemFromReg(56, Rax);
            EmitBinderCall("WideCharToMultiByte");
            EmitAddRsp(64);
            // CryptStringToBinaryA(narrow, narrowLen, BASE64, NULL, &cb, &skip) count
            EmitMovRegFromMem(Rcx, SlotOffset("$arrRes"));
            Emit(0x48, 0x83, 0xC1, 0x10);              // narrow payload
            EmitMovRegFromMem(Rdx, SlotOffset("$arrLen"));
            EmitMovRegImm64(R8, 1);                    // CRYPT_STRING_BASE64
            EmitXor32(R9);
            EmitMovRegFromMem(Rax, SlotOffset("$arrAcc")); // &cb (pre-sub load)
            EmitSubRsp(64);
            EmitMovMemFromReg(32, Rax);
            EmitMovRegFromMemDisp(Rax, Rsp, SlotOffset("$strNum") + 64);
            EmitMovMemFromReg(40, Rax);                // &skip
            EmitMovMemFromReg(48, Rax);
            EmitMovMemFromReg(56, Rax);
            EmitBinderCall("CryptStringToBinaryA");
            EmitAddRsp(64);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, throwEmbLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$arrAcc"));
            EmitMovRegFromMemDisp(Rax, Rax, 0);        // cbNeeded
            EmitMovMemFromReg(SlotOffset("$arrLen"), Rax);
            // NOTE: $arrRes currently holds the narrow buffer; allocate PFX into $pathSeg.
            EmitAllocBufferSized(SlotOffset("$arrLen"), SlotOffset("$pathSeg"));
            // CryptStringToBinaryA(narrow, narrowLen, BASE64, pfxBuf+16, &cb, &skip)
            EmitMovRegFromMem(Rcx, SlotOffset("$arrRes"));
            Emit(0x48, 0x83, 0xC1, 0x10);
            EmitMovRegFromMem(Rdx, SlotOffset("$strBits")); // narrowLen
            EmitMovRegImm64(R8, 1);
            EmitMovRegFromMem(R9, SlotOffset("$pathSeg"));
            Emit(0x49, 0x83, 0xC1, 0x10);              // payload
            EmitMovRegFromMem(Rax, SlotOffset("$arrAcc"));
            EmitSubRsp(64);
            EmitMovMemFromReg(32, Rax);
            EmitMovRegFromMemDisp(Rax, Rsp, SlotOffset("$strNum") + 64);
            EmitMovMemFromReg(40, Rax);
            EmitMovMemFromReg(48, Rax);
            EmitMovMemFromReg(56, Rax);
            EmitBinderCall("CryptStringToBinaryA");
            EmitAddRsp(64);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, throwEmbLabel);
            EmitAllocRaw(0, 0, 16);
            EmitMovMemFromReg(SlotOffset("$fsErr"), Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$fsErr"));
            EmitMovRegFromMem(Rax, SlotOffset("$arrAcc"));
            Emit(0x8B, 0x00);                          // mov eax, [cb] (written bytes)
            Emit(0x89, 0x01);                          // mov [rcx], eax
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            Emit(0x48, 0x83, 0xC0, 0x10);
            EmitMovMemDispFromReg(8, Rcx, Rax);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$arrGrowLen"), Rax); // embedded-flag = 1 (dev password applies)
            EmitJmp(haveBlob);

            // ---- passphrase wide ptr -> $arrTmp2
            MarkLocalLabel(haveBlob);
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            EmitJumpIfNotHeapShaped(passEmptyLabel);
            EmitJumpIfStringLike(passStringLabel);
            EmitJmp(passEmptyLabel);
            MarkLocalLabel(passStringLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            Emit(0x48, 0x83, 0xC0, 0x10);
            EmitMovMemFromReg(SlotOffset("$arrTmp2"), Rax);
            EmitJmp(passDoneLabel);
            MarkLocalLabel(passEmptyLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$arrGrowLen"));
            EmitRegReg(0x85, Rax, Rax);
            string passDev = NewLocalLabel("tls-srv-passdev");
            EmitJccLocal(0x5, passDev);                // jne dev (embedded cert)
            EmitLeaString(Rax, internStringBlob(""));
            Emit(0x48, 0x83, 0xC0, 0x10);
            EmitMovMemFromReg(SlotOffset("$arrTmp2"), Rax);
            EmitJmp(passDoneLabel);
            MarkLocalLabel(passDev);
            EmitLeaString(Rax, internStringBlob("tsexe-dev"));
            Emit(0x48, 0x83, 0xC0, 0x10);
            EmitMovMemFromReg(SlotOffset("$arrTmp2"), Rax);
            MarkLocalLabel(passDoneLabel);

            // PFXImportCertStore(&blob@$fsErr, password@$arrTmp2, 0) -> store $arrAcc
            EmitMovRegFromMem(Rcx, SlotOffset("$fsErr"));
            EmitMovRegFromMem(Rdx, SlotOffset("$arrTmp2"));
            EmitXor32(R8);
            EmitSubRsp(32);
            EmitBinderCall("PFXImportCertStore");
            EmitAddRsp(32);
            EmitMovMemFromReg(SlotOffset("$arrAcc"), Rax);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, throwImportLabel);

            // CertEnumCertificatesInStore(store, NULL) -> certCtx $arrRes
            EmitMovRegFromMem(Rcx, SlotOffset("$arrAcc"));
            EmitXor32(Rdx);
            EmitSubRsp(32);
            EmitBinderCall("CertEnumCertificatesInStore");
            EmitAddRsp(32);
            EmitMovMemFromReg(SlotOffset("$arrRes"), Rax);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, throwNoCertLabel);

            // paCred[1] = { certCtx } alloc 8 -> $arrTmp
            EmitAllocRaw(0, 0, 8);
            EmitMovMemFromReg(SlotOffset("$arrTmp"), Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$arrRes"));
            EmitMovMemDispFromReg(0, Rax, Rcx);

            // SCHANNEL_CRED alloc 128 -> $fsErr (blob struct dead): dwVersion=4, cCreds=1, paCred
            EmitMovRegImm64(Rdx, 128);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$fsErr"), Rax);
            Emit(0xC7, 0x00); EmitInt32(4);            // [cred] dwVersion = SCHANNEL_CRED_VERSION
            Emit(0x48, 0xC7, 0x40, 0x04); EmitInt32(1); // [cred+4] cCreds = 1
            EmitMovRegFromMem(Rcx, SlotOffset("$arrTmp"));
            EmitMovMemDispFromReg(8, Rax, Rcx);        // paCred

            // cred handle alloc 16 -> $arrRes
            EmitAllocRaw(0, 0, 16);
            EmitMovMemFromReg(SlotOffset("$arrRes"), Rax);

            // AcquireCredentialsHandleW(NULL, L"Schannel", SECPKG_CRED_INBOUND=2, NULL,
            //   credStruct, NULL, NULL, credHandle, NULL)
            EmitXor32(Rcx);
            EmitLeaString(Rdx, internStringBlob("Schannel"));
            Emit(0x48, 0x83, 0xC2, 0x10);
            EmitMovRegImm64(R8, 1);                    // SECPKG_CRED_INBOUND
            EmitXor32(R9);
            EmitMovRegFromMem(Rax, SlotOffset("$fsErr")); // credStruct (pre-sub load)
            EmitSubRsp(80);
            EmitMovMemFromReg(32, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(40, Rax);
            EmitMovMemFromReg(48, Rax);
            EmitMovRegFromMemDisp(Rax, Rsp, SlotOffset("$arrRes") + 80);
            EmitMovMemFromReg(56, Rax);                // credHandle
            EmitXor32(Rax);
            EmitMovMemFromReg(64, Rax);                // expiry NULL
            EmitBinderCall("AcquireCredentialsHandleW");
            EmitAddRsp(80);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, throwCredLabel);         // jne throw (status != 0)

            EmitFsDynStore(serverSlot, "_credPtr", SlotOffset("$arrRes"));
            EmitMovRegFromMem(Rax, serverSlot);
            EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            EmitJmp(doneLabel);

            MarkLocalLabel(throwReadLabel);
            EmitTlsThrowError("ENOENT", "tls.createServer: cannot read pfx file");
            MarkLocalLabel(throwEmbLabel);
            EmitTlsThrowError("EINVAL", "tls.createServer: embedded development certificate unavailable");
            MarkLocalLabel(throwImportLabel);
            EmitTlsThrowError("EINVAL", "tls.createServer: invalid PFX credential material (bad data or passphrase)");
            MarkLocalLabel(throwNoCertLabel);
            EmitTlsThrowError("EINVAL", "tls.createServer: no certificate found in credential material");
            MarkLocalLabel(throwCredLabel);
            EmitTlsThrowError("EINVAL", "tls.createServer: AcquireCredentialsHandle failed");
            MarkLocalLabel(doneLabel);
        }

    }
}
