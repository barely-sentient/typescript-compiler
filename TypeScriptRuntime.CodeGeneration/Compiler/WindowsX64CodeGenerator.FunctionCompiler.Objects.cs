// <summary>
// WindowsX64CodeGenerator.FunctionCompiler.Objects.cs — allocation & dynamic objects
//
// Part of the FunctionCompiler partial class: heap allocation (objects,
// arrays, closures, cells), the dyn-map find/store machinery, member and
// index load/store, accessor receivers, Object.keys, and object spread.
// The layout invariants documented here (16-byte headers, dynHead/proto
// trailing slots, capacity markers) are the contract every other emitter
// relies on — read this file first.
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
        private void EmitAllocate(IrInstruction instruction)
        {
            if (instruction.Result is null) throw Unsupported(instruction);
            AllocLayout layout = _regLayouts.GetValueOrDefault(instruction.Result)
                ?? throw Unsupported(instruction);
            int headerCount = layout.IsArray ? instruction.ElementCount : layout.Fields.Count;
            // Objects carry two extra trailing slots after the declared fields:
            // dynamic-property map head and prototype pointer (TR-037).
            int totalSize = 16 + layout.Capacity * 8 + (layout.IsArray ? 0 : 16);

            if (layout.IsArray)
            {
                // Reserve-backed array (residual cleanup): reserve the growth
                // arena up front, commit only the pages the initial capacity
                // needs. Growth commits more pages in place (header[8] negated
                // marks reserved blocks), so aliases never stale.
                EmitXor32(Rcx);
                EmitMovRegImm64(Rdx, 16 + ArrayReserveElems * 8);
                Emit(0x41, 0xB8); EmitInt32(0x2000);                                   // r8d = MEM_RESERVE
                Emit(0x41, 0xB9); EmitInt32(0x01);                                     // r9d = PAGE_NOACCESS
                EmitCallVirtualAllocRaw();
                EmitMovMemFromReg(ArrObjSlot, Rax);
                EmitMovRegImm64(Rdx, layout.Capacity);
                Emit(0x48, 0xC1, 0xE2, 0x03);                                          // shl rdx, 3
                Emit(0x48, 0x83, 0xC2, 0x10);                                          // add rdx, 16
                Emit(0x48, 0x81, 0xC2); EmitInt32(4095);                               // add rdx, 4095
                Emit(0x48, 0x81, 0xE2); EmitInt32(-4096);                              // and rdx, -4096
                EmitMovRegFromMem(Rcx, ArrObjSlot);
                Emit(0x41, 0xB8); EmitInt32(0x1000);                                   // r8d = MEM_COMMIT
                Emit(0x41, 0xB9); EmitInt32(0x04);                                     // r9d = PAGE_READWRITE
                EmitCallVirtualAllocRaw();
                EmitMovRegFromMem(Rax, ArrObjSlot);
            }
            else
            {
                EmitXor32(Rcx);                                                        // rcx = 0 (lpAddress)
                EmitMovRegImm64(Rdx, totalSize);                                       // rdx = size
                Emit(0x41, 0xB8); EmitInt32(0x3000);                                   // r8d = MEM_COMMIT|MEM_RESERVE
                Emit(0x41, 0xB9); EmitInt32(0x40);                                     // r9d = PAGE_READWRITE
                EmitCallVirtualAllocRaw();
            }

            Emit(0x48, 0xC7, 0x00); EmitInt32(headerCount);                            // mov qword [rax], count
            // Zero-field objects report capacity 1 so they never look like empty
            // strings to the dynamic-lookup guard (header[8] == 2*header[0]).
            // Reserved arrays store the negated capacity as their marker.
            int headerCapacity = layout.IsArray ? -layout.Capacity : Math.Max(1, layout.Capacity);
            Emit(0x48, 0xC7, 0x40, 0x08); EmitInt32(headerCapacity);                   // mov qword [rax+8], capacity
            // Class instances: proto slot = prototype object from the class cell,
            // lazily allocating and publishing it when still null (TR-037).
            if (!layout.IsArray && instruction.Name is { } protoSlotName
                && EnvFieldIndex(protoSlotName) >= 0)
            {
                string skipLabel = NewLocalLabel("proto-skip");
                string haveLabel = NewLocalLabel("proto-have");
                EmitMovMemFromReg(DynObjSlot, Rax);                                    // preserve instance
                if (_slotOffsets.TryGetValue("$envSelf", out int protoEnvOff))
                {
                    EmitMovRegFromMem(Rcx, protoEnvOff);
                }
                else
                {
                    // Legacy (no-env) functions: read the owning module's
                    // prototype cell from the shared global env (P3.13).
                    EmitLeaString(Rcx, 0);
                    EmitMovRegFromMemDisp(Rcx, Rcx, 56);                               // global env or 0
                    EmitRegReg(0x85, Rcx, Rcx);
                    EmitJccLocal(0x4, skipLabel);                                      // je skip (no global env)
                }
                EmitMovRegFromMemDisp(Rcx, Rcx, 16 + EnvFieldIndex(protoSlotName) * 8); // cell
                EmitRegReg(0x85, Rcx, Rcx);
                EmitJccLocal(0x4, skipLabel);                                          // je skip (no cell)
                EmitMovRegFromMemDisp(Rdx, Rcx, 16);                                   // proto object
                EmitRegReg(0x85, Rdx, Rdx);
                EmitJccLocal(0x5, haveLabel);                                          // jne have
                EmitMovMemFromReg(DynNodeSlot, Rcx);                                   // preserve cell
                EmitAllocRaw(0, 0, 32);                                                // new prototype
                EmitMovRegFromMem(Rcx, DynNodeSlot);
                EmitMovMemDispFromReg(16, Rcx, Rax);                                   // publish
                EmitRegReg(0x89, Rdx, Rax);
                MarkLocalLabel(haveLabel);
                EmitMovRegFromMem(Rax, DynObjSlot);
                EmitMovMemDispFromReg(16 + (layout.Capacity + 1) * 8, Rax, Rdx);
                MarkLocalLabel(skipLabel);
            }
            EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
        }

        private int EnvFieldIndex(string name)
        {
            for (int i = 0; i < envFields.Count; i++)
                if (envFields[i] == name) return i;
            return -1;
        }

        private static int FieldIndex(AllocLayout layout, string name)
        {
            for (int i = 0; i < layout.Fields.Count; i++)
                if (layout.Fields[i] == name) return i;
            return -1;
        }

        private AllocLayout RequireLayout(IrInstruction instruction, IrOperand obj, bool wantArray, string fieldName)
        {
            AllocLayout? layout = OperandLayout(obj);
            if (layout is null || layout.IsArray != wantArray)
                throw Unsupported($"{OperationName(instruction)} on a value without a known {(wantArray ? "array" : "object")} layout", instruction);
            if (!wantArray && !layout.Fields.Contains(fieldName))
                throw Unsupported($"{instruction.Opcode} '{fieldName}' outside the allocated object layout", instruction);
            return layout;
        }

        private int DynObjSlot => SlotOffset("$dynObj");
        private int DynKeySlot => SlotOffset("$dynKey");
        private int DynNodeSlot => SlotOffset("$dynNode");
        private int DynValueSlot => SlotOffset("$dynValue");

        /// <summary>rax = prototype object for a class slot name, lazily allocating
        /// and publishing an empty prototype when the cell is still null
        /// (function-as-constructor prototypes, TR-037).</summary>
        private void EmitLoadProtoObject(string slotName)
        {
            if (!_slotOffsets.TryGetValue("$envSelf", out int envOff))
                throw Unsupported($"prototype load for '{slotName}' without an environment slot", null);
            string allocLocalLabel = NewLocalLabel("proto-obj-alloc-local");
            string allocGlobalLabel = NewLocalLabel("proto-obj-alloc-global");
            string globalLabel = NewLocalLabel("proto-obj-global");
            string syncLabel = NewLocalLabel("proto-obj-sync");
            string rememberLabel = NewLocalLabel("proto-obj-remember");
            string doneLabel = NewLocalLabel("proto-obj-done");
            int fieldDisp = 16 + EnvFieldIndex(slotName) * 8;
            EmitMovRegFromMem(Rax, envOff);
            EmitMovRegFromMemDisp(Rcx, Rax, fieldDisp); // local cell
            EmitMovMemFromReg(DynNodeSlot, Rcx);       // park local cell (or 0)
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, globalLabel);            // je global (no local cell)
            EmitMovRegFromMemDisp(Rax, Rcx, 16);       // cell.value
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, doneLabel);              // jne done (exists)
            // Local cell exists but is empty. Another module may own the
            // prototype in the global env cell (imported classes): consult
            // it, and whichever prototype wins is synced back into the
            // local cell so later loads in this env agree (residual cleanup).
            MarkLocalLabel(globalLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rdx, Rax, 56);       // global env or 0
            EmitRegReg(0x85, Rdx, Rdx);
            EmitJccLocal(0x4, allocLocalLabel);        // je allocLocal (no global env)
            EmitMovRegFromMemDisp(Rcx, Rdx, fieldDisp); // global cell
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, allocLocalLabel);        // je allocLocal (no global cell)
            EmitMovRegFromMemDisp(Rax, Rcx, 16);       // global cell.value
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, syncLabel);              // jne sync (module-owned proto in rax, cell in rcx)
            EmitJmp(allocGlobalLabel);                 // global cell empty: allocate there too
            MarkLocalLabel(allocLocalLabel);
            EmitAllocRaw(0, 0, 32);                    // empty proto with dyn+proto slots
            EmitMovRegFromMem(Rcx, DynNodeSlot);       // local cell (or 0)
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, doneLabel);              // je done (nowhere to publish)
            EmitMovMemDispFromReg(16, Rcx, Rax);       // cell.value = new proto
            EmitJmp(doneLabel);
            MarkLocalLabel(allocGlobalLabel);
            EmitMovMemFromReg(SlotOffset("$concatL"), Rcx); // park global cell across alloc
            EmitAllocRaw(0, 0, 32);
            EmitMovRegFromMem(Rcx, SlotOffset("$concatL"));
            EmitMovMemDispFromReg(16, Rcx, Rax);       // global cell.value = new proto
            MarkLocalLabel(syncLabel);                 // rax = proto, rcx = global cell
            EmitMovRegFromMem(Rdx, DynNodeSlot);       // local cell (or 0)
            EmitRegReg(0x85, Rdx, Rdx);
            EmitJccLocal(0x4, rememberLabel);          // je remember (adopt global cell pointer)
            EmitRegReg(0x39, Rdx, Rcx);
            EmitJccLocal(0x4, doneLabel);              // je done (shared cell already)
            EmitMovMemDispFromReg(16, Rdx, Rax);       // local cell.value = proto
            EmitJmp(doneLabel);
            MarkLocalLabel(rememberLabel);
            EmitMovRegFromMem(Rdx, envOff);
            EmitMovMemDispFromReg(fieldDisp, Rdx, Rcx); // env.field = global cell
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Resolve an object operand into $dynObj: class references resolve
        /// to their prototype object, everything else loads the value.</summary>
        private void EmitResolveDynObject(IrOperand operand, string operation)
        {
            if (operand.Kind == IrOperandKind.FunctionReference
                && protoSlotByClass.TryGetValue(operand.Name!, out string? slotName))
                EmitLoadProtoObject(slotName);
            else
                LoadIntOperand(operand, Rax, operation);
            EmitMovMemFromReg(DynObjSlot, Rax);
        }

        /// <summary>rcx = qword index of the dyn-map slot (headerCount+2) or proto
        /// slot (headerCount+3) for scale-8 addressing; rax = object (preserved).</summary>
        private void EmitRuntimeDynDisp(bool proto)
        {
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            Emit(0x48, 0x83, 0xC1, proto ? (byte)3 : (byte)2); // add rcx, 2 or 3
        }

        /// <summary>Branch to eqLabel when $dynNode's key string-equals $dynKey, else neLabel.</summary>
        private void EmitDynKeyEquals(string eqLabel, string neLabel)
        {
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 16);       // node key
            EmitMovRegFromMemDisp(Rcx, Rax, 0);        // lenA
            EmitMovRegFromMem(Rdx, DynKeySlot);
            EmitMovRegFromMemDisp(R8, Rdx, 0);         // lenB
            EmitRegReg(0x39, Rcx, R8);                 // cmp rcx, r8
            EmitJccLocal(0x5, neLabel);                // jne ne
            EmitRegReg(0x01, Rcx, Rcx);                // byte count
            EmitRegReg(0x89, Rsi, Rax);
            Emit(0x48, 0x83, 0xC6, 0x10);              // add rsi, 16
            EmitRegReg(0x89, Rdi, Rdx);
            Emit(0x48, 0x83, 0xC7, 0x10);              // add rdi, 16
            Emit(0xF3, 0xA6);                          // repe cmpsb
            EmitJccLocal(0x4, eqLabel);                // je eq
            EmitJmp(neLabel);
        }

        /// <summary>Branch to eqLabel when $dynKey string-equals the given literal.</summary>
        private void EmitKeyEqualsLiteral(string literal, string eqLabel, string neLabel)
        {
            EmitMovRegFromMem(Rax, DynKeySlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovRegImm64(Rdx, literal.Length);
            EmitRegReg(0x39, Rcx, Rdx);                // cmp rcx, rdx
            EmitJccLocal(0x5, neLabel);                // jne ne
            EmitRegReg(0x01, Rcx, Rcx);
            EmitRegReg(0x89, Rsi, Rax);
            Emit(0x48, 0x83, 0xC6, 0x10);              // add rsi, 16
            EmitLeaString(Rdi, internStringBlob(literal));
            Emit(0x48, 0x83, 0xC7, 0x10);              // add rdi, 16
            Emit(0xF3, 0xA6);                          // repe cmpsb
            EmitJccLocal(0x4, eqLabel);                // je eq
            EmitJmp(neLabel);
        }

        /// <summary>Jump to missLabel when rax looks like a runtime string
        /// (byteLength == 2*charLength and a NUL terminator at the data end),
        /// so dynamic lookup never treats string data as map nodes (TR-037).</summary>
        private void EmitJumpIfStringLike(string missLabel)
        {
            string notStringLabel = NewLocalLabel("dyn-not-string");
            EmitMovRegFromMemDisp(Rdx, Rax, 8);        // byte length
            EmitMovRegFromMemDisp(Rcx, Rax, 0);        // char length
            EmitRegReg(0x89, R8, Rcx);                 // mov r8, rcx
            EmitRegReg(0x01, R8, R8);                  // add r8, r8 (2*len)
            EmitRegReg(0x39, Rdx, R8);                 // cmp rdx, r8
            EmitJccLocal(0x5, notStringLabel);         // jne notString
            EmitLoadCharWord(Rdx, Rax, Rcx);           // word at data[len]
            EmitCmpDxImm8(0);
            EmitJccLocal(0x4, missLabel);              // je miss (string-like)
            MarkLocalLabel(notStringLabel);
        }

        /// <summary>Guard $dynObj for dynamic lookup: null, non-pointer values and
        /// (optionally) strings miss without dereferencing garbage (TR-037).</summary>
        private void EmitDynGuard(string missLabel, bool mayBeString)
        {
            EmitMovRegFromMem(Rax, DynObjSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, missLabel);              // je miss (null)
            EmitJumpIfNotPromiseLike(missLabel);
            if (mayBeString) EmitJumpIfStringLike(missLabel);
            // Buffers are not dynamic objects: their header[0] is a byte
            // length, and reading a dyn-map slot at that index would
            // dereference adjacent allocations (TR-043).
            EmitMovRegFromMemDisp(Rcx, Rax, 8);
            EmitMovRegImm64(Rdx, BufferMagic);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x4, missLabel);              // je miss (buffer)
            // Arrays are not dynamic objects either: header[0]=count and
            // header[8]=capacity (>= 16, or negative when reserve-backed),
            // while dyn/layout objects keep header[8] <= header[0] < 16 or
            // header[8] == header[0]. Walking an array reads element[count]
            // (adjacent allocation) as a dyn node and faults (layered-SDK
            // http: split().length inside parseHeaders).
            string notArrayLabel = NewLocalLabel("dyn-notarray");
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x8, missLabel);              // js miss (reserve-backed array)
            EmitCmpRegImm8ForHttp(Rcx, 16);
            EmitJccLocal(0x2, notArrayLabel);          // jb notArray (small header8)
            // Magic-header objects (sockets, promises, streams) carry huge
            // header8 values; array capacities stay below 4G elements.
            EmitMovRegImm64(Rdx, 0x100000000);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x3, notArrayLabel);          // jae notArray (magic header)
            EmitMovRegFromMemDisp(Rdx, Rax, 0);
            EmitRegReg(0x39, Rdx, Rcx);
            EmitJccLocal(0x2, missLabel);              // jb miss (count < capacity)
            MarkLocalLabel(notArrayLabel);
        }

        /// <summary>Jump to notHeapLabel unless rax is a non-null pointer at/above
        /// the heap range (VirtualAlloc blocks and the interned string blob; blob
        /// strings are not 8-aligned, so no alignment requirement). Checked before
        /// any deref; values are untagged so small integers must never dereference.</summary>
        private void EmitJumpIfNotHeapShaped(string notHeapLabel, long minHeap = 0x10000)
        {
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, notHeapLabel);             // je not (null)
            EmitMovRegImm64(Rcx, minHeap);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x2, notHeapLabel);             // jb not (below heap range)
        }

        /// <summary>Jump to notStringLabel unless rax is string-shaped (heap pointer
        /// with header[8] == 2*header[0] and a plausible char length).</summary>
        private void EmitJumpIfNotStringShaped(string notStringLabel, long minHeap = 0x10000)
        {
            EmitJumpIfNotHeapShaped(notStringLabel, minHeap);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);          // char length
            EmitMovRegImm64(Rdx, 0x100000);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x3, notStringLabel);           // jae not (implausible length)
            EmitMovRegFromMemDisp(Rdx, Rax, 8);          // byte length
            EmitRegReg(0x01, Rcx, Rcx);                  // chars*2
            EmitRegReg(0x39, Rdx, Rcx);
            EmitJccLocal(0x5, notStringLabel);           // jne not (header mismatch)
        }

        /// <summary>Search $dynObj's dynamic map, then its prototype chain.
        /// $dynNode = found node or 0. $dynObj ends at the last object searched.</summary>
        private void EmitDynFindChain(bool mayBeString = false)
        {
            string objLoop = NewLocalLabel("dyn-obj-loop");
            string nodeLoop = NewLocalLabel("dyn-node-loop");
            string nextNode = NewLocalLabel("dyn-next-node");
            string nextObj = NewLocalLabel("dyn-next-obj");
            string found = NewLocalLabel("dyn-found");
            string done = NewLocalLabel("dyn-done");
            EmitXor32(Rax);
            EmitMovMemFromReg(DynNodeSlot, Rax);
            EmitDynGuard(done, mayBeString);
            MarkLocalLabel(objLoop);
            EmitMovRegFromMem(Rax, DynObjSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, done);                   // je done (null object; node==0)
            EmitRuntimeDynDisp(false);
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 0);
            EmitMovMemFromReg(DynNodeSlot, Rdx);
            MarkLocalLabel(nodeLoop);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, nextObj);                // je nextObj (map exhausted)
            EmitDynKeyEquals(found, nextNode);
            MarkLocalLabel(nextNode);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 32);
            EmitMovMemFromReg(DynNodeSlot, Rcx);
            EmitJmp(nodeLoop);
            MarkLocalLabel(nextObj);
            EmitMovRegFromMem(Rax, DynObjSlot);
            EmitRuntimeDynDisp(true);                     // prototype slot disp
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 0);
            EmitMovMemFromReg(DynObjSlot, Rdx);
            EmitRegReg(0x85, Rdx, Rdx);
            EmitJccLocal(0x5, objLoop);                // jne objLoop (more prototype)
            EmitJmp(done);
            MarkLocalLabel(found);
            MarkLocalLabel(done);
        }

        /// <summary>Search only $dynObj's own dynamic map (no prototype walk).</summary>
        private void EmitDynFindOwn(bool mayBeString = false)
        {
            string nodeLoop = NewLocalLabel("dyn-own-loop");
            string nextNode = NewLocalLabel("dyn-own-next");
            string found = NewLocalLabel("dyn-own-found");
            string done = NewLocalLabel("dyn-own-done");
            EmitXor32(Rax);
            EmitMovMemFromReg(DynNodeSlot, Rax);
            EmitDynGuard(done, mayBeString);
            EmitMovRegFromMem(Rax, DynObjSlot);
            EmitRuntimeDynDisp(false);
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 0);
            EmitMovMemFromReg(DynNodeSlot, Rdx);
            MarkLocalLabel(nodeLoop);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, done);                   // je done (miss; node==0)
            EmitDynKeyEquals(found, nextNode);
            MarkLocalLabel(nextNode);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 32);
            EmitMovMemFromReg(DynNodeSlot, Rcx);
            EmitJmp(nodeLoop);
            MarkLocalLabel(found);
            MarkLocalLabel(done);
        }

        /// <summary>Store $dynValue under $dynKey in $dynObj's own map (allocating a node on miss).</summary>
        private void EmitDynStore(bool mayBeString = false)
        {
            string allocLabel = NewLocalLabel("dyn-store-alloc");
            string done = NewLocalLabel("dyn-store-done");
            // Stores skip the string-shape check: an empty object is shape-identical
            // to an empty string, and prototype objects must remain storable (TR-037).
            EmitDynGuard(done, mayBeString: false);
            EmitDynFindOwn(mayBeString: false);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, allocLabel);             // je alloc (miss)
            EmitMovRegFromMem(Rcx, DynValueSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);       // existing node.value = $dynValue
            EmitJmp(done);
            MarkLocalLabel(allocLabel);
            EmitAllocRaw(3, 3, 40);
            EmitMovMemFromReg(DynNodeSlot, Rax);
            EmitMovRegFromMem(Rcx, DynKeySlot);
            EmitMovMemDispFromReg(16, Rax, Rcx);       // node.key
            EmitMovRegFromMem(Rcx, DynValueSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);       // node.value
            // Prepend (head insert); enumeration order is restored at the
            // Object.keys/for-in site by reverse-filling (P3.10).
            EmitMovRegFromMem(Rax, DynObjSlot);
            EmitRuntimeDynDisp(false);
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 0);     // old head
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitMovMemDispFromReg(32, Rax, Rdx);       // node.next = old head
            EmitMovRegFromMem(Rax, DynObjSlot);
            EmitRuntimeDynDisp(false);
            EmitMovRegFromMem(Rdx, DynNodeSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 0);  // obj.dynHead = node
            MarkLocalLabel(done);
        }

        /// <summary>Load a value's bits into $dynValue (floats travel as bit patterns).</summary>
        private void EmitStoreDynValue(IrOperand value, string operation)
        {
            if (IsFloatOperand(value))
            {
                LoadFloatOperand(value, 0, operation);
                Emit(0x66, Rex(w: true), 0x0F, 0x7E, ModRm(3, 0, Rax)); // movq rax, xmm0
            }
            else
            {
                LoadIntOperand(value, Rax, operation);
            }
            EmitMovMemFromReg(DynValueSlot, Rax);
        }

        /// <summary>Load the receiver for an accessor-wrapper invocation into
        /// rcx. Plain accesses pass the accessed object; super accesses pass
        /// the current $this (the getter/setter runs on the instance, not
        /// the base prototype where the wrapper was found).</summary>
        private void EmitAccessorReceiver(IrInstruction instruction)
        {
            if (instruction.Left.Value is { Kind: IrOperandKind.Variable, Name: "$super" }
                && _slotOffsets.TryGetValue("$this", out int thisOff))
                EmitMovRegFromMem(Rcx, thisOff);
            else
                LoadIntOperand(instruction.Left.Value, Rcx, OperationName(instruction));
        }

        private void EmitLoadMember(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Left is null || instruction.Name is null) throw Unsupported(instruction);
            if (OperandLayout(instruction.Left.Value) is { IsString: true })
            {
                if (instruction.Name != "length")
                    throw Unsupported($"LoadMember '{instruction.Name}' on a string (only 'length' is supported)", instruction);
                string nullLabel = NewLocalLabel("str-len-null");
                string lenDoneLabel = NewLocalLabel("str-len-done");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, nullLabel);            // je null (undefined receiver)
                EmitMovRegFromMemDisp(Rax, Rax, 0); // header[0] = length
                EmitJmp(lenDoneLabel);
                MarkLocalLabel(nullLabel);
                EmitXor32(Rax);
                MarkLocalLabel(lenDoneLabel);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                return;
            }
            AllocLayout? layout = OperandLayout(instruction.Left.Value);
            if (layout is { IsArray: true })
            {
                if (instruction.Name != "length")
                    throw Unsupported($"LoadMember '{instruction.Name}' on an array value (only 'length' is supported)", instruction);
                string nullLabel = NewLocalLabel("arr-len-null");
                string lenDoneLabel = NewLocalLabel("arr-len-done");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, nullLabel);            // je null (undefined receiver)
                EmitMovRegFromMemDisp(Rax, Rax, 0); // header[0] = length (TR-039)
                EmitJmp(lenDoneLabel);
                MarkLocalLabel(nullLabel);
                EmitXor32(Rax);
                MarkLocalLabel(lenDoneLabel);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                return;
            }
            if (layout is not null && layout.Fields.Contains(instruction.Name))
            {
                int disp = 16 + FieldIndex(layout, instruction.Name) * 8;
                string nullLabel = NewLocalLabel("field-null");
                string mirrorCheckLabel = NewLocalLabel("field-mirror-check");
                string keepLayoutLabel = NewLocalLabel("field-keep-layout");
                string fieldDoneLabel = NewLocalLabel("field-done");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, nullLabel);            // je null (undefined receiver: extracted method calls)
                EmitMovRegFromMemDisp(Rax, Rax, disp);
                EmitJmp(mirrorCheckLabel);
                MarkLocalLabel(nullLabel);
                EmitXor32(Rax);
                MarkLocalLabel(mirrorCheckLabel);
                // Prefer the own dyn mirror when present: layout stores
                // always mirror, but dyn stores (e.g. base-class accessors
                // running on a derived-layout instance) update only the
                // mirror, so it is never staler than the layout slot.
                EmitMovMemFromReg(ArrElemSlot, Rax);     // park layout value
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitMovMemFromReg(DynObjSlot, Rax);
                EmitLeaString(Rax, internStringBlob(instruction.Name));
                EmitMovMemFromReg(DynKeySlot, Rax);
                EmitDynFindOwn(mayBeString: false);
                EmitMovRegFromMem(Rax, DynNodeSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, keepLayoutLabel);      // je keep (no mirror)
                EmitMovRegFromMemDisp(Rax, Rax, 24);     // mirror value wins
                EmitJmp(fieldDoneLabel);
                MarkLocalLabel(keepLayoutLabel);
                EmitMovRegFromMem(Rax, ArrElemSlot);
                MarkLocalLabel(fieldDoneLabel);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                return;
            }
            // Dynamic path (TR-037): computed/unknown fields via the dyn map + prototype chain.
            if (instruction.Name == "prototype"
                && instruction.Left.Value.Kind == IrOperandKind.FunctionReference
                && protoSlotByClass.TryGetValue(instruction.Left.Value.Name!, out string? protoSlotName))
            {
                EmitLoadProtoObject(protoSlotName);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                return;
            }
            int resultSlot = SlotOffset(instruction.Result);
            string missLabel = NewLocalLabel("dyn-load-miss");
            string doneLabel = NewLocalLabel("dyn-load-done");
            // C.prototype on a constructor object value {code,proto,env,tag=1} (TR-037).
            if (instruction.Name == "prototype"
                && instruction.Left.Value.Kind is IrOperandKind.Register or IrOperandKind.Variable)
            {
                string notCtorLabel = NewLocalLabel("dyn-proto-not-ctor");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, notCtorLabel);        // je notCtor (null)
                EmitMovRegFromMemDisp(Rcx, Rax, 0);
                EmitMovRegImm64(Rdx, 4);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, notCtorLabel);        // jne notCtor
                EmitMovRegFromMemDisp(Rcx, Rax, 40);    // tag
                EmitMovRegImm64(Rdx, 1);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, notCtorLabel);        // jne notCtor
                EmitMovRegFromMemDisp(Rcx, Rax, 24);    // proto
                EmitMovMemFromReg(resultSlot, Rcx);
                EmitJmp(doneLabel);
                MarkLocalLabel(notCtorLabel);
            }
            EmitResolveDynObject(instruction.Left.Value, OperationName(instruction));
            EmitLeaString(Rax, internStringBlob(instruction.Name));
            EmitMovMemFromReg(DynKeySlot, Rax);
            EmitDynFindChain(mayBeString: layout is null);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, missLabel);              // je miss (undefined)
            EmitMovRegFromMemDisp(Rcx, Rax, 24);
            // Getter intercept (TR-040): wrapper objects tagged 5 are invoked.
            {
                string notGetterLabel = NewLocalLabel("dyn-get-notgetter");
                EmitMovMemFromReg(ArrElemSlot, Rcx);       // park value
                EmitRegReg(0x89, Rax, Rcx);                // mov rax, rcx
                EmitJumpIfNotHeapShaped(notGetterLabel);
                EmitRegReg(0x89, Rcx, Rax);                // mov rcx, rax (alignment: -1-sized values)
                Emit(0x48, 0x83, 0xE1, 0x07);                  // and rcx, 7
                EmitJccLocal(0x5, notGetterLabel);           // jne notGetter
                // Wrapper-shape check first: tag@32 is only meaningful on a
                // 3-field layout wrapper {code,env,tag} (header 3,3); on a
                // 32-byte dyn object [32] is the next bump allocation.
                EmitMovRegFromMemDisp(Rcx, Rax, 0);        // header[0] == 3
                EmitMovRegImm64(Rdx, 3);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, notGetterLabel);                // jne notWrapper
                EmitMovRegFromMemDisp(Rcx, Rax, 8);        // header[8] == 3
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, notGetterLabel);                // jne notWrapper
                EmitMovRegFromMemDisp(Rcx, Rax, 32);       // wrapper tag field
                EmitMovRegImm64(Rdx, 5);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, notGetterLabel);         // jne notGetter
                EmitMovRegFromMemDisp(R10, Rax, 24);       // env
                EmitMovRegFromMemDisp(Rax, Rax, 16);       // code
                EmitAccessorReceiver(instruction); // this (super accesses: current $this)
                Emit(0x48, 0x83, 0xEC, 0x20);
                Emit(0xFF, 0xD0);                          // call rax
                Emit(0x48, 0x83, 0xC4, 0x20);
                EmitMovMemFromReg(resultSlot, Rax);
                EmitJmp(doneLabel);
                MarkLocalLabel(notGetterLabel);
                EmitMovRegFromMem(Rcx, ArrElemSlot);
            }
            EmitMovMemFromReg(resultSlot, Rcx);
            EmitJmp(doneLabel);
            MarkLocalLabel(missLabel);
            if (instruction.Name == "length")
            {
                // Unannotated array/string receivers (layout unknown at compile
                // time) miss the dynamic map; header[0] is still the length.
                string notHeapLabel = NewLocalLabel("dyn-length-notheap");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitJumpIfNotHeapShaped(notHeapLabel);
                EmitMovRegFromMemDisp(Rax, Rax, 0);
                EmitMovMemFromReg(resultSlot, Rax);
                EmitJmp(doneLabel);
                MarkLocalLabel(notHeapLabel);
            }
            EmitXor32(Rax);
            EmitMovMemFromReg(resultSlot, Rax);
            MarkLocalLabel(doneLabel);
        }

        private void EmitStoreMember(IrInstruction instruction)
        {
            if (instruction.Left is null || instruction.Right is null || instruction.Name is null) throw Unsupported(instruction);
            AllocLayout? layout = OperandLayout(instruction.Left.Value);
            if (layout is { IsArray: true })
            {
                if (instruction.Name != "length")
                    throw Unsupported($"StoreMember '{instruction.Name}' on an array value (only 'length' is supported)", instruction);
                // arr.length = n: clamp negatives to 0, grow capacity when
                // needed, then set header[0] (TR-039).
                string nonNegLabel = NewLocalLabel("arr-len-nonneg");
                string clampedLabel = NewLocalLabel("arr-len-clamped");
                LoadIntOperand(instruction.Right.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0xD, nonNegLabel);          // jge nonNeg
                EmitXor32(Rax);
                EmitJmp(clampedLabel);
                MarkLocalLabel(nonNegLabel);
                EmitMovMemFromReg(ArrTmp2Slot, Rax);
                MarkLocalLabel(clampedLabel);
                EmitMovMemFromReg(ArrTmp2Slot, Rax);
                string skipLabel = NewLocalLabel("arr-len-store-skip");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, skipLabel);            // je skip (undefined receiver)
                EmitMovMemFromReg(ArrObjSlot, Rax);
                EmitGrowArrayIfNeeded(instruction.Left.Value);
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMem(Rcx, ArrTmp2Slot);
                EmitMovMemDispFromReg(0, Rax, Rcx);
                MarkLocalLabel(skipLabel);
                return;
            }
            if (layout is not null && layout.Fields.Contains(instruction.Name))
            {
                int disp = 16 + FieldIndex(layout, instruction.Name) * 8;
                IrOperand value = instruction.Right.Value;
                bool isFloat = IsFloatOperand(value);
                string skipLabel = NewLocalLabel("field-store-skip");
                if (isFloat) LoadFloatOperand(value, 1, OperationName(instruction));
                else LoadIntOperand(value, Rdx, OperationName(instruction));
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, skipLabel);            // je skip (undefined receiver)
                if (isFloat) EmitMovsdMemDispFromXmm(disp, Rax, 1);
                else EmitMovMemDispFromReg(disp, Rax, Rdx);
                // Mirror into the dynamic map so layout-less readers (plain
                // functions assigned as methods) can find the value (TR-037).
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitMovMemFromReg(DynObjSlot, Rax);
                EmitLeaString(Rax, internStringBlob(instruction.Name));
                EmitMovMemFromReg(DynKeySlot, Rax);
                EmitStoreDynValue(value, OperationName(instruction));
                EmitDynStore(mayBeString: false);
                MarkLocalLabel(skipLabel);
                return;
            }
            EmitResolveDynObject(instruction.Left.Value, OperationName(instruction));
            EmitLeaString(Rax, internStringBlob(instruction.Name));
            EmitMovMemFromReg(DynKeySlot, Rax);
            EmitStoreDynValue(instruction.Right.Value, OperationName(instruction));
            // Setter intercept (TR-040): a "$setter" wrapper (tag 6) on the
            // chain intercepts the write instead of storing a data property.
            string setterDoneLabel = NewLocalLabel("dyn-setter-done");
            {
                string noSetterLabel = NewLocalLabel("dyn-setter-none");
                EmitLeaString(Rax, internStringBlob(instruction.Name + "$setter"));
                EmitMovMemFromReg(DynKeySlot, Rax);
                EmitDynFindChain(mayBeString: false);
                EmitMovRegFromMem(Rax, DynNodeSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, noSetterLabel);          // je noSetter
                EmitMovRegFromMemDisp(Rcx, Rax, 24);
                EmitMovMemFromReg(ArrElemSlot, Rcx);
                EmitRegReg(0x89, Rax, Rcx);
                EmitJumpIfNotHeapShaped(noSetterLabel);
                EmitRegReg(0x89, Rcx, Rax);                // mov rcx, rax (alignment: -1-sized values)
                Emit(0x48, 0x83, 0xE1, 0x07);                  // and rcx, 7
                EmitJccLocal(0x5, noSetterLabel);            // jne noSetter
                // Wrapper-shape check first: tag@32 is only meaningful on a
                // 3-field layout wrapper {code,env,tag} (header 3,3); on a
                // 32-byte dyn object [32] is the next bump allocation.
                EmitMovRegFromMemDisp(Rcx, Rax, 0);        // header[0] == 3
                EmitMovRegImm64(Rdx, 3);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, noSetterLabel);                // jne notWrapper
                EmitMovRegFromMemDisp(Rcx, Rax, 8);        // header[8] == 3
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, noSetterLabel);                // jne notWrapper
                EmitMovRegFromMemDisp(Rcx, Rax, 32);       // wrapper tag field
                EmitMovRegImm64(Rdx, 6);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, noSetterLabel);          // jne noSetter
                EmitMovRegFromMemDisp(R10, Rax, 24);       // env
                EmitMovRegFromMemDisp(Rax, Rax, 16);       // code
                if (IsFloatOperand(instruction.Right.Value))
                    EmitMovsdXmmFromMem(0, DynValueSlot);
                else
                    EmitMovRegFromMem(Rdx, DynValueSlot);
                EmitAccessorReceiver(instruction); // this (super accesses: current $this)
                Emit(0x48, 0x83, 0xEC, 0x20);
                Emit(0xFF, 0xD0);                          // call rax
                Emit(0x48, 0x83, 0xC4, 0x20);
                EmitJmp(setterDoneLabel);
                MarkLocalLabel(noSetterLabel);
                EmitResolveDynObject(instruction.Left.Value, OperationName(instruction));
                EmitLeaString(Rax, internStringBlob(instruction.Name));
                EmitMovMemFromReg(DynKeySlot, Rax);
            }
            EmitDynStore(mayBeString: layout is null);
            MarkLocalLabel(setterDoneLabel);
        }

        private bool TryStaticIndex(IrOperand index, out int staticIndex)
        {
            staticIndex = -1;
            if (index is { Kind: IrOperandKind.Constant, Constant: { Kind: IrConstantKind.Numeric, Number: { } n } }
                && n == Math.Truncate(n) && n >= 0 && n <= int.MaxValue)
            {
                staticIndex = (int)n;
                return true;
            }
            return false;
        }

        private void EmitLoadIndex(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Left is null || instruction.Right is null) throw Unsupported(instruction);
            if (OperandLayout(instruction.Left.Value) is { IsString: true } stringLayout)
            {
                string nullZeroLabel = NewLocalLabel("str-idx-nullzero");
                string notNullLabel = NewLocalLabel("str-idx-notnull");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, nullZeroLabel);        // je null (undefined receiver)
                EmitJmp(notNullLabel);
                MarkLocalLabel(nullZeroLabel);
                EmitXor32(Rax);
                MarkLocalLabel(notNullLabel);
                if (TryStaticIndex(instruction.Right.Value, out int sIndex))
                {
                    // Out-of-range reads yield undefined (0), not a trap.
                    if (sIndex >= stringLayout.Capacity) EmitXor32(Rax);
                    else EmitMovzxRegFromMemDisp(Rax, Rax, 16 + sIndex * 2);
                }
                else
                {
                    string zeroLabel = NewLocalLabel("str-idx-zero");
                    string doneLabel = NewLocalLabel("str-idx-done");
                    LoadIntConverted(instruction.Right.Value, Rcx, OperationName(instruction));
                    EmitJumpIfIndexOutOfRange(Rax, Rcx, 0, zeroLabel);
                    EmitMovzxRegFromIndex(Rax, Rax, Rcx, 16);
                    EmitJmp(doneLabel);
                    MarkLocalLabel(zeroLabel);
                    EmitXor32(Rax);
                    MarkLocalLabel(doneLabel);
                }
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                return;
            }
            AllocLayout? layout = OperandLayout(instruction.Left.Value);
            if (layout is { IsArray: true })
            {
                string zeroLabel = NewLocalLabel("arr-idx-zero");
                string doneLabel = NewLocalLabel("arr-idx-done");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, zeroLabel);            // je zero (undefined receiver)
                if (TryStaticIndex(instruction.Right.Value, out int staticIndex) && staticIndex < layout.Capacity)
                {
                    EmitMovRegFromMemDisp(Rax, Rax, 16 + staticIndex * 8);
                }
                else if (TryStaticIndex(instruction.Right.Value, out int deferredIndex))
                {
                    // Beyond the compile-time capacity (grown at runtime, TR-039):
                    // fall back to the capacity-checked dynamic load.
                    EmitMovRegImm64(Rcx, deferredIndex);
                    EmitJumpIfIndexOutOfRange(Rax, Rcx, 8, zeroLabel);
                    EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
                }
                else
                {
                    LoadIntConverted(instruction.Right.Value, Rcx, OperationName(instruction));
                    EmitJumpIfIndexOutOfRange(Rax, Rcx, 8, zeroLabel);
                    EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
                }
                EmitJmp(doneLabel);
                MarkLocalLabel(zeroLabel);
                EmitXor32(Rax);
                MarkLocalLabel(doneLabel);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                return;
            }
            // Computed property access on an object (TR-037): fixed fields match
            // by runtime key first, then the dynamic map + prototype chain.
            int dynResultSlot = SlotOffset(instruction.Result);
            string dynDone = NewLocalLabel("dyn-index-load-done");
            string dynMiss = NewLocalLabel("dyn-index-load-miss");
            EmitResolveDynObject(instruction.Left.Value, OperationName(instruction));
            LoadIntConverted(instruction.Right.Value, Rax, OperationName(instruction));
            EmitMovMemFromReg(DynKeySlot, Rax);
            if (layout is { IsArray: false })
            {
                for (int fi = 0; fi < layout.Fields.Count; fi++)
                {
                    string fieldName = layout.Fields[fi];
                    string foundLabel = NewLocalLabel("dyn-fixed-found");
                    string nextLabel = NewLocalLabel("dyn-fixed-next");
                    EmitKeyEqualsLiteral(fieldName, foundLabel, nextLabel);
                    MarkLocalLabel(foundLabel);
                    EmitMovRegFromMem(Rax, DynObjSlot);
                    EmitMovRegFromMemDisp(Rcx, Rax, 16 + fi * 8);
                    EmitMovMemFromReg(ArrElemSlot, Rcx); // park layout value
                    string keepLayoutLabel = NewLocalLabel("dyn-fixed-keep");
                    string mirrorDoneLabel = NewLocalLabel("dyn-fixed-mirror-done");
                    EmitDynFindOwn(mayBeString: false);
                    EmitMovRegFromMem(Rax, DynNodeSlot);
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, keepLayoutLabel);  // je keep (no mirror)
                    EmitMovRegFromMemDisp(Rcx, Rax, 24); // mirror value wins
                    EmitJmp(mirrorDoneLabel);
                    MarkLocalLabel(keepLayoutLabel);
                    EmitMovRegFromMem(Rcx, ArrElemSlot);
                    MarkLocalLabel(mirrorDoneLabel);
                    EmitMovMemFromReg(dynResultSlot, Rcx);
                    EmitJmp(dynDone);
                    MarkLocalLabel(nextLabel);
                }
            }
            EmitDynFindChain(mayBeString: layout is null);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, dynMiss);                // je miss (undefined)
            EmitMovRegFromMemDisp(Rcx, Rax, 24);
            // Getter intercept for computed access (TR-040): tagged wrappers invoke.
            {
                string notGetterLabel2 = NewLocalLabel("dyn-idx-get-notgetter");
                EmitMovMemFromReg(ArrElemSlot, Rcx);
                EmitRegReg(0x89, Rax, Rcx);
                EmitJumpIfNotHeapShaped(notGetterLabel2);
                EmitRegReg(0x89, Rcx, Rax);                // mov rcx, rax (alignment: -1-sized values)
                Emit(0x48, 0x83, 0xE1, 0x07);                  // and rcx, 7
                EmitJccLocal(0x5, notGetterLabel2);          // jne notGetter
                // Wrapper-shape check first: tag@32 is only meaningful on a
                // 3-field layout wrapper {code,env,tag} (header 3,3); on a
                // 32-byte dyn object [32] is the next bump allocation.
                EmitMovRegFromMemDisp(Rcx, Rax, 0);        // header[0] == 3
                EmitMovRegImm64(Rdx, 3);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, notGetterLabel2);                // jne notWrapper
                EmitMovRegFromMemDisp(Rcx, Rax, 8);        // header[8] == 3
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, notGetterLabel2);                // jne notWrapper
                EmitMovRegFromMemDisp(Rcx, Rax, 32);       // wrapper tag field
                EmitMovRegImm64(Rdx, 5);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, notGetterLabel2);        // jne notGetter
                EmitMovRegFromMemDisp(R10, Rax, 24);       // env
                EmitMovRegFromMemDisp(Rax, Rax, 16);       // code
                EmitAccessorReceiver(instruction); // this (super accesses: current $this)
                Emit(0x48, 0x83, 0xEC, 0x20);
                Emit(0xFF, 0xD0);                          // call rax
                Emit(0x48, 0x83, 0xC4, 0x20);
                EmitMovMemFromReg(dynResultSlot, Rax);
                EmitJmp(dynDone);
                MarkLocalLabel(notGetterLabel2);
                EmitMovRegFromMem(Rcx, ArrElemSlot);
            }
            EmitMovMemFromReg(dynResultSlot, Rcx);
            EmitJmp(dynDone);
            MarkLocalLabel(dynMiss);
            {
                // Unannotated receivers (layout unknown): strings yield the char
                // code, arrays the element, both bounded by header[0] length;
                // anything else (or out of range) yields 0 (undefined).
                string notStringLabel = NewLocalLabel("dyn-idx-notstring");
                string zeroLabel = NewLocalLabel("dyn-idx-zero");
                string idxDoneLabel = NewLocalLabel("dyn-idx-done");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitJumpIfNotStringShaped(notStringLabel);
                EmitMovRegFromMem(Rcx, DynKeySlot);          // index
                EmitMovRegFromMemDisp(Rdx, Rax, 0);          // char length
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x3, zeroLabel);                // jae out of range
                EmitMovzxRegFromIndex(Rax, Rax, Rcx, 16);    // char code
                EmitJmp(idxDoneLabel);
                MarkLocalLabel(notStringLabel);
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitJumpIfNotHeapShaped(zeroLabel);
                // Buffer receivers (TR-043): header[8] == buffer magic -> byte load.
                string bufferLabel = NewLocalLabel("dyn-idx-buffer");
                string arrayLabel = NewLocalLabel("dyn-idx-array");
                EmitRegReg(0x89, Rcx, Rax);
                Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
                EmitJccLocal(0x5, arrayLabel);
                EmitMovRegFromMemDisp(Rcx, Rax, 8);
                EmitMovRegImm64(Rdx, BufferMagic);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, arrayLabel); // header8 != buffer magic -> array path
                EmitJmp(bufferLabel);
                MarkLocalLabel(arrayLabel);
                EmitMovRegFromMem(Rcx, DynKeySlot);
                EmitMovRegFromMemDisp(Rdx, Rax, 0);          // element count
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x3, zeroLabel);                // jae out of range
                EmitMovRegFromIndex(Rax, Rax, Rcx, 16);      // element
                EmitJmp(idxDoneLabel);
                MarkLocalLabel(bufferLabel);
                EmitMovRegFromMem(Rcx, DynKeySlot);
                EmitMovRegFromMemDisp(Rdx, Rax, 0);          // byte length
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x3, zeroLabel);                // jae out of range
                Emit(0x0F, 0xB6, 0x84, 0x08); EmitInt32(16); // movzx eax, byte [rax+rcx+16]
                EmitJmp(idxDoneLabel);
                MarkLocalLabel(zeroLabel);
                EmitXor32(Rax);
                MarkLocalLabel(idxDoneLabel);
                EmitMovMemFromReg(dynResultSlot, Rax);
                EmitJmp(dynDone);
            }
            MarkLocalLabel(dynDone);
        }

        private void EmitStoreIndex(IrInstruction instruction)
        {
            if (instruction.Left is null || instruction.Right is null || instruction.Arguments.Count == 0) throw Unsupported(instruction);
            IrOperand value = instruction.Arguments[0].Operand;
            AllocLayout? layout = OperandLayout(instruction.Left.Value);
            if (layout is { IsString: true })
                throw Unsupported("StoreIndex on a string value", instruction);
            if (layout is { IsArray: true })
            {
                // Grow to fit index+1 when beyond capacity, store, then bump
                // header[0] length when the index reaches past it (TR-039).
                string bumpDoneLabel = NewLocalLabel("arr-store-bump-done");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, bumpDoneLabel);        // je done (undefined receiver)
                EmitMovMemFromReg(ArrObjSlot, Rax);
                if (TryStaticIndex(instruction.Right.Value, out int staticIndex))
                    EmitMovRegImm64(Rax, staticIndex);
                else
                    LoadIntConverted(instruction.Right.Value, Rax, OperationName(instruction));
                EmitMovMemFromReg(ArrTmpSlot, Rax);      // index
                Emit(0x48, 0xFF, 0xC0);                  // inc rax (required = index+1)
                EmitMovMemFromReg(ArrTmp2Slot, Rax);
                EmitGrowArrayIfNeeded(instruction.Left.Value);
                bool isFloat = IsFloatOperand(value);
                if (isFloat) LoadFloatOperand(value, 1, OperationName(instruction));
                else LoadIntOperand(value, Rdx, OperationName(instruction));
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMem(Rcx, ArrTmpSlot);
                if (isFloat) EmitMovsdMemIndexFromXmm(Rax, Rcx, 1, 16);
                else EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
                // length = max(length, index+1)
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMemDisp(Rdx, Rax, 0);
                EmitMovRegFromMem(Rcx, ArrTmpSlot);
                Emit(0x48, 0xFF, 0xC1);                  // inc rcx
                EmitRegReg(0x39, Rdx, Rcx);              // cmp len, index+1
                EmitJccLocal(0x3, bumpDoneLabel);        // jae done (length already covers)
                EmitMovMemDispFromReg(0, Rax, Rcx);
                MarkLocalLabel(bumpDoneLabel);
                return;
            }
            // Computed property store on an object (TR-037).
            string dynDone = NewLocalLabel("dyn-index-store-done");
            EmitResolveDynObject(instruction.Left.Value, OperationName(instruction));
            LoadIntConverted(instruction.Right.Value, Rax, OperationName(instruction));
            EmitMovMemFromReg(DynKeySlot, Rax);
            EmitStoreDynValue(value, OperationName(instruction));
            // Computed setter intercept (TR-040-D): a "$setter" wrapper
            // (tag 6) for the runtime key intercepts the write, matching
            // named-access semantics (super stores pass the current $this).
            {
                string noSetterLabel = NewLocalLabel("dyn-idx-setter-none");
                EmitMovRegFromMem(Rax, DynKeySlot);
                EmitMovMemFromReg(ArrTmpSlot, Rax);          // park original key
                EmitJumpIfNotStringShaped(noSetterLabel);    // non-string keys can't name accessors
                EmitStringConcat(instruction, instruction.Right.Value,
                    IrOperand.Literal(IrConstant.String("$setter")), ArrTmp2Slot);
                EmitMovRegFromMem(Rax, ArrTmp2Slot);
                EmitMovMemFromReg(DynKeySlot, Rax);
                EmitDynFindChain(mayBeString: false);
                EmitMovRegFromMem(Rax, DynNodeSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, noSetterLabel);            // je noSetter (miss)
                EmitMovRegFromMemDisp(Rcx, Rax, 24);
                EmitMovMemFromReg(ArrElemSlot, Rcx);         // park wrapper value
                EmitRegReg(0x89, Rax, Rcx);
                EmitJumpIfNotHeapShaped(noSetterLabel);
                EmitRegReg(0x89, Rcx, Rax);                  // mov rcx, rax (alignment: -1-sized values)
                Emit(0x48, 0x83, 0xE1, 0x07);                // and rcx, 7
                EmitJccLocal(0x5, noSetterLabel);            // jne noSetter
                // Wrapper-shape check first: tag@32 is only meaningful on a
                // 3-field layout wrapper {code,env,tag} (header 3,3); on a
                // 32-byte dyn object [32] is the next bump allocation.
                EmitMovRegFromMemDisp(Rcx, Rax, 0);        // header[0] == 3
                EmitMovRegImm64(Rdx, 3);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, noSetterLabel);                // jne notWrapper
                EmitMovRegFromMemDisp(Rcx, Rax, 8);        // header[8] == 3
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, noSetterLabel);                // jne notWrapper
                EmitMovRegFromMemDisp(Rcx, Rax, 32);         // wrapper tag field
                EmitMovRegImm64(Rdx, 6);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, noSetterLabel);            // jne noSetter
                EmitMovRegFromMemDisp(R10, Rax, 24);         // env
                EmitMovRegFromMemDisp(Rax, Rax, 16);         // code
                if (IsFloatOperand(value))
                    EmitMovsdXmmFromMem(0, DynValueSlot);
                else
                    EmitMovRegFromMem(Rdx, DynValueSlot);
                EmitAccessorReceiver(instruction);          // this (super stores: current $this)
                Emit(0x48, 0x83, 0xEC, 0x20);
                Emit(0xFF, 0xD0);                            // call rax
                Emit(0x48, 0x83, 0xC4, 0x20);
                EmitJmp(dynDone);
                MarkLocalLabel(noSetterLabel);
                // The find chain leaves DynObj at the last object searched;
                // re-resolve the store target before the fixed-field loop.
                EmitResolveDynObject(instruction.Left.Value, OperationName(instruction));
                EmitMovRegFromMem(Rax, ArrTmpSlot);
                EmitMovMemFromReg(DynKeySlot, Rax);          // restore original key
            }
            if (layout is { IsArray: false })
            {
                for (int fi = 0; fi < layout.Fields.Count; fi++)
                {
                    string fieldName = layout.Fields[fi];
                    string foundLabel = NewLocalLabel("dyn-store-fixed-found");
                    string nextLabel = NewLocalLabel("dyn-store-fixed-next");
                    EmitKeyEqualsLiteral(fieldName, foundLabel, nextLabel);
                    MarkLocalLabel(foundLabel);
                    int disp = 16 + fi * 8;
                    bool isFloat = IsFloatOperand(value);
                    if (isFloat) LoadFloatOperand(value, 1, OperationName(instruction));
                    else LoadIntOperand(value, Rdx, OperationName(instruction));
                    EmitMovRegFromMem(Rax, DynObjSlot);
                    if (isFloat) EmitMovsdMemDispFromXmm(disp, Rax, 1);
                    else EmitMovMemDispFromReg(disp, Rax, Rdx);
                    EmitDynStore(mayBeString: false); // mirror for layout-less readers (TR-037)
                    EmitJmp(dynDone);
                    MarkLocalLabel(nextLabel);
                }
            }
            if (layout is null)
            {
                // Unannotated receivers: an existing dynamic property wins;
                // otherwise heap-shaped non-strings take the array store.
                string dynStoreObjectLabel = NewLocalLabel("dyn-store-object2");
                string notStringLabel = NewLocalLabel("dyn-store-notstring");
                string bumpDone2Label = NewLocalLabel("dyn-store-bump-done");
                EmitDynFindChain(mayBeString: true);
                EmitMovRegFromMem(Rax, DynNodeSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x5, dynStoreObjectLabel);  // jne found â†’ dynamic store below
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitMovMemFromReg(ArrObjSlot, Rax);
                EmitJumpIfNotHeapShaped(dynDone);        // primitives: store ignored
                EmitJumpIfNotStringShaped(notStringLabel);
                EmitJmp(dynDone);                        // strings: store ignored (sloppy mode)
                MarkLocalLabel(notStringLabel);
                // Buffer receivers (TR-043 residual): magic header -> byte store.
                {
                    string notBufferLabel = NewLocalLabel("dyn-store-notbuffer");
                    EmitMovRegFromMem(Rax, ArrObjSlot);
                    EmitRegReg(0x89, Rcx, Rax);
                    Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
                    EmitJccLocal(0x5, notBufferLabel);
                    EmitMovRegFromMemDisp(Rcx, Rax, 8);
                    EmitMovRegImm64(Rdx, BufferMagic);
                    EmitRegReg(0x39, Rcx, Rdx);
                    EmitJccLocal(0x5, notBufferLabel); // header8 != buffer magic
                    EmitMovRegFromMem(Rcx, DynKeySlot);
                    EmitMovRegFromMemDisp(Rdx, Rax, 0);
                    EmitRegReg(0x39, Rcx, Rdx);
                    EmitJccLocal(0x3, dynDone); // jae done (out-of-range store ignored)
                    EmitMovRegFromMem(Rdx, DynValueSlot);
                    Emit(0x88, 0x94, 0x08); EmitInt32(16); // mov [rax+rcx+16], dl
                    EmitJmp(dynDone);
                    MarkLocalLabel(notBufferLabel);
                }
                EmitMovRegFromMem(Rax, DynKeySlot);
                EmitMovMemFromReg(ArrTmpSlot, Rax);      // index
                Emit(0x48, 0xFF, 0xC0);                  // inc rax (required)
                EmitMovMemFromReg(ArrTmp2Slot, Rax);
                EmitGrowArrayIfNeeded(instruction.Left.Value);
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMem(Rcx, ArrTmpSlot);
                EmitMovRegFromMem(Rdx, DynValueSlot);
                EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMemDisp(Rdx, Rax, 0);
                EmitMovRegFromMem(Rcx, ArrTmpSlot);
                Emit(0x48, 0xFF, 0xC1);                  // inc rcx
                EmitRegReg(0x39, Rdx, Rcx);              // cmp len, index+1
                EmitJccLocal(0x3, bumpDone2Label);       // jae done
                EmitMovMemDispFromReg(0, Rax, Rcx);
                MarkLocalLabel(bumpDone2Label);
                EmitJmp(dynDone);
                MarkLocalLabel(dynStoreObjectLabel);
            }
            EmitDynStore(mayBeString: layout is null);
            MarkLocalLabel(dynDone);
        }

        // ---------- strings (TR-019) ----------
        // Layout: [0]=char length, [8]=byte length, [16..]=UTF-16LE data + null.

        private bool IsStringOperand(IrOperand operand) => OperandLayout(operand)?.IsString == true;

        private int _localLabelCounter;
        private string NewLocalLabel(string prefix) => $"{prefix}-{++_localLabelCounter}";
        private void MarkLocalLabel(string label) => _blockOffsets[label] = _code.Count;

        private void EmitObjectKeys(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int countSlot = StrNum2Slot;
            int fillSlot = StrNumSlot;
            AllocLayout? layout = OperandLayout(instruction.Arguments[0].Operand);
            IReadOnlyList<string> fixedFields = layout is { IsArray: false } ? layout.Fields : [];
            string allocLabel = NewLocalLabel("objkeys-alloc");
            string countLoopLabel = NewLocalLabel("objkeys-countloop");
            string countDoneLabel = NewLocalLabel("objkeys-countdone");
            string countAdvanceLabel = NewLocalLabel("objkeys-countadvance");
            string countCheckedLabel = NewLocalLabel("objkeys-countchecked");
            string fillLoopLabel = NewLocalLabel("objkeys-fillloop");
            string fillDoneLabel = NewLocalLabel("objkeys-filldone");
            string fillAdvanceLabel = NewLocalLabel("objkeys-filladvance");
            string fillCheckedLabel = NewLocalLabel("objkeys-fillchecked");

            // Fixed-field stores mirror into the dyn map (TR-037), so dyn
            // entries naming a fixed field are duplicates to skip.
            void EmitSkipIfFixedField(string skipLabel, string checkedLabel)
            {
                if (fixedFields.Count == 0) return;
                EmitMovRegFromMem(Rax, DynNodeSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 16);
                EmitMovMemFromReg(DynKeySlot, Rcx);
                foreach (string fname in fixedFields)
                {
                    string nextLabel = NewLocalLabel("objkeys-dup-next");
                    EmitLeaString(Rax, internStringBlob(fname));
                    EmitMovMemFromReg(DynKeySlot, Rax);
                    EmitDynKeyEquals(skipLabel, nextLabel);
                    MarkLocalLabel(nextLabel);
                }
                EmitJmp(checkedLabel);
            }

            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(DynObjSlot, Rax);
            EmitMovRegImm64(Rax, fixedFields.Count);
            EmitMovMemFromReg(countSlot, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax); // walk flag = 0
            EmitDynGuard(allocLabel, mayBeString: true);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax); // walk flag = 1
            EmitMovRegFromMem(Rax, DynObjSlot);
            EmitRuntimeDynDisp(false);
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 0);
            EmitMovMemFromReg(DynNodeSlot, Rdx);
            MarkLocalLabel(countLoopLabel);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(countDoneLabel);
            EmitSkipIfFixedField(countAdvanceLabel, countCheckedLabel);
            MarkLocalLabel(countCheckedLabel);
            EmitIncSlot("$strNum2");
            MarkLocalLabel(countAdvanceLabel);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 32);
            EmitMovMemFromReg(DynNodeSlot, Rcx);
            EmitJmp(countLoopLabel);
            MarkLocalLabel(countDoneLabel);
            MarkLocalLabel(allocLabel);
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
            foreach (string field in fixedFields)
            {
                EmitLeaString(Rdx, internStringBlob(field));
                EmitMovRegFromMem(Rax, resultSlot);
                EmitMovRegFromMem(Rcx, fillSlot);
                EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
                EmitIncSlot("$strNum");
            }
            // Dynamic entries (skipped when the guard missed: DynObjSlot may
            // hold a non-heap value then). Dyn maps are head-inserted, so
            // fill backwards from the last index for insertion order (P3.10).
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(fillDoneLabel);
            EmitMovRegFromMem(Rax, countSlot);
            Emit(0x48, 0xFF, 0xC8);                    // dec rax
            EmitMovMemFromReg(fillSlot, Rax);
            EmitMovRegFromMem(Rax, DynObjSlot);
            EmitRuntimeDynDisp(false);
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 0);
            EmitMovMemFromReg(DynNodeSlot, Rdx);
            MarkLocalLabel(fillLoopLabel);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(fillDoneLabel);
            EmitSkipIfFixedField(fillAdvanceLabel, fillCheckedLabel);
            MarkLocalLabel(fillCheckedLabel);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);      // key string
            EmitMovMemFromReg(SlotOffset("$fsErr"), Rcx);
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, fillSlot);
            EmitMovRegFromMem(Rdx, SlotOffset("$fsErr"));
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
            EmitDecSlot("$strNum");
            MarkLocalLabel(fillAdvanceLabel);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 32);
            EmitMovMemFromReg(DynNodeSlot, Rcx);
            EmitJmp(fillLoopLabel);
            MarkLocalLabel(fillDoneLabel);
        }

        // ---------- Buffer runtime (TR-043) ----------
        // Buffer layout: header[0] = byte length, header[8] = BufferMagic
        // (so dynamic-property lookups can reject buffers instead of
        // interpreting the byte length as a field count), payload at +16.
        // UTF-8 conversions go through WideCharToMultiByte /
        // MultiByteToWideChar (code page 65001); hex/base64 are hand loops
        // over the UTF-16 source / byte payload. Scratch slots reused:
        // $strArg (ptr), $strNum (i), $strNum2 (count), $arrTmp (acc/byte),
        // $arrTmp2 (bits/has), $arrRes (base64 out index), $pathIdx (capacity).

        private const long BufferMagic = 0x4255464652455201;

        private static string BufferEncodingOf(IrInstruction instruction) => instruction.Name switch
        {
            "bufenc:hex" => "hex",
            "bufenc:base64" => "base64",
            _ => "utf8",
        };

        /// <summary>Spread into an object literal target (residual cleanup): copies
        /// the source's fixed fields then its own dynamic entries; entries whose
        /// key matches a target field land in the fixed slot, the rest go to the
        /// target's dynamic map. Later literal properties (emitted after this
        /// instruction) override spread values, matching JS order.</summary>
        private void EmitAssignObjectSpread(IrInstruction instruction, IrOperand target, IrOperand source, AllocLayout targetLayout)
        {
            string op = OperationName(instruction);
            AllocLayout? sourceLayout = OperandLayout(source);
            LoadIntOperand(target, Rax, op);
            EmitMovMemFromReg(ArrNewSlot, Rax);          // target
            LoadIntOperand(source, Rax, op);
            EmitMovMemFromReg(ArrObjSlot, Rax);          // source
            if (sourceLayout is { IsArray: false })
            {
                foreach (string field in sourceLayout.Fields)
                {
                    int srcDisp = 16 + FieldIndex(sourceLayout, field) * 8;
                    if (targetLayout.Fields.Contains(field))
                    {
                        EmitMovRegFromMem(Rax, ArrObjSlot);
                        EmitMovRegFromMemDisp(Rcx, Rax, srcDisp);
                        EmitMovMemFromReg(DynValueSlot, Rcx);
                        EmitMovRegFromMem(Rax, ArrNewSlot);
                        EmitMovMemDispFromReg(16 + FieldIndex(targetLayout, field) * 8, Rax, Rcx);
                        // Mirror the fixed-field write (TR-040 read preference).
                        EmitLeaString(Rax, internStringBlob(field));
                        EmitMovMemFromReg(DynKeySlot, Rax);
                        EmitMovRegFromMem(Rax, ArrNewSlot);
                        EmitMovMemFromReg(DynObjSlot, Rax);
                        EmitDynStore(mayBeString: false);
                    }
                    else
                    {
                        EmitLeaString(Rax, internStringBlob(field));
                        EmitMovMemFromReg(DynKeySlot, Rax);
                        EmitMovRegFromMem(Rax, ArrObjSlot);
                        EmitMovRegFromMemDisp(Rax, Rax, srcDisp);
                        EmitMovMemFromReg(DynValueSlot, Rax);
                        EmitMovRegFromMem(Rax, ArrNewSlot);
                        EmitMovMemFromReg(DynObjSlot, Rax);
                        EmitDynStore(mayBeString: false);
                    }
                }
            }
            string loopLabel = NewLocalLabel("obj-spread-loop");
            string nextNodeLabel = NewLocalLabel("obj-spread-next");
            string doneLabel = NewLocalLabel("obj-spread-done");
            string collectLabel = NewLocalLabel("obj-spread-collect");
            string collectedLabel = NewLocalLabel("obj-spread-collected");
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitJumpIfNotHeapShaped(doneLabel);
            EmitRuntimeDynDisp(false);                   // rcx = dyn head qword index (rax preserved)
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 0);
            EmitMovMemFromReg(SlotOffset("$strArg"), Rdx); // source cursor
            // Pass 1: collect source entries into a temp chain in insertion
            // order (prepends while walking the reverse-insertion source
            // chain), so pass 2's prepend-stores leave the target chain in
            // the standard reverse-insertion shape Object.keys expects.
            EmitXor32(Rax);
            EmitMovMemFromReg(ArrTmp2Slot, Rax);          // temp head = null
            MarkLocalLabel(collectLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$strArg"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, collectedLabel);            // je collected (chain exhausted)
            EmitMovRegFromMemDisp(Rax, Rax, 16);
            EmitMovMemFromReg(DynKeySlot, Rax);           // park key
            EmitMovRegFromMem(Rax, SlotOffset("$strArg"));
            EmitMovRegFromMemDisp(Rax, Rax, 24);
            EmitMovMemFromReg(DynValueSlot, Rax);         // park value
            EmitAllocRaw(3, 3, 40);                       // temp node {key,value,next}
            EmitMovRegFromMem(Rcx, DynKeySlot);
            EmitMovMemDispFromReg(16, Rax, Rcx);
            EmitMovRegFromMem(Rcx, DynValueSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);
            EmitMovRegFromMem(Rcx, ArrTmp2Slot);
            EmitMovMemDispFromReg(32, Rax, Rcx);
            EmitMovMemFromReg(ArrTmp2Slot, Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$strArg"));
            EmitMovRegFromMemDisp(Rax, Rax, 32);          // next source node
            EmitMovMemFromReg(SlotOffset("$strArg"), Rax);
            EmitJmp(collectLabel);
            MarkLocalLabel(collectedLabel);
            EmitMovRegFromMem(Rax, ArrTmp2Slot);
            EmitMovMemFromReg(SlotOffset("$strArg"), Rax); // pass-2 cursor = temp head
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$strArg"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneLabel);                // je done (map exhausted)
            EmitMovRegFromMemDisp(Rax, Rax, 16);
            EmitMovMemFromReg(DynKeySlot, Rax);          // key
            EmitMovRegFromMem(Rax, SlotOffset("$strArg"));
            EmitMovRegFromMemDisp(Rax, Rax, 24);
            EmitMovMemFromReg(DynValueSlot, Rax);        // value
            foreach (string field in targetLayout.Fields)
            {
                string foundLabel = NewLocalLabel("obj-spread-field-found");
                string nextFieldLabel = NewLocalLabel("obj-spread-field-next");
                EmitKeyEqualsLiteral(field, foundLabel, nextFieldLabel);
                MarkLocalLabel(foundLabel);
                EmitMovRegFromMem(Rax, ArrNewSlot);
                EmitMovRegFromMem(Rcx, DynValueSlot);
                EmitMovMemDispFromReg(16 + FieldIndex(targetLayout, field) * 8, Rax, Rcx);
                // Mirror the fixed-field write (TR-040 read preference).
                EmitMovRegFromMem(Rax, ArrNewSlot);
                EmitMovMemFromReg(DynObjSlot, Rax);
                EmitDynStore(mayBeString: false);
                EmitJmp(nextNodeLabel);
                MarkLocalLabel(nextFieldLabel);
            }
            EmitMovRegFromMem(Rax, ArrNewSlot);
            EmitMovMemFromReg(DynObjSlot, Rax);
            EmitDynStore(mayBeString: false);
            MarkLocalLabel(nextNodeLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$strArg"));
            EmitMovRegFromMemDisp(Rax, Rax, 32);         // next node
            EmitMovMemFromReg(SlotOffset("$strArg"), Rax);
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Spread into an array literal target (TR-039): copies source
        /// elements (array) or 1-char strings (string) at the counter slot named
        /// by "slot:{name}", growing the target and advancing counter + length.</summary>
        private void EmitAssignSpread(IrInstruction instruction)
        {
            if (instruction.Left is null || instruction.Right is null) throw Unsupported(instruction);
            IrOperand target = instruction.Left.Value;
            IrOperand source = instruction.Right.Value;
            if (OperandLayout(target) is { IsArray: false } targetObjectLayout)
            {
                EmitAssignObjectSpread(instruction, target, source, targetObjectLayout);
                return;
            }
            if (OperandLayout(target) is not { IsArray: true })
                throw Unsupported("AssignSpread on a target without a known layout", instruction);
            if (instruction.Name is not { } spreadName || !spreadName.StartsWith("slot:", StringComparison.Ordinal))
                throw Unsupported("AssignSpread without a counter slot", instruction);
            int counterSlot = SlotOffset(spreadName[5..]);
            string op = OperationName(instruction);
            string loopLabel = NewLocalLabel("spread-loop");
            string doneLabel = NewLocalLabel("spread-done");

            LoadIntOperand(target, Rax, op);
            EmitMovMemFromReg(ArrObjSlot, Rax);
            LoadIntOperand(source, Rax, op);
            EmitMovMemFromReg(ArrTmpSlot, Rax);          // src ptr
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(ArrLenSlot, Rcx);          // src length
            EmitMovRegFromMem(Rax, counterSlot);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitRegReg(0x01, Rax, Rcx);                  // counter + srcLen
            EmitMovMemFromReg(ArrTmp2Slot, Rax);         // required
            EmitGrowArrayIfNeeded(target);

            if (IsStringOperand(source))
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(ArrIdxSlot, Rax);
                MarkLocalLabel(loopLabel);
                EmitMovRegFromMem(Rax, ArrIdxSlot);
                EmitMovRegFromMem(Rcx, ArrLenSlot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, doneLabel);            // jae done
                EmitMovRegFromMem(Rax, ArrTmpSlot);
                EmitMovRegFromMem(Rcx, ArrIdxSlot);
                EmitMovzxRegFromIndex(Rax, Rax, Rcx, 16);
                EmitMovMemFromReg(ArrResSlot, Rax);      // char code
                EmitAllocRaw(1, 2, 32);
                EmitMovRegFromMem(Rcx, ArrResSlot);
                EmitXor32(Rdx);
                EmitStoreCharWord(Rcx, Rax, Rdx);
                EmitMovMemFromReg(ArrElemSlot, Rax);     // 1-char string
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMem(Rcx, counterSlot);
                EmitMovRegFromMem(Rdx, ArrIdxSlot);
                EmitRegReg(0x01, Rcx, Rdx);              // counter + idx
                EmitMovRegFromMem(Rdx, ArrElemSlot);
                EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
                EmitIncSlot("$arrIdx");
                EmitJmp(loopLabel);
                MarkLocalLabel(doneLabel);
            }
            else
            {
                EmitMovRegFromMem(Rcx, ArrLenSlot);
                Emit(0x48, 0xC1, 0xE1, 0x03);            // shl rcx, 3 (bytes)
                EmitMovRegFromMem(Rsi, ArrTmpSlot);
                Emit(0x48, 0x83, 0xC6, 0x10);            // add rsi, 16
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMem(Rdi, counterSlot);
                Emit(0x48, 0xC1, 0xE7, 0x03);            // shl rdi, 3
                EmitRegReg(0x01, Rdi, Rax);
                Emit(0x48, 0x83, 0xC7, 0x10);            // add rdi, 16
                Emit(0xF3, 0xA4);                        // rep movsb
            }

            // counter += srcLen; header[0] = counter
            EmitMovRegFromMem(Rax, counterSlot);
            EmitMovRegFromMem(Rdx, ArrLenSlot);
            EmitRegReg(0x01, Rax, Rdx);
            EmitMovMemFromReg(counterSlot, Rax);
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, counterSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);          // header[0] = counter
        }

    }
}
