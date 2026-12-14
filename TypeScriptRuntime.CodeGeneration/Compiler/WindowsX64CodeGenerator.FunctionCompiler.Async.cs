// <summary>
// WindowsX64CodeGenerator.FunctionCompiler.Async.cs — promises, timers & the event loop
//
// Part of the FunctionCompiler partial class: promise objects and the
// microtask queue, env-global materialization, unhandled-rejection
// reporting, timers/nextTick, and the epilogue drain loop that alternates
// microtasks, timers, and socket steps.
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
        /// <summary>Global heap environment (TR-036): built once (env object with one
        /// single-field cell per canonical field), cached at blob+56.</summary>
        private void EmitEnvGlobal(IrInstruction instruction)
        {
            if (instruction.Result is null) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            string haveLabel = NewLocalLabel("env-global-have");
            string buildLabel = NewLocalLabel("env-global-build");
            string storeLabel = NewLocalLabel("env-global-store");

            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 56);   // cached global env?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, buildLabel);         // je build when cache is null
            EmitRegReg(0x89, Rax, Rcx);
            EmitJmp(storeLabel);
            MarkLocalLabel(buildLabel);
            // +2 trailing slots (dyn head, prototype): dyn walks on the
            // global env (env-init cell copies go through the dyn path)
            // read the head at 16+count*8, which must be inside the alloc.
            EmitAllocRaw(envFields.Count, envFields.Count, 16 + (envFields.Count + 2) * 8);
            EmitMovMemFromReg(SlotOffset("$pathBase"), Rax);
            for (int i = 0; i < envFields.Count; i++)
            {
                EmitAllocRaw(1, 1, 24);            // cell { value }
                EmitMovMemFromReg(SlotOffset("$concatR"), Rax);
                EmitMovRegFromMem(Rax, SlotOffset("$pathBase"));
                EmitMovRegFromMem(Rcx, SlotOffset("$concatR"));
                EmitMovMemDispFromReg(16 + i * 8, Rax, Rcx);
            }
            EmitLeaString(Rcx, 0);
            EmitMovRegFromMem(Rax, SlotOffset("$pathBase"));
            EmitMovMemDispFromReg(56, Rcx, Rax);   // cache blob.globalEnv
            MarkLocalLabel(storeLabel);
            EmitMovMemFromReg(resultSlot, Rax);
        }

        // ---------- promise runtime (TR-033) ----------
        // Promise object: header[0]=4, header[8]=magic; fields state(+16),
        // value(+24), then-head(+32), then-tail(+40). Handler object fields:
        // onFulfilled(+16), onRejected(+24), child(+32), next(+40), kind(+48;
        // 0=then, 1=adopt, 2=finally, 3=finally-wait, 4=all-element, 5=race),
        // auxState(+56; all-element index), auxValue(+64), auxPromise(+72; all state).
        // Task object fields: promise(+16), handler(+24), nextTask(+32), queued
        // in blob0[16..24]. Blob0: +0 handler head, +8 thrown value, +16 mt head,
        // +24 mt tail, +32 call depth, +40 draining flag.

        private const long PromiseMagic = 0x50524F4D49534544; // "PROMISET"

        private int PromPtrSlot => SlotOffset("$promPtr");
        private int PromValueSlot => SlotOffset("$promValue");
        private int PromStateSlot => SlotOffset("$promState");
        private int PromParentSlot => SlotOffset("$promParent");
        private int PromHandlerSlot => SlotOffset("$promHandler");
        private int PromTaskSlot => SlotOffset("$promTask");
        private int PromCurSlot => SlotOffset("$promCur");
        private int PromNextSlot => SlotOffset("$promNext");
        private int MtTaskSlot => SlotOffset("$mtTask");
        private int MtPromiseSlot => SlotOffset("$mtPromise");
        private int MtHandlerSlot => SlotOffset("$mtHandler");
        private int MtChildSlot => SlotOffset("$mtChild");
        private int MtCbSlot => SlotOffset("$mtCb");
        private int MtCbResultSlot => SlotOffset("$mtCbResult");
        private int MtKindSlot => SlotOffset("$mtKind");
        private int MtStateSlot => SlotOffset("$mtState");
        private int MtValueSlot => SlotOffset("$mtValue");
        private int MtThrewSlot => SlotOffset("$mtThrew");

        /// <summary>VirtualAlloc a zeroed object; rax = pointer (traps on failure).</summary>
        private void EmitAllocRaw(long header0, long header8, int totalSize)
        {
            EmitXor32(Rcx);
            EmitMovRegImm64(Rdx, totalSize);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            Emit(0x48, 0xC7, 0x00); EmitInt32((int)header0);          // [rax] = header0
            if (header8 is >= int.MinValue and <= int.MaxValue)
            {
                Emit(0x48, 0xC7, 0x40, 0x08); EmitInt32((int)header8); // [rax+8] = header8
            }
            else
            {
                EmitMovRegImm64(Rcx, header8);
                EmitMovMemDispFromReg(8, Rax, Rcx);
            }
        }

        private void EmitAllocPromiseToSlot(int slot)
        {
            // Promise layout: fields state(+16), value(+24), then-head(+32),
            // then-tail(+40), handled flag(+48), registry next(+56) (TR-048).
            EmitAllocRaw(4, PromiseMagic, 64);
            EmitMovMemFromReg(slot, Rax);
            // Link into the blob registry (+128) for unhandled scanning.
            EmitLeaString(Rcx, 0);
            EmitMovRegFromMemDisp(Rdx, Rcx, 128);
            EmitMovMemDispFromReg(56, Rax, Rdx);
            EmitMovMemDispFromReg(128, Rcx, Rax);
        }

        /// <summary>Jump to notPromiseLabel unless rax could be a heap promise pointer.
        /// Values are untagged, so small/unaligned integers must never be dereferenced
        /// as promise objects during adoption/await checks (TR-034).</summary>
        private void EmitJumpIfNotPromiseLike(string notPromiseLabel)
        {
            EmitRegReg(0x89, Rcx, Rax);              // mov rcx, rax
            Emit(0x48, 0x83, 0xE1, 0x07);            // and rcx, 7
            EmitJccLocal(0x5, notPromiseLabel);      // jne notPromise (unaligned)
            EmitMovRegImm64(Rdx, 0x10000);
            EmitRegReg(0x39, Rax, Rdx);              // cmp rax, rdx
            EmitJccLocal(0x2, notPromiseLabel);      // jb notPromise (below heap range)
        }

        /// <summary>cmp [ptrReg+8] against the promise magic (flags set; ptrReg not rcx/rdx).</summary>
        private void EmitCmpPromiseMagic(int ptrReg)
        {
            EmitMovRegFromMemDisp(Rcx, ptrReg, 8);
            EmitMovRegImm64(Rdx, PromiseMagic);
            EmitRegReg(0x39, Rcx, Rdx); // cmp rcx, rdx
        }

        /// <summary>Enqueue a microtask for (promiseSlot, handlerSlot); inputs are slot offsets.</summary>
        private void EmitEnqueueTask(int promiseSlot, int handlerSlot)
        {
            string nonemptyLabel = NewLocalLabel("mt-enqueue-tail");
            string doneLabel = NewLocalLabel("mt-enqueue-done");
            EmitAllocRaw(3, 3, 40);
            EmitMovMemFromReg(PromTaskSlot, Rax);
            EmitMovRegFromMem(Rcx, promiseSlot);
            EmitMovMemDispFromReg(16, Rax, Rcx);   // task.promise
            EmitMovRegFromMem(Rcx, handlerSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);   // task.handler
            EmitLeaString(Rcx, 0);                  // rcx = &blob
            EmitMovRegFromMemDisp(Rdx, Rcx, 24);   // rdx = tail
            EmitRegReg(0x85, Rdx, Rdx);
            EmitJccNotEqual(nonemptyLabel);
            EmitMovRegFromMem(Rax, PromTaskSlot);
            EmitMovMemDispFromReg(16, Rcx, Rax);   // head = task
            EmitMovMemDispFromReg(24, Rcx, Rax);   // tail = task
            EmitJmp(doneLabel);
            MarkLocalLabel(nonemptyLabel);
            EmitMovMemDispFromReg(32, Rdx, Rax);   // tail.nextTask = task (rax still task)
            EmitMovMemDispFromReg(24, Rcx, Rax);   // tail = task
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Append handler to the promise's handler list; enqueue a task if already settled.
        /// Registration marks the promise handled for unhandled-rejection
        /// reporting (TR-048).</summary>
        private void EmitRegisterHandler(int parentSlot, int handlerSlot)
        {
            string handledDoneLabel = NewLocalLabel("prom-handled-done");
            EmitMovRegFromMem(Rax, parentSlot);
            EmitRegReg(0x89, Rcx, Rax);
            Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
            EmitJccLocal(0x5, handledDoneLabel); // jne done (unaligned)
            EmitMovRegImm64(Rdx, 0x10000);
            EmitRegReg(0x39, Rax, Rdx);
            EmitJccLocal(0x2, handledDoneLabel); // jb done (below heap range)
            EmitMovRegImm64(Rdx, 1);
            EmitMovMemDispFromReg(48, Rax, Rdx); // handled = 1
            MarkLocalLabel(handledDoneLabel);
            string tailLabel = NewLocalLabel("prom-tail");
            string appendedLabel = NewLocalLabel("prom-appended");
            string doneLabel = NewLocalLabel("prom-registered");
            EmitMovRegFromMem(Rax, parentSlot);
            EmitMovRegFromMem(Rcx, handlerSlot);
            EmitMovRegFromMemDisp(Rdx, Rax, 40);   // tail
            EmitRegReg(0x85, Rdx, Rdx);
            EmitJccNotEqual(tailLabel);
            EmitMovMemDispFromReg(32, Rax, Rcx);   // head = handler
            EmitJmp(appendedLabel);
            MarkLocalLabel(tailLabel);
            EmitMovMemDispFromReg(40, Rdx, Rcx);   // tail.next = handler
            MarkLocalLabel(appendedLabel);
            EmitMovRegFromMem(Rax, parentSlot);
            EmitMovRegFromMem(Rcx, handlerSlot);
            EmitMovMemDispFromReg(40, Rax, Rcx);   // tail = handler
            EmitMovRegFromMem(Rax, parentSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);   // state
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccEqualLocal(doneLabel);
            EmitEnqueueTask(parentSlot, handlerSlot);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Settle $promPtr to the given state with $promValue (first settlement wins),
        /// enqueueing a task per registered handler.</summary>
        private void EmitSettlePromise(int? immediateState)
        {
            string loopLabel = NewLocalLabel("prom-settle-loop");
            string doneLabel = NewLocalLabel("prom-settled");
            EmitMovRegFromMem(Rax, PromPtrSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(doneLabel);            // already settled: no-op
            if (immediateState is { } state)
            {
                Emit(0x48, 0xC7, 0x40, 0x10); EmitInt32(state); // [rax+16] = state
            }
            else
            {
                EmitMovRegFromMem(Rcx, PromStateSlot);
                EmitMovMemDispFromReg(16, Rax, Rcx);
            }
            EmitMovRegFromMem(Rcx, PromValueSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);   // [rax+24] = value
            EmitMovRegFromMemDisp(Rcx, Rax, 32);
            EmitMovMemFromReg(PromCurSlot, Rcx);   // cur = head
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(doneLabel);
            EmitMovRegFromMemDisp(Rcx, Rax, 40);
            EmitMovMemFromReg(PromNextSlot, Rcx);  // next = cur.next
            EmitEnqueueTask(PromPtrSlot, PromCurSlot);
            EmitMovRegFromMem(Rcx, PromNextSlot);
            EmitMovMemFromReg(PromCurSlot, Rcx);
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Resolve $promPtr with $promValue, adopting it if it is a promise.</summary>
        private void EmitResolvePromise()
        {
            string plainLabel = NewLocalLabel("prom-plain");
            string doneLabel = NewLocalLabel("prom-resolved");
            EmitMovRegFromMem(Rax, PromPtrSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(doneLabel);            // already settled: no-op
            EmitMovRegFromMem(Rax, PromValueSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(plainLabel);
            EmitJumpIfNotPromiseLike(plainLabel);
            EmitCmpPromiseMagic(Rax);
            EmitJccNotEqual(plainLabel);
            // Adopt: register a kind=1 handler on the value promise.
            EmitAllocRaw(8, 8, 80);
            EmitMovMemFromReg(PromHandlerSlot, Rax);
            EmitMovRegFromMem(Rcx, PromPtrSlot);
            EmitMovMemDispFromReg(32, Rax, Rcx);   // handler.child = $promPtr (rax still handler)
            Emit(0x48, 0xC7, 0x40, 0x30); EmitInt32(1); // handler.kind = 1 (adopt)
            EmitMovRegFromMem(Rcx, PromValueSlot);
            EmitMovMemFromReg(PromParentSlot, Rcx);
            EmitRegisterHandler(PromParentSlot, PromHandlerSlot);
            EmitJmp(doneLabel);
            MarkLocalLabel(plainLabel);
            EmitSettlePromise(1);
            MarkLocalLabel(doneLabel);
        }

        private void EmitPromiseCall(IrInstruction instruction, string target)
        {
            switch (target)
            {
                case "$promiseNew":
                {
                    if (instruction.Result is null) throw Unsupported(instruction);
                    EmitAllocPromiseToSlot(SlotOffset(instruction.Result));
                    break;
                }
                case "$promiseResolveStatic":
                {
                    if (instruction.Arguments.Count != 1) throw Unsupported(instruction);
                    LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$promiseResolve");
                    EmitMovMemFromReg(PromValueSlot, Rax);
                    EmitAllocPromiseToSlot(PromPtrSlot);
                    EmitResolvePromise();
                    if (instruction.Result is not null)
                    {
                        EmitMovRegFromMem(Rax, PromPtrSlot);
                        EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                    }
                    break;
                }
                case "$promiseRejectStatic":
                {
                    if (instruction.Arguments.Count != 1) throw Unsupported(instruction);
                    LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$promiseReject");
                    EmitMovMemFromReg(PromValueSlot, Rax);
                    EmitAllocPromiseToSlot(PromPtrSlot);
                    EmitSettlePromise(2);
                    if (instruction.Result is not null)
                    {
                        EmitMovRegFromMem(Rax, PromPtrSlot);
                        EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                    }
                    break;
                }
                case "$promiseThen": EmitPromiseThen(instruction); break;
                case "$promiseAll": EmitPromiseAllRace(instruction, combinator: 0); break;
                case "$promiseRace": EmitPromiseAllRace(instruction, combinator: 1); break;
                case "$promiseAllSettled": EmitPromiseAllRace(instruction, combinator: 2); break;
                case "$promiseAny": EmitPromiseAllRace(instruction, combinator: 3); break;
                case "$promiseSettleResolve":
                {
                    if (instruction.Arguments.Count != 2) throw Unsupported(instruction);
                    LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$promiseSettleResolve");
                    EmitMovMemFromReg(PromPtrSlot, Rax);
                    LoadIntOperand(instruction.Arguments[1].Operand, Rax, "$promiseSettleResolve");
                    EmitMovMemFromReg(PromValueSlot, Rax);
                    EmitResolvePromise();
                    break;
                }
                case "$promiseSettleReject":
                {
                    if (instruction.Arguments.Count != 2) throw Unsupported(instruction);
                    LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$promiseSettleReject");
                    EmitMovMemFromReg(PromPtrSlot, Rax);
                    LoadIntOperand(instruction.Arguments[1].Operand, Rax, "$promiseSettleReject");
                    EmitMovMemFromReg(PromValueSlot, Rax);
                    EmitSettlePromise(2);
                    break;
                }
                case "$promiseSettleBound":
                {
                    // Bound resolve/reject object {promise(+16), fulfilled(+24)} (TR-034).
                    if (instruction.Arguments.Count != 2) throw Unsupported(instruction);
                    string resolveLabel = NewLocalLabel("prom-bound-resolve");
                    string doneLabel = NewLocalLabel("prom-bound-done");
                    LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$promiseSettleBound");
                    EmitMovMemFromReg(PromParentSlot, Rax);
                    EmitMovRegFromMemDisp(Rcx, Rax, 16);
                    EmitMovMemFromReg(PromPtrSlot, Rcx);
                    EmitMovRegFromMemDisp(Rcx, Rax, 24);
                    EmitMovMemFromReg(PromStateSlot, Rcx);
                    LoadIntOperand(instruction.Arguments[1].Operand, Rax, "$promiseSettleBound");
                    EmitMovMemFromReg(PromValueSlot, Rax);
                    EmitMovRegFromMem(Rax, PromStateSlot);
                    EmitMovRegImm64(Rdx, 1);
                    EmitRegReg(0x39, Rax, Rdx);
                    EmitJccLocal(0x4, resolveLabel);   // je resolve
                    EmitSettlePromise(2);
                    EmitJmp(doneLabel);
                    MarkLocalLabel(resolveLabel);
                    EmitResolvePromise();
                    MarkLocalLabel(doneLabel);
                    break;
                }
                default: throw Unsupported(target, instruction);
            }
        }

        /// <summary>Promise.all / Promise.race (TR-035) over a runtime array:
        /// each element gets an internal kind=4/5 handler (or settles immediately
        /// when it is not a promise); all() fulfils with a fresh results array.</summary>
        /// <summary>allSettled status object {status, value|reason} (dyn
        /// object) into $promCur (TR-048).</summary>
        private void EmitSettledStatusObject(bool fulfilled, int valueSlot)
        {
            EmitAllocRaw(0, 0, 32);
            EmitMovMemFromReg(PromCurSlot, Rax);
            EmitFsDynStoreString(PromCurSlot, "status", fulfilled ? "fulfilled" : "rejected");
            EmitFsDynStore(PromCurSlot, fulfilled ? "value" : "reason", valueSlot);
        }

        /// <summary>AggregateError object {name,message,errors} for Promise.any
        /// exhaustion (TR-048); pointer left in rax.</summary>
        private void EmitAggregateError(int errorsSlot)
        {
            EmitAllocRaw(0, 0, 32);
            EmitMovMemFromReg(PromCurSlot, Rax);
            EmitFsDynStoreString(PromCurSlot, "name", "AggregateError");
            EmitFsDynStoreString(PromCurSlot, "message", "All promises were rejected");
            EmitFsDynStore(PromCurSlot, "errors", errorsSlot);
            EmitMovRegFromMem(Rax, PromCurSlot);
        }

        /// <summary>Promise combinators (TR-035/TR-048): combinator 0=all,
        /// 1=race, 2=allSettled, 3=any. Handler kinds: 4=all-element,
        /// 5=race-element, 6=allSettled-element, 7=any-element.</summary>
        private void EmitPromiseAllRace(IrInstruction instruction, int combinator)
        {
            if (instruction.Arguments.Count != 2) throw Unsupported(instruction);
            int stateSlot = SlotOffset("$allState");
            int resultsSlot = SlotOffset("$allResults");
            int indexSlot = SlotOffset("$allIndex");
            int elemSlot = SlotOffset("$allElem");
            int totalSlot = SlotOffset("$pathTotal");
            string loopTopLabel = NewLocalLabel("prom-all-top");
            string doneLabel = NewLocalLabel("prom-all-done");
            string notPromiseLabel = NewLocalLabel("prom-all-not-promise");
            string nextElemLabel = NewLocalLabel("prom-all-next");

            LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$promiseAllRace");
            EmitMovMemFromReg(PromPtrSlot, Rax);            // result promise
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, "$promiseAllRace");
            EmitMovMemFromReg(PromParentSlot, Rax);         // input array
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(totalSlot, Rcx);              // count

            if (combinator != 1)
            {
                // results = fresh array of count elements
                EmitMovRegFromMem(Rdx, totalSlot);
                EmitRegReg(0x01, Rdx, Rdx);
                EmitRegReg(0x01, Rdx, Rdx);
                EmitRegReg(0x01, Rdx, Rdx);
                // +48: header plus slack so dyn-find walks on the array
                // (unknown-layout element loads) land in zeroed capacity.
                Emit(0x48, 0x83, 0xC2, 0x30);               // add rdx, 48
                EmitXor32(Rcx);
                Emit(0x41, 0xB8); EmitInt32(0x3000);
                Emit(0x41, 0xB9); EmitInt32(0x40);
                EmitCallVirtualAllocRaw();
                EmitMovMemFromReg(resultsSlot, Rax);
                EmitMovRegFromMem(Rcx, totalSlot);
                EmitMovMemDispFromReg(0, Rax, Rcx);
                EmitMovMemDispFromReg(8, Rax, Rcx);
                // state = { remaining: count, results, resultPromise }
                EmitAllocRaw(3, 3, 40);
                EmitMovMemFromReg(stateSlot, Rax);
                EmitMovRegFromMem(Rcx, totalSlot);
                EmitMovMemDispFromReg(16, Rax, Rcx);
                EmitMovRegFromMem(Rcx, resultsSlot);
                EmitMovMemDispFromReg(24, Rax, Rcx);
                EmitMovRegFromMem(Rcx, PromPtrSlot);
                EmitMovMemDispFromReg(32, Rax, Rcx);
                EmitXor32(Rax);
                EmitMovMemFromReg(indexSlot, Rax);          // index = 0 (before the jump below)
                // count == 0: fulfil immediately with the empty results array
                EmitMovRegFromMem(Rax, totalSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x5, loopTopLabel);            // jne loop (index initialized below)
                if (combinator == 3)
                {
                    // Promise.any([]) rejects with an AggregateError.
                    EmitAggregateError(resultsSlot);
                    EmitMovMemFromReg(PromValueSlot, Rax);
                    EmitSettlePromise(2);
                }
                else
                {
                    EmitMovRegFromMem(Rax, resultsSlot);
                    EmitMovMemFromReg(PromValueSlot, Rax);
                    EmitSettlePromise(1);
                }
                EmitJmp(doneLabel);
            }

            EmitXor32(Rax);
            EmitMovMemFromReg(indexSlot, Rax);
            MarkLocalLabel(loopTopLabel);
            EmitMovRegFromMem(Rax, indexSlot);
            EmitMovRegFromMem(Rcx, totalSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                   // jae done
            EmitMovRegFromMem(Rax, PromParentSlot);
            EmitMovRegFromMem(Rcx, indexSlot);
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 16);         // element
            EmitMovMemFromReg(elemSlot, Rdx);
            EmitRegReg(0x85, Rax, Rax);                     // (rax holds array; reload elem below)
            EmitMovRegFromMem(Rax, elemSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, notPromiseLabel);             // je notPromise (null)
            EmitJumpIfNotPromiseLike(notPromiseLabel);
            EmitCmpPromiseMagic(Rax);
            EmitJccLocal(0x5, notPromiseLabel);             // jne notPromise

            // Promise element: register an internal handler.
            EmitAllocRaw(8, 8, 80);
            EmitMovMemFromReg(PromHandlerSlot, Rax);
            EmitMovRegFromMem(Rcx, PromPtrSlot);
            EmitMovMemDispFromReg(32, Rax, Rcx);            // child = result promise
            Emit(0x48, 0xC7, 0x40, 0x30); EmitInt32(combinator switch { 1 => 5, 2 => 6, 3 => 7, _ => 4 }); // kind
            if (combinator != 1)
            {
                EmitMovRegFromMem(Rcx, indexSlot);
                EmitMovMemDispFromReg(56, Rax, Rcx);        // auxState = index
                EmitMovRegFromMem(Rcx, stateSlot);
                EmitMovMemDispFromReg(72, Rax, Rcx);        // auxPromise = state object
            }
            EmitRegisterHandler(elemSlot, PromHandlerSlot);
            EmitJmp(nextElemLabel);

            MarkLocalLabel(notPromiseLabel);
            if (combinator is 1 or 3)
            {
                // race/any: a non-promise element fulfils immediately
                // (settle-once makes later settlements no-ops).
                EmitMovRegFromMem(Rax, elemSlot);
                EmitMovMemFromReg(PromValueSlot, Rax);
                EmitSettlePromise(1);
            }
            else
            {
                // all/allSettled: results[index] = element (wrapped for
                // allSettled); remaining--; settle at zero.
                if (combinator == 2)
                {
                    EmitSettledStatusObject(fulfilled: true, elemSlot);
                    EmitMovRegFromMem(Rdx, PromCurSlot);
                    EmitMovRegFromMem(Rax, resultsSlot);
                    EmitMovRegFromMem(Rcx, indexSlot);
                }
                else
                {
                    EmitMovRegFromMem(Rax, resultsSlot);
                    EmitMovRegFromMem(Rcx, indexSlot);
                    EmitMovRegFromMem(Rdx, elemSlot);
                }
                EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
                EmitMovRegFromMem(Rax, stateSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 16);
                Emit(0x48, 0xFF, 0xC9);                     // dec rcx
                EmitMovMemDispFromReg(16, Rax, Rcx);
                EmitRegReg(0x85, Rcx, Rcx);
                EmitJccLocal(0x5, nextElemLabel);           // jne next
                EmitMovRegFromMem(Rax, resultsSlot);
                EmitMovMemFromReg(PromValueSlot, Rax);
                EmitSettlePromise(1);
            }

            MarkLocalLabel(nextElemLabel);
            EmitIncSlot("$allIndex");
            EmitJmp(loopTopLabel);
            MarkLocalLabel(doneLabel);
        }

        private void EmitPromiseThen(IrInstruction instruction)
        {
            if (instruction.Arguments.Count != 5) throw Unsupported(instruction);
            int kind = (int)(instruction.Arguments[4].Operand.Constant?.Number ?? 0);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$promiseThen");
            EmitMovMemFromReg(PromParentSlot, Rax);
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, "$promiseThen");
            EmitMovMemFromReg(MtCbSlot, Rax);      // onFulfilled (scratch)
            LoadIntOperand(instruction.Arguments[2].Operand, Rax, "$promiseThen");
            EmitMovMemFromReg(MtValueSlot, Rax);   // onRejected (scratch)
            LoadIntOperand(instruction.Arguments[3].Operand, Rax, "$promiseThen");
            EmitMovMemFromReg(MtChildSlot, Rax);   // child (scratch)
            EmitAllocRaw(8, 8, 80);
            EmitMovMemFromReg(PromHandlerSlot, Rax);
            EmitMovRegFromMem(Rcx, MtCbSlot);
            EmitMovMemDispFromReg(16, Rax, Rcx);   // onFulfilled
            EmitMovRegFromMem(Rcx, MtValueSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);   // onRejected
            EmitMovRegFromMem(Rcx, MtChildSlot);
            EmitMovMemDispFromReg(32, Rax, Rcx);   // child
            Emit(0x48, 0xC7, 0x40, 0x30); EmitInt32(kind); // kind
            EmitRegisterHandler(PromParentSlot, PromHandlerSlot);
        }

        /// <summary>Invoke $mtCb (with $mtValue as its argument when passValue) under a
        /// native handler record; sets $mtThrew/$mtCbResult (reason lands in $mtValue).</summary>
        private void EmitInvokeMicrotaskCallback(bool passValue)
        {
            int recSlot = SlotOffset("$mtRec");
            string catchLabel = NewLocalLabel("mt-catch");
            string afterLabel = NewLocalLabel("mt-after");
            EmitXor32(Rax);
            EmitMovMemFromReg(MtThrewSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(recSlot, Rcx);                       // record.prev
            EmitLeaBlock(Rax, catchLabel);
            EmitMovMemFromReg(SlotOffset("$mtRec#addr"), Rax);     // record.handler
            EmitMovMemFromReg(SlotOffset("$mtRec#rbp"), Rbp);
            EmitMovMemFromReg(SlotOffset("$mtRec#rsp"), Rsp);
            EmitLeaRegRspDisp(Rax, SlotOffset("$mtExc"));
            EmitLeaRegRspDisp(Rdx, recSlot);
            EmitMovMemDispFromReg(32, Rdx, Rax);                   // record.excSlotAddr
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 32);
            EmitLeaRegRspDisp(Rdx, recSlot);
            EmitMovMemDispFromReg(40, Rdx, Rcx);                   // record.depth
            EmitLeaString(Rax, 0);
            EmitLeaRegRspDisp(Rdx, recSlot);
            EmitMovMemDispFromReg(0, Rax, Rdx);                    // head = record
            // Closures carry {code(+16), env(+24)}; env goes in r10 (TR-036).
            EmitMovRegFromMem(Rax, MtCbSlot);
            EmitMovRegFromMemDisp(R10, Rax, 24);
            EmitMovRegFromMemDisp(Rax, Rax, 16);
            if (passValue) EmitMovRegFromMem(Rcx, MtValueSlot);
            EmitSubRsp(32);
            Emit(0xFF, 0xD0);                                      // call rax
            EmitAddRsp(32);
            EmitMovMemFromReg(MtCbResultSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, recSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);                    // head = record.prev
            EmitJmp(afterLabel);
            MarkLocalLabel(catchLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 8);                    // thrown reason
            EmitMovMemFromReg(MtValueSlot, Rcx);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(MtThrewSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, recSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);                    // pop record
            MarkLocalLabel(afterLabel);
        }

        private void EmitPromiseSettleChildFromMt()
        {
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitMovRegFromMem(Rax, MtValueSlot);
            EmitMovMemFromReg(PromValueSlot, Rax);
            EmitMovRegFromMem(Rax, MtStateSlot);
            EmitMovMemFromReg(PromStateSlot, Rax);
            EmitSettlePromise(null);
        }

        /// <summary>Execute the microtask in $mtTask (head handler of a settled promise).</summary>
        private void EmitExecuteMicrotask()
        {
            string endLabel = NewLocalLabel("mt-end");
            string adoptLabel = NewLocalLabel("mt-adopt");
            string finallyWaitLabel = NewLocalLabel("mt-finally-wait");
            string finallyLabel = NewLocalLabel("mt-finally");
            string thenLabel = NewLocalLabel("mt-then");
            string finallyPassLabel = NewLocalLabel("mt-finally-pass");
            string finallyRejectLabel = NewLocalLabel("mt-finally-reject");
            string finallyRejectResultLabel = NewLocalLabel("mt-finally-reject-result");
            string finallyRegisterLabel = NewLocalLabel("mt-finally-register");
            string allElementLabel = NewLocalLabel("mt-all-element");
            string allRejectLabel = NewLocalLabel("mt-all-reject");
            string settledElementLabel = NewLocalLabel("mt-settled-element");
            string settledRejectedLabel = NewLocalLabel("mt-settled-rejected");
            string settledStoreLabel = NewLocalLabel("mt-settled-store");
            string anyElementLabel = NewLocalLabel("mt-any-element");
            string anyFulfilledLabel = NewLocalLabel("mt-any-fulfilled");
            string thenFulfilledLabel = NewLocalLabel("mt-then-fulfilled");
            string thenHaveCbLabel = NewLocalLabel("mt-then-have-cb");
            string thenPassLabel = NewLocalLabel("mt-then-pass");
            string thenRejectLabel = NewLocalLabel("mt-then-reject");

            EmitMovRegFromMem(Rax, MtTaskSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);
            EmitMovMemFromReg(MtPromiseSlot, Rcx);
            EmitMovRegFromMemDisp(Rcx, Rax, 24);
            EmitMovMemFromReg(MtHandlerSlot, Rcx);
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 32);
            EmitMovMemFromReg(MtChildSlot, Rcx);
            EmitMovRegFromMemDisp(Rcx, Rax, 48);
            EmitMovMemFromReg(MtKindSlot, Rcx);
            EmitMovRegFromMem(Rax, MtPromiseSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);
            EmitMovMemFromReg(MtStateSlot, Rcx);
            EmitMovRegFromMemDisp(Rcx, Rax, 24);
            EmitMovMemFromReg(MtValueSlot, Rcx);

            // kind == 1 (adopt)
            EmitMovRegFromMem(Rcx, MtKindSlot);
            EmitMovRegImm64(Rdx, 1);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(adoptLabel);
            // kind == 3 (finally-wait)
            EmitMovRegFromMem(Rcx, MtKindSlot);
            EmitMovRegImm64(Rdx, 3);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(finallyWaitLabel);
            // kind == 2 (finally)
            EmitMovRegFromMem(Rcx, MtKindSlot);
            EmitMovRegImm64(Rdx, 2);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(finallyLabel);
            // kind == 5 (race): first settlement wins, same as adopt.
            EmitMovRegFromMem(Rcx, MtKindSlot);
            EmitMovRegImm64(Rdx, 5);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(adoptLabel);
            // kind == 4 (all-element)
            EmitMovRegFromMem(Rcx, MtKindSlot);
            EmitMovRegImm64(Rdx, 4);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(allElementLabel);
            // kind == 6 (allSettled-element, TR-048)
            EmitMovRegFromMem(Rcx, MtKindSlot);
            EmitMovRegImm64(Rdx, 6);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(settledElementLabel);
            // kind == 7 (any-element, TR-048)
            EmitMovRegFromMem(Rcx, MtKindSlot);
            EmitMovRegImm64(Rdx, 7);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(anyElementLabel);
            EmitJmp(thenLabel);

            MarkLocalLabel(adoptLabel);
            EmitPromiseSettleChildFromMt();
            EmitJmp(endLabel);

            MarkLocalLabel(finallyWaitLabel);
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 56);
            EmitMovMemFromReg(PromStateSlot, Rcx);  // auxState
            EmitMovRegFromMemDisp(Rcx, Rax, 64);
            EmitMovMemFromReg(PromValueSlot, Rcx);  // auxValue
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitSettlePromise(null);
            EmitJmp(endLabel);

            MarkLocalLabel(finallyLabel);
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);
            EmitMovMemFromReg(MtCbSlot, Rcx);       // finally callback
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccEqualLocal(finallyPassLabel);
            EmitInvokeMicrotaskCallback(passValue: false);
            EmitMovRegFromMem(Rax, MtThrewSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccNotEqual(finallyRejectLabel);
            EmitMovRegFromMem(Rax, MtCbResultSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(finallyPassLabel);
            EmitJumpIfNotPromiseLike(finallyPassLabel);
            EmitCmpPromiseMagic(Rax);
            EmitJccNotEqual(finallyPassLabel);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);   // result promise state
            EmitMovRegImm64(Rdx, 1);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(finallyPassLabel);
            EmitMovRegImm64(Rdx, 2);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(finallyRejectResultLabel);
            EmitJmp(finallyRegisterLabel);
            MarkLocalLabel(finallyPassLabel);
            EmitPromiseSettleChildFromMt();
            EmitJmp(endLabel);
            MarkLocalLabel(finallyRejectLabel);
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitMovRegFromMem(Rax, MtValueSlot);
            EmitMovMemFromReg(PromValueSlot, Rax);
            EmitSettlePromise(2);
            EmitJmp(endLabel);
            MarkLocalLabel(finallyRejectResultLabel);
            EmitMovRegFromMem(Rax, MtCbResultSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 24);
            EmitMovMemFromReg(PromValueSlot, Rcx);
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitSettlePromise(2);
            EmitJmp(endLabel);
            MarkLocalLabel(finallyRegisterLabel);
            // Register a finally-wait handler on the callback's pending promise.
            EmitAllocRaw(8, 8, 80);
            EmitMovMemFromReg(PromHandlerSlot, Rax);
            EmitMovRegFromMem(Rcx, MtChildSlot);
            EmitMovMemDispFromReg(32, Rax, Rcx);   // child
            Emit(0x48, 0xC7, 0x40, 0x30); EmitInt32(3); // kind = 3
            EmitMovRegFromMem(Rcx, MtStateSlot);
            EmitMovMemDispFromReg(56, Rax, Rcx);   // auxState
            EmitMovRegFromMem(Rcx, MtValueSlot);
            EmitMovMemDispFromReg(64, Rax, Rcx);   // auxValue
            EmitMovRegFromMem(Rcx, MtCbResultSlot);
            EmitMovMemFromReg(PromParentSlot, Rcx);
            EmitRegisterHandler(PromParentSlot, PromHandlerSlot);
            EmitJmp(endLabel);

            MarkLocalLabel(allElementLabel);
            EmitMovRegFromMem(Rax, MtStateSlot);
            EmitMovRegImm64(Rdx, 2);
            EmitRegReg(0x39, Rax, Rdx);
            EmitJccEqualLocal(allRejectLabel);       // je rejected
            // stateObj = handler.auxPromise; remaining--
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 72);
            EmitMovMemFromReg(PromParentSlot, Rcx);  // stateObj scratch
            EmitMovRegFromMem(Rax, PromParentSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);
            Emit(0x48, 0xFF, 0xC9);                  // dec rcx
            EmitMovMemDispFromReg(16, Rax, Rcx);
            EmitMovMemFromReg(PromStateSlot, Rcx);   // remaining after decrement
            // results[handler.auxState] = value
            EmitMovRegFromMem(Rax, PromParentSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 24);     // results array
            EmitMovMemFromReg(PromCurSlot, Rax);
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 56);     // index
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitMovRegFromMem(Rdx, MtValueSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
            EmitMovRegFromMem(Rax, PromStateSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, endLabel);             // jne end (still remaining)
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitMovMemFromReg(PromValueSlot, Rax);
            EmitSettlePromise(1);
            EmitJmp(endLabel);
            MarkLocalLabel(allRejectLabel);
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitMovRegFromMem(Rax, MtValueSlot);
            EmitMovMemFromReg(PromValueSlot, Rax);
            EmitSettlePromise(2);
            EmitJmp(endLabel);

            // allSettled element (TR-048): record {status,value|reason} at
            // the handler index; fulfil the child when all are recorded.
            MarkLocalLabel(settledElementLabel);
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 72);
            EmitMovMemFromReg(PromParentSlot, Rcx);  // stateObj scratch
            EmitMovRegFromMem(Rax, MtStateSlot);
            EmitMovRegImm64(Rdx, 2);
            EmitRegReg(0x39, Rax, Rdx);
            EmitJccEqualLocal(settledRejectedLabel); // je rejected
            EmitSettledStatusObject(fulfilled: true, MtValueSlot);
            EmitJmp(settledStoreLabel);
            MarkLocalLabel(settledRejectedLabel);
            EmitSettledStatusObject(fulfilled: false, MtValueSlot);
            MarkLocalLabel(settledStoreLabel);
            EmitMovRegFromMem(Rax, PromParentSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 24);     // results array
            EmitMovMemFromReg(PromStateSlot, Rax);
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 56);     // index
            EmitMovRegFromMem(Rax, PromStateSlot);
            EmitMovRegFromMem(Rdx, PromCurSlot);     // status object
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
            EmitMovRegFromMem(Rax, PromParentSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);
            Emit(0x48, 0xFF, 0xC9);                  // dec rcx (remaining)
            EmitMovMemDispFromReg(16, Rax, Rcx);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x5, endLabel);             // jne end (still remaining)
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitMovRegFromMem(Rax, PromParentSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 24);
            EmitMovMemFromReg(PromValueSlot, Rax);
            EmitSettlePromise(1);
            EmitJmp(endLabel);

            // any element (TR-048): first fulfilment wins; rejections are
            // collected and reject with AggregateError when exhausted.
            MarkLocalLabel(anyElementLabel);
            EmitMovRegFromMem(Rax, MtStateSlot);
            EmitMovRegImm64(Rdx, 1);
            EmitRegReg(0x39, Rax, Rdx);
            EmitJccEqualLocal(anyFulfilledLabel);    // je fulfilled
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 72);
            EmitMovMemFromReg(PromParentSlot, Rcx);  // stateObj scratch
            EmitMovRegFromMem(Rax, PromParentSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 24);     // errors array
            EmitMovMemFromReg(SlotOffset("$allResults"), Rax);
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 56);     // index
            EmitMovRegFromMem(Rax, SlotOffset("$allResults"));
            EmitMovRegFromMem(Rdx, MtValueSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
            EmitMovRegFromMem(Rax, PromParentSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);
            Emit(0x48, 0xFF, 0xC9);                  // dec rcx (remaining)
            EmitMovMemDispFromReg(16, Rax, Rcx);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x5, endLabel);             // jne end (still remaining)
            EmitAggregateError(SlotOffset("$allResults"));
            EmitMovMemFromReg(PromValueSlot, Rax);
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitSettlePromise(2);
            EmitJmp(endLabel);
            MarkLocalLabel(anyFulfilledLabel);
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitMovRegFromMem(Rax, MtValueSlot);
            EmitMovMemFromReg(PromValueSlot, Rax);
            EmitSettlePromise(1);
            EmitJmp(endLabel);

            MarkLocalLabel(thenLabel);
            EmitMovRegFromMem(Rax, MtStateSlot);
            EmitMovRegImm64(Rdx, 1);
            EmitRegReg(0x39, Rax, Rdx);
            EmitJccEqualLocal(thenFulfilledLabel);
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 24);   // onRejected
            EmitMovMemFromReg(MtCbSlot, Rcx);
            EmitJmp(thenHaveCbLabel);
            MarkLocalLabel(thenFulfilledLabel);
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);   // onFulfilled
            EmitMovMemFromReg(MtCbSlot, Rcx);
            MarkLocalLabel(thenHaveCbLabel);
            EmitMovRegFromMem(Rax, MtCbSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(thenPassLabel);
            EmitInvokeMicrotaskCallback(passValue: true);
            EmitMovRegFromMem(Rax, MtThrewSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccNotEqual(thenRejectLabel);
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitMovRegFromMem(Rax, MtCbResultSlot);
            EmitMovMemFromReg(PromValueSlot, Rax);
            EmitResolvePromise();
            EmitJmp(endLabel);
            MarkLocalLabel(thenPassLabel);
            EmitPromiseSettleChildFromMt();
            EmitJmp(endLabel);
            MarkLocalLabel(thenRejectLabel);
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitMovRegFromMem(Rax, MtValueSlot);
            EmitMovMemFromReg(PromValueSlot, Rax);
            EmitSettlePromise(2);
            EmitJmp(endLabel);

            MarkLocalLabel(endLabel);
        }

        /// <summary>Write the UTF-16 string whose pointer is in strSlot to
        /// stderr as UTF-8 (unhandled-rejection diagnostics, TR-048).</summary>
        private void EmitWriteStderrUtf16(int strSlot, int handleConst = -12)
        {
            int handleSlot = SlotOffset("$fsHandle");
            int bufSlot = SlotOffset("$utf8Buf");
            int writtenSlot = SlotOffset("$utf8Len");
            EmitMovRegImm64(Rcx, handleConst); // STD_OUTPUT_HANDLE (-11) / STD_ERROR_HANDLE (-12)
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetStdHandle");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovMemFromReg(handleSlot, Rax);
            EmitMovRegFromMem(Rax, strSlot);
            EmitMovRegFromMemDisp(Rdx, Rax, 0); // char length
            EmitRegReg(0x01, Rdx, Rdx);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x04); // capacity = len*4+4
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(bufSlot, Rax);
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, strSlot);
            EmitMovRegFromMemDisp(R9, R8, 0);
            Emit(0x49, 0x83, 0xC0, 0x10); // add r8, 16
            EmitMovRegFromMem(Rax, bufSlot);
            EmitRegReg(0x89, R10, R9);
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
            EmitRegReg(0x89, R8, Rax); // byte count
            EmitMovRegFromMem(Rdx, bufSlot);
            EmitMovRegFromMem(Rcx, handleSlot);
            EmitLeaRegRspDisp(R9, writtenSlot);
            EmitSubRsp(48);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);
            EmitBinderCall("WriteFile");
            EmitAddRsp(48);
        }

        /// <summary>Report promises rejected with no handler by drain time
        /// (TR-048): walk the registry (blob+128), write a diagnostic per
        /// unhandled rejection to stderr, and in standalone executables exit
        /// with code 1. Runs at most once per process (blob+136 flag).</summary>
        private void EmitReportUnhandledRejections()
        {
            string doneLabel = NewLocalLabel("unhandled-done");
            string loopLabel = NewLocalLabel("unhandled-loop");
            string nextLabel = NewLocalLabel("unhandled-next");
            string stringReasonLabel = NewLocalLabel("unhandled-string");
            string skipReasonLabel = NewLocalLabel("unhandled-skip-reason");
            string finishLabel = NewLocalLabel("unhandled-finish");
            int strSlot = SlotOffset("$strArg");
            int valueSlot = ArrTmpSlot;
            // No once-per-process flag (P3.12): each reported promise is
            // marked handled below, so later drains in the same process
            // (in-process hosts calling repeatedly) rescan correctly.
            EmitXor32(Rax);
            EmitMovMemFromReg(PromStateSlot, Rax); // found = 0
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 128);
            EmitMovMemFromReg(PromCurSlot, Rcx); // cur = registry head
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(finishLabel);
            EmitMovRegFromMemDisp(Rcx, Rax, 16); // state
            EmitMovRegImm64(Rdx, 2);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, nextLabel); // jne next (not rejected)
            EmitMovRegFromMemDisp(Rcx, Rax, 48); // handled
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(nextLabel);
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 24); // reason value
            EmitMovMemFromReg(valueSlot, Rcx);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(PromStateSlot, Rax); // found = 1
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitMovRegImm64(Rcx, 1);
            EmitMovMemDispFromReg(48, Rax, Rcx); // handled = reported (scan once per promise)
            EmitLeaString(Rax, internStringBlob("UnhandledPromiseRejection: "));
            EmitMovMemFromReg(strSlot, Rax);
            EmitWriteStderrUtf16(strSlot);
            // reason: string directly, else its dyn "message" property
            EmitMovRegFromMem(Rax, valueSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(skipReasonLabel);
            EmitJumpIfNotStringShaped(skipReasonLabel);
            EmitMovMemFromReg(strSlot, Rax);
            EmitWriteStderrUtf16(strSlot);
            EmitJmp(nextLabel);
            MarkLocalLabel(skipReasonLabel);
            EmitMovRegFromMem(Rax, valueSlot);
            EmitMovMemFromReg(DynObjSlot, Rax);
            EmitLeaString(Rax, internStringBlob("message"));
            EmitMovMemFromReg(DynKeySlot, Rax);
            EmitDynFindChain(mayBeString: false);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(nextLabel);
            EmitMovRegFromMemDisp(Rax, Rax, 24); // message value
            EmitMovMemFromReg(strSlot, Rax);
            EmitJumpIfNotStringShaped(nextLabel);
            EmitWriteStderrUtf16(strSlot);
            MarkLocalLabel(nextLabel);
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 56);
            EmitMovMemFromReg(PromCurSlot, Rax);
            EmitJmp(loopLabel);
            MarkLocalLabel(finishLabel);
            EmitMovRegFromMem(Rax, PromStateSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(doneLabel); // nothing unhandled
            EmitLeaString(Rax, internStringBlob("\n"));
            EmitMovMemFromReg(strSlot, Rax);
            EmitWriteStderrUtf16(strSlot);
            if (StandaloneExecutable)
            {
                // Standalone executables exit nonzero like Node (TR-048);
                // in-process hosts must not be terminated.
                EmitMovRegImm64(Rcx, 1);
                Emit(0x48, 0x83, 0xEC, 0x20);
                EmitBinderCall("ExitProcess");
                Emit(0x48, 0x83, 0xC4, 0x20);
            }
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Call a shared drain function (TR-070): the drain bodies
        /// are emitted once per program as synthetic functions instead of
        /// inline in every epilogue/await site. Shadow-space sub preserves
        /// the frame's 16-byte alignment at the call, like binder calls.</summary>
        private void EmitCallSharedDrain(string target)
        {
            EmitSubRsp(32);
            Emit(0xE8); // call rel32
            _callFixups.Add((_code.Count, target));
            EmitInt32(0);
            EmitAddRsp(32);
        }

        /// <summary>Drain the microtask queue until empty (shared $drainMicrotasks body).</summary>
        private void EmitDrainMicrotasks()
        {
            string loopLabel = NewLocalLabel("mt-loop");
            string doneLabel = NewLocalLabel("mt-done");
            string tailOkLabel = NewLocalLabel("mt-tail-ok");
            string afterTailLabel = NewLocalLabel("mt-after-tail");
            MarkLocalLabel(loopLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);   // head
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccEqualLocal(doneLabel);
            EmitMovMemFromReg(MtTaskSlot, Rcx);
            EmitMovRegFromMemDisp(Rdx, Rcx, 32);   // nextTask
            EmitLeaString(Rax, 0);
            EmitMovMemDispFromReg(16, Rax, Rdx);   // head = nextTask
            EmitRegReg(0x85, Rdx, Rdx);
            EmitJccNotEqual(tailOkLabel);
            EmitMovMemDispFromReg(24, Rax, Rdx);   // tail = 0
            EmitJmp(afterTailLabel);
            MarkLocalLabel(tailOkLabel);
            MarkLocalLabel(afterTailLabel);
            EmitExecuteMicrotask();
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
        }

        // ---------- timers and event loop (TR-045) ----------
        // Blob: +96 nextTick head, +104 tail, +112 timer list head (sorted
        // by expiry), +120 next timer id. Timer/task object: +0 id, +8
        // expiry tick, +16 callback closure, +24 period ms (0 = one-shot;
        // nextTick tasks leave id/expiry/period meaningless), +32 next,
        // +40 argc (<=8), +48.. args. The epilogue event loop drains
        // nextTick, then microtasks, then fires due timers (sleeping until
        // the earliest expiry), looping until all queues are empty.

        private void EmitTimerCall(IrInstruction instruction, string target)
        {
            switch (target)
            {
                case "$nodeSetTimeout": EmitTimerSchedule(instruction, isInterval: false); break;
                case "$nodeSetInterval": EmitTimerSchedule(instruction, isInterval: true); break;
                case "$nodeClearTimeout": EmitClearTimer(instruction); break;
                case "$nodeProcessNextTick": EmitNextTick(instruction); break;
                default: throw Unsupported(target, instruction);
            }
        }

        private void EmitTimerInsertSorted(int taskSlot)
        {
            string loopLabel = NewLocalLabel("timer-ins-loop");
            string insertLabel = NewLocalLabel("timer-ins-before");
            string insertHeadLabel = NewLocalLabel("timer-ins-head");
            string appendLabel = NewLocalLabel("timer-ins-append");
            string doneLabel = NewLocalLabel("timer-ins-done");
            EmitXor32(Rax);
            EmitMovMemFromReg(PromNextSlot, Rax);   // prev = 0
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 112);
            EmitMovMemFromReg(PromCurSlot, Rcx);    // cur = head
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(appendLabel);
            EmitMovRegFromMem(Rax, taskSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 8);     // new expiry
            EmitMovRegFromMem(Rcx, PromCurSlot);
            EmitMovRegFromMemDisp(Rcx, Rcx, 8);     // cur expiry
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x2, insertLabel);         // jb insert (new < cur)
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitMovMemFromReg(PromNextSlot, Rax);   // prev = cur
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 32);
            EmitMovMemFromReg(PromCurSlot, Rax);    // cur = cur.next
            EmitJmp(loopLabel);
            MarkLocalLabel(insertLabel);
            EmitMovRegFromMem(Rax, taskSlot);
            EmitMovRegFromMem(Rcx, PromCurSlot);
            EmitMovMemDispFromReg(32, Rax, Rcx);    // task.next = cur
            EmitMovRegFromMem(Rax, PromNextSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(insertHeadLabel);
            EmitMovRegFromMem(Rcx, taskSlot);
            EmitMovMemDispFromReg(32, Rax, Rcx);    // prev.next = task
            EmitJmp(doneLabel);
            MarkLocalLabel(appendLabel);
            EmitMovRegFromMem(Rax, taskSlot);
            EmitXor32(Rcx);
            EmitMovMemDispFromReg(32, Rax, Rcx);    // task.next = 0
            EmitMovRegFromMem(Rax, PromNextSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(insertHeadLabel);
            EmitMovRegFromMem(Rcx, taskSlot);
            EmitMovMemDispFromReg(32, Rax, Rcx);    // prev.next = task
            EmitJmp(doneLabel);
            MarkLocalLabel(insertHeadLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, taskSlot);
            EmitMovMemDispFromReg(112, Rax, Rcx);   // head = task
            MarkLocalLabel(doneLabel);
        }

        private void EmitTimerSchedule(IrInstruction instruction, bool isInterval)
        {
            if (instruction.Result is null || instruction.Arguments.Count < 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int delaySlot = SlotOffset("$fsSize");
            int expirySlot = ArrTmpSlot;
            int idSlot = StrNumSlot;
            string okLabel = NewLocalLabel("timer-delay-ok");
            // delay (default 0, clamped >= 0)
            if (instruction.Arguments.Count >= 2)
                LoadIntConverted(instruction.Arguments[1].Operand, Rax, OperationName(instruction));
            else
                EmitXor32(Rax);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, okLabel); // jge ok
            EmitXor32(Rax);
            MarkLocalLabel(okLabel);
            EmitMovMemFromReg(delaySlot, Rax);
            // expiry = GetTickCount64() + delay
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetTickCount64");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovRegFromMem(Rcx, delaySlot);
            EmitRegReg(0x01, Rax, Rcx); // rax = now + delay
            EmitMovMemFromReg(expirySlot, Rax);
            // task object into $mtTask
            EmitAllocRaw(0, 0, 120);
            EmitMovMemFromReg(MtTaskSlot, Rax);
            // id = ++blob.nextId (+120)
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 120);
            Emit(0x48, 0xFF, 0xC1); // inc rcx
            EmitMovMemDispFromReg(120, Rax, Rcx);
            EmitMovMemFromReg(idSlot, Rcx);
            EmitMovRegFromMem(Rax, MtTaskSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx); // id
            EmitMovRegFromMem(Rcx, expirySlot);
            EmitMovMemDispFromReg(8, Rax, Rcx); // expiry
            LoadIntOperand(instruction.Arguments[0].Operand, Rcx, OperationName(instruction));
            EmitMovMemDispFromReg(16, Rax, Rcx); // callback
            if (isInterval)
            {
                EmitMovRegFromMem(Rcx, delaySlot);
                EmitMovMemDispFromReg(24, Rax, Rcx); // period = delay
            }
            int stored = Math.Min(Math.Max(instruction.Arguments.Count - 2, 0), 8);
            EmitMovRegImm64(Rcx, stored);
            EmitMovMemDispFromReg(40, Rax, Rcx); // argc
            for (int i = 0; i < stored; i++)
            {
                LoadIntOperand(instruction.Arguments[2 + i].Operand, Rcx, OperationName(instruction));
                EmitMovMemDispFromReg(48 + i * 8, Rax, Rcx);
            }
            EmitTimerInsertSorted(MtTaskSlot);
            EmitMovRegFromMem(Rax, idSlot);
            EmitMovMemFromReg(resultSlot, Rax);
        }

        private void EmitClearTimer(IrInstruction instruction)
        {
            if (instruction.Arguments.Count != 1) throw Unsupported(instruction);
            string loopLabel = NewLocalLabel("timer-clear-loop");
            string foundLabel = NewLocalLabel("timer-clear-found");
            string foundHeadLabel = NewLocalLabel("timer-clear-head");
            string doneLabel = NewLocalLabel("timer-clear-done");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax); // wanted id
            EmitXor32(Rax);
            EmitMovMemFromReg(PromNextSlot, Rax); // prev = 0
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 112);
            EmitMovMemFromReg(PromCurSlot, Rcx);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(doneLabel);
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);   // cur.id
            EmitMovRegFromMem(Rdx, SlotOffset("$fsSize"));
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(foundLabel);        // je found
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitMovMemFromReg(PromNextSlot, Rax); // prev = cur
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 32);
            EmitMovMemFromReg(PromCurSlot, Rax);  // cur = cur.next
            EmitJmp(loopLabel);
            MarkLocalLabel(foundLabel);
            EmitMovRegFromMem(Rcx, PromCurSlot);
            EmitMovRegFromMemDisp(Rcx, Rcx, 32);  // rcx = cur.next
            EmitMovRegFromMem(Rax, PromNextSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(foundHeadLabel);
            EmitMovMemDispFromReg(32, Rax, Rcx);  // prev.next = cur.next
            EmitJmp(doneLabel);
            MarkLocalLabel(foundHeadLabel);
            EmitLeaString(Rax, 0);
            EmitMovMemDispFromReg(112, Rax, Rcx); // head = cur.next
            MarkLocalLabel(doneLabel);
            if (instruction.Result is not null)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        private void EmitNextTick(IrInstruction instruction)
        {
            if (instruction.Arguments.Count < 1) throw Unsupported(instruction);
            int stored = Math.Min(instruction.Arguments.Count - 1, 8);
            EmitAllocRaw(0, 0, 120);
            EmitMovMemFromReg(MtTaskSlot, Rax);
            LoadIntOperand(instruction.Arguments[0].Operand, Rcx, OperationName(instruction));
            EmitMovMemDispFromReg(16, Rax, Rcx); // callback
            EmitMovRegImm64(Rcx, stored);
            EmitMovMemDispFromReg(40, Rax, Rcx); // argc
            for (int i = 0; i < stored; i++)
            {
                LoadIntOperand(instruction.Arguments[1 + i].Operand, Rcx, OperationName(instruction));
                EmitMovMemDispFromReg(48 + i * 8, Rax, Rcx);
            }
            string linkTailLabel = NewLocalLabel("nt-link-tail");
            string setTailLabel = NewLocalLabel("nt-set-tail");
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 104); // tail
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(linkTailLabel);
            EmitMovRegFromMem(Rdx, MtTaskSlot);
            EmitMovMemDispFromReg(96, Rax, Rdx);  // head = task
            EmitJmp(setTailLabel);
            MarkLocalLabel(linkTailLabel);
            EmitMovRegFromMem(Rdx, MtTaskSlot);
            EmitMovMemDispFromReg(24, Rcx, Rdx);  // tail.next = task
            MarkLocalLabel(setTailLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rdx, MtTaskSlot);
            EmitMovMemDispFromReg(104, Rax, Rdx); // tail = task
            if (instruction.Result is not null)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>Invoke the callback of the task in $mtTask (closure at
        /// +16, up to 8 stored args at +48..) under a handler record whose
        /// catch swallows (uncaught timer exceptions end the loop turn).</summary>
        private void EmitInvokeTimerCallback()
        {
            int recSlot = SlotOffset("$mtRec");
            string catchLabel = NewLocalLabel("timer-catch");
            string afterLabel = NewLocalLabel("timer-after");
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(recSlot, Rcx);
            EmitLeaBlock(Rax, catchLabel);
            EmitMovMemFromReg(SlotOffset("$mtRec#addr"), Rax);
            EmitMovMemFromReg(SlotOffset("$mtRec#rbp"), Rbp);
            EmitMovMemFromReg(SlotOffset("$mtRec#rsp"), Rsp);
            EmitLeaRegRspDisp(Rax, SlotOffset("$mtExc"));
            EmitLeaRegRspDisp(Rdx, recSlot);
            EmitMovMemDispFromReg(32, Rdx, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 32);
            EmitLeaRegRspDisp(Rdx, recSlot);
            EmitMovMemDispFromReg(40, Rdx, Rcx);
            EmitLeaString(Rax, 0);
            EmitLeaRegRspDisp(Rdx, recSlot);
            EmitMovMemDispFromReg(0, Rax, Rdx); // head = record
            // load args first (rax = task), then closure code/env
            EmitMovRegFromMem(Rax, MtTaskSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 48);
            EmitMovRegFromMemDisp(Rdx, Rax, 56);
            EmitMovRegFromMemDisp(R8, Rax, 64);
            EmitMovRegFromMemDisp(R9, Rax, 72);
            EmitMovRegFromMemDisp(Rsi, Rax, 16);
            // Bound promise settlers (header 3,3) passed as callbacks settle
            // their promise with undefined instead of being called (TR-045).
            {
                string notSettlerLabel = NewLocalLabel("timer-notsettler");
                string settlerResolveLabel = NewLocalLabel("timer-settler-resolve");
                string settlerDoneLabel = NewLocalLabel("timer-settler-done");
                // (r11/r10 scratch: rcx/rdx/r8/r9 already hold callback args)
                EmitMovRegFromMemDisp(R11, Rsi, 0);
                EmitMovRegImm64(R10, 3);
                EmitRegReg(0x39, R11, R10);
                EmitJccLocal(0x5, notSettlerLabel); // jne notSettler
                EmitMovRegFromMemDisp(R11, Rsi, 8);
                EmitRegReg(0x39, R11, R10);
                EmitJccLocal(0x5, notSettlerLabel); // jne notSettler
                EmitMovRegFromMemDisp(Rcx, Rsi, 16);
                EmitMovMemFromReg(PromPtrSlot, Rcx);
                EmitMovRegFromMemDisp(Rcx, Rsi, 24);
                EmitMovMemFromReg(PromStateSlot, Rcx);
                EmitXor32(Rax);
                EmitMovMemFromReg(PromValueSlot, Rax); // undefined value
                EmitMovRegFromMem(Rax, PromStateSlot);
                EmitMovRegImm64(Rdx, 1);
                EmitRegReg(0x39, Rax, Rdx);
                EmitJccEqualLocal(settlerResolveLabel);
                EmitSettlePromise(2);
                EmitJmp(settlerDoneLabel);
                MarkLocalLabel(settlerResolveLabel);
                EmitResolvePromise();
                MarkLocalLabel(settlerDoneLabel);
                EmitLeaString(Rax, 0);
                EmitMovRegFromMem(Rcx, recSlot);
                EmitMovMemDispFromReg(0, Rax, Rcx); // head = record.prev
                EmitJmp(afterLabel);
                MarkLocalLabel(notSettlerLabel);
            }
            EmitMovRegFromMemDisp(R10, Rsi, 24);
            EmitMovRegFromMemDisp(Rax, Rsi, 16);
            // Shadow space plus stack slots for stored args 4..7 (task +80..).
            // Load the task pointer before sub: slot offsets are pre-sub.
            EmitMovRegFromMem(R11, MtTaskSlot);
            EmitSubRsp(64);
            for (int i = 0; i < 4; i++)
            {
                EmitMovRegFromMemDisp(Rax, R11, 80 + i * 8);
                EmitMovMemFromReg(32 + i * 8, Rax);
            }
            EmitMovRegFromMemDisp(Rax, Rsi, 16); // reload code (clobbered above)
            Emit(0xFF, 0xD0); // call rax
            EmitAddRsp(64);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, recSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx); // head = record.prev
            EmitJmp(afterLabel);
            MarkLocalLabel(catchLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, recSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            // Uncaught timer/nextTick exceptions report like Node (residual
            // cleanup): write the reason to stderr and exit nonzero in
            // standalone executables; in-process hosts survive.
            {
                string skipWriteLabel = NewLocalLabel("timer-throw-skip");
                EmitMovRegFromMem(Rax, SlotOffset("$mtExc"));
                EmitMovMemFromReg(ArrTmpSlot, Rax);
                EmitJumpIfNotStringShaped(skipWriteLabel);
                EmitWriteStderrUtf16(ArrTmpSlot);
                EmitLeaString(Rax, internStringBlob("\n"));
                EmitMovMemFromReg(StrArgSlot, Rax);
                EmitWriteStderrUtf16(StrArgSlot);
                MarkLocalLabel(skipWriteLabel);
                if (StandaloneExecutable)
                {
                    EmitMovRegImm64(Rcx, 1);
                    Emit(0x48, 0x83, 0xEC, 0x20);
                    EmitBinderCall("ExitProcess");
                    Emit(0x48, 0x83, 0xC4, 0x20);
                }
            }
            MarkLocalLabel(afterLabel);
        }

        /// <summary>Event-loop drain (TR-045): nextTick queue, then
        /// microtasks, then the earliest due timer (sleeping until its
        /// expiry), looping until every queue is empty.</summary>
        // ---------- http server (TR-054) ----------

        // ---------- socket primitives (layered SDK base) ----------
        // One socket convention shared by net/http/https: handles live in
        // slots, sockaddr scratch in heap slots, errors jump to a caller
        // label. Linux uses syscall thunks with the same Win64 shapes.

        /// <summary>Send one chunk (Buffer raw, otherwise stringified UTF-8)
        /// on res's socket. Headers must already be sent by the caller.</summary>
        private void EmitDrainEventLoop()
        {
            string loopLabel = NewLocalLabel("ev-loop");
            string ntLabel = NewLocalLabel("ev-nt");
            string ntLoopLabel = NewLocalLabel("ev-ntloop");
            string ntTailOkLabel = NewLocalLabel("ev-nt-tailok");
            string ntAfterTailLabel = NewLocalLabel("ev-nt-aftertail");
            string mtLabel = NewLocalLabel("ev-mt");
            string fireLabel = NewLocalLabel("ev-fire");
            string fireInvokeLabel = NewLocalLabel("ev-fireinvoke");
            string sleepLabel = NewLocalLabel("ev-sleep");
            string doneLabel = NewLocalLabel("ev-done");
            string timerWorkLabel = NewLocalLabel("ev-timerwork");
            string sockStepLabel = NewLocalLabel("ev-sockstep");
            string sigLabel = NewLocalLabel("ev-sig");
            string childStepLabel = NewLocalLabel("ev-childstep");
            string dgramStepLabel = NewLocalLabel("ev-dgramstep");
            int nowSlot = SlotOffset("$fsSize");
            MarkLocalLabel(loopLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 96);   // nextTick head?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(ntLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);   // microtask head?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(mtLabel);
            // Pending process signals (TR-063) fire before timers.
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 144);  // pending signal mask?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(sigLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 112);  // timer head?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(timerWorkLabel);
            // No timers: sockets keep the loop alive while listening or
            // while connections await completion (TR-054).
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 160);  // listen head?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(sockStepLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 176);  // socket list head (layered SDK)
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(sockStepLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 168);  // tls socket list head
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(sockStepLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 192);  // child process list head?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(childStepLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 200);  // dgram socket list head?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(dgramStepLabel);
            EmitJmp(doneLabel);
            MarkLocalLabel(timerWorkLabel);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetTickCount64");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovMemFromReg(nowSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 112);
            EmitMovRegFromMemDisp(Rax, Rcx, 8);    // head.expiry
            EmitMovRegFromMem(Rdx, nowSlot);
            EmitRegReg(0x39, Rax, Rdx);            // cmp expiry, now
            EmitJccLocal(0x7, sleepLabel);         // ja sleep (not due yet)
            MarkLocalLabel(fireLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 112);
            EmitMovMemFromReg(MtTaskSlot, Rcx);    // pop head timer
            EmitMovRegFromMemDisp(Rdx, Rcx, 32);
            EmitMovMemDispFromReg(112, Rax, Rdx);
            // interval? reschedule at now + period before invoking
            EmitMovRegFromMem(Rax, MtTaskSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 24);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccEqualLocal(fireInvokeLabel);    // je invoke (one-shot)
            EmitMovRegFromMem(Rdx, nowSlot);
            EmitRegReg(0x01, Rcx, Rdx);            // rcx = period + now
            EmitMovMemDispFromReg(8, Rax, Rcx);    // task.expiry = rcx (rax = task)
            EmitTimerInsertSorted(MtTaskSlot);
            MarkLocalLabel(fireInvokeLabel);
            EmitInvokeTimerCallback();
            EmitJmp(loopLabel);
            MarkLocalLabel(sleepLabel);
            // Listening sockets (TR-054): select with the timer wait as its
            // timeout instead of sleeping through accepts.
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 160);  // listen head?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(sockStepLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 176);  // client head? (TR-055)
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(sockStepLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 168);  // tls socket list head
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(sockStepLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 192);  // child process list head?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(childStepLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 200);  // dgram socket list head?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(dgramStepLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 112);
            EmitMovRegFromMemDisp(Rax, Rcx, 8);    // head.expiry
            EmitMovRegFromMem(Rdx, nowSlot);
            EmitRegReg(0x29, Rax, Rdx);            // sub rax, rdx (wait)
            EmitRegReg(0x89, Rcx, Rax);            // mov rcx, rax (Sleep(ms))
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("Sleep");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitJmp(loopLabel);
            MarkLocalLabel(ntLabel);
            MarkLocalLabel(ntLoopLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 96);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccEqualLocal(loopLabel);
            EmitMovMemFromReg(MtTaskSlot, Rcx);
            EmitMovRegFromMemDisp(Rdx, Rcx, 24);   // next
            EmitLeaString(Rax, 0);
            EmitMovMemDispFromReg(96, Rax, Rdx);   // head = next
            EmitRegReg(0x85, Rdx, Rdx);
            EmitJccNotEqual(ntTailOkLabel);
            EmitMovMemDispFromReg(104, Rax, Rdx);  // tail = 0
            EmitJmp(ntAfterTailLabel);
            MarkLocalLabel(ntTailOkLabel);
            MarkLocalLabel(ntAfterTailLabel);
            EmitInvokeTimerCallback();
            EmitJmp(ntLoopLabel);
            MarkLocalLabel(mtLabel);
            EmitDrainMicrotasks();
            EmitJmp(loopLabel);
            // Signal dispatch (TR-063): fire each pending signal's handler
            // list (task-shaped nodes) via the timer-callback invoker. A
            // pending signal with no handler takes Node's default action
            // (terminate) in standalone executables; in-process hosts just
            // drop it (the bit was already cleared above).
            MarkLocalLabel(sigLabel);
            {
                int sigRegSlot = SlotOffset("$sigReg");
                int sigNodeSlot = SlotOffset("$sigNode");
                for (int idx = 0; idx < 4; idx++)
                {
                    string nextIdxLabel = NewLocalLabel($"ev-sig{idx}-next");
                    string nodeLoopLabel = NewLocalLabel($"ev-sig{idx}-loop");
                    string noHandlerLabel = NewLocalLabel($"ev-sig{idx}-nohandler");
                    // Pending bit set?
                    EmitLeaString(Rax, 0);
                    EmitMovRegFromMemDisp(Rcx, Rax, 144);
                    EmitMovRegImm64(Rdx, 1L << idx);
                    EmitRegReg(0x21, Rcx, Rdx);        // and rcx, rdx
                    EmitJccLocal(0x4, nextIdxLabel);   // je next (not pending)
                    // Clear the bit before invoking (handlers may re-raise).
                    EmitMovRegImm64(Rcx, ~(1L << idx));
                    EmitLeaString(Rax, 0);
                    Emit(0x48, 0x21, 0x88); EmitInt32(144); // and [rax+144], rcx
                    // node = registry head for idx (0 when no registry/head).
                    EmitLeaString(Rax, 0);
                    EmitMovRegFromMemDisp(Rax, Rax, 152); // rax = registry
                    EmitMovMemFromReg(sigRegSlot, Rax);
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, noHandlerLabel); // je nohandler
                    EmitMovRegFromMem(Rax, sigRegSlot);
                    EmitMovRegImm64(Rcx, idx);
                    EmitMovRegFromIndex(Rax, Rax, Rcx, 128); // head
                    EmitMovMemFromReg(sigNodeSlot, Rax);
                    MarkLocalLabel(nodeLoopLabel);
                    EmitMovRegFromMem(Rax, sigNodeSlot);
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, nextIdxLabel);   // je next (list done)
                    EmitMovMemFromReg(MtTaskSlot, Rax); // $mtTask = node
                    EmitInvokeTimerCallback();
                    EmitMovRegFromMem(Rax, sigNodeSlot);
                    EmitMovRegFromMemDisp(Rax, Rax, 32); // node = node.next
                    EmitMovMemFromReg(sigNodeSlot, Rax);
                    EmitJmp(nodeLoopLabel);
                    MarkLocalLabel(noHandlerLabel);
                    if (StandaloneExecutable)
                    {
                        EmitMovRegImm64(Rcx, 1);
                        Emit(0x48, 0x83, 0xEC, 0x20);
                        EmitBinderCall("ExitProcess");
                        Emit(0x48, 0x83, 0xC4, 0x20);
                        Emit(0x0F, 0x0B);
                    }
                    MarkLocalLabel(nextIdxLabel);
                }
                EmitJmp(loopLabel);
            }
            // Child step (TR-062): poll spawned children (pipe reads + exit).
            MarkLocalLabel(childStepLabel);
            EmitChildStep(loopLabel);
            // Dgram step (TR-064): non-blocking recvfrom per bound socket.
            MarkLocalLabel(dgramStepLabel);
            EmitDgramStep(loopLabel);
            // Socket step (TR-054): reached only via jumps from the loop
            // head / sleep branch. doneLabel (the exit) must come AFTER the
            // step code, or its no-work jump falls back into the step.
            MarkLocalLabel(sockStepLabel);
            EmitSocketStep(loopLabel, doneLabel, childStepLabel, dgramStepLabel);
            MarkLocalLabel(doneLabel);
        }

    }
}
