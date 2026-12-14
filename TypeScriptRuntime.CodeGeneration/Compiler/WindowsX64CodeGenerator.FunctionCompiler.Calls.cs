// <summary>
// WindowsX64CodeGenerator.FunctionCompiler.Calls.cs — argument passing & invocation
//
// Part of the FunctionCompiler partial class: argument planning (MS x64
// register/stack classes), register and stack loading with missing-argument
// zero-fill, spread placement, direct/indirect/method call tails, and the
// signature-group identity dispatch for indirect callees.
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
        /// <summary>MS x64 argument placement by overall position: positions 0..3 to
        /// their class register, position 4+ to stack slots (overall-4).</summary>
        private List<ArgPlan> PlanArguments(IrInstruction instruction, int overallOffset, int intClassStart)
        {
            int intClass = intClassStart, floatClass = 0;
            var plans = new List<ArgPlan>(instruction.Arguments.Count);
            for (int i = 0; i < instruction.Arguments.Count; i++)
            {
                bool isFloat = IsFloatOperand(instruction.Arguments[i].Operand);
                int classIndex = isFloat ? floatClass++ : intClass++;
                int overall = overallOffset + i;
                int stackSlot = overall >= 4 ? overall - 4 : -1;
                plans.Add(new ArgPlan(isFloat, classIndex, stackSlot));
            }
            return plans;
        }

        /// <summary>Argument plans with callee-known parameter classes
        /// (identity dispatch, residual cleanup P1.2): explicit argument i
        /// takes classes[i] when present, operand inference otherwise.</summary>
        private List<ArgPlan> PlanArgumentsWithClasses(IrInstruction instruction, int overallOffset, int intClassStart, IReadOnlyList<NumType> classes)
        {
            int intClass = intClassStart, floatClass = 0;
            var plans = new List<ArgPlan>(instruction.Arguments.Count);
            for (int i = 0; i < instruction.Arguments.Count; i++)
            {
                bool isFloat = i < classes.Count ? classes[i] == NumType.Float : IsFloatOperand(instruction.Arguments[i].Operand);
                int classIndex = isFloat ? floatClass++ : intClass++;
                int overall = overallOffset + i;
                int stackSlot = overall >= 4 ? overall - 4 : -1;
                plans.Add(new ArgPlan(isFloat, classIndex, stackSlot));
            }
            return plans;
        }

        private void LoadRegisterArguments(IrInstruction instruction, IReadOnlyList<ArgPlan> plans, int firstIntOrdinal = 0)
        {
            int[] intRegs = [Rcx, Rdx, R8, R9];
            for (int i = 0; i < plans.Count; i++)
            {
                if (plans[i].IsStack) continue;
                if (plans[i].IsFloat) LoadFloatConverted(instruction.Arguments[i].Operand, plans[i].ClassIndex, OperationName(instruction));
                else LoadIntOperand(instruction.Arguments[i].Operand, intRegs[plans[i].ClassIndex], OperationName(instruction));
            }
            // Missing arguments must read as undefined (0), not caller register
            // garbage: zero the unsupplied register positions (layered-SDK http
            // relied on `data !== undefined` for omitted optional arguments).
            int maxInt = firstIntOrdinal - 1;
            int maxFloat = -1;
            foreach (ArgPlan plan in plans)
            {
                if (plan.IsStack) continue;
                if (plan.IsFloat) maxFloat = Math.Max(maxFloat, plan.ClassIndex);
                else maxInt = Math.Max(maxInt, plan.ClassIndex);
            }
            for (int o = Math.Max(firstIntOrdinal, maxInt + 1); o < 4; o++)
                EmitXor32(intRegs[o]);
            for (int o = maxFloat + 1; o < 4; o++)
                Emit(0x66, Rex(w: false, r: o >= 8), 0x0F, 0x57, ModRm(3, o, o)); // xorpd xmm,o
        }

        /// <summary>Argument loads for indirect callees whose parameter classes
        /// are unknown at the call site (residual cleanup): in addition to the
        /// operand-inferred plans, shadow-load each register argument into
        /// BOTH banks by position, so uniform int or uniform float signatures
        /// bind correctly either way. Int shadows use xmm5 as the conversion
        /// temp so float argument registers are never clobbered.</summary>
        private void LoadRegisterArgumentsDual(IrInstruction instruction, IReadOnlyList<ArgPlan> plans, int overallOffset)
        {
            LoadRegisterArguments(instruction, plans, overallOffset);
            int[] intRegs = [Rcx, Rdx, R8, R9];
            string op = OperationName(instruction);
            // Int bank by overall position (xmm5 temp for float conversions
            // so float argument registers survive until the float loop).
            for (int i = 0; i < plans.Count; i++)
            {
                if (plans[i].IsStack) continue;
                int intPos = overallOffset + i;
                if (intPos > 3) continue;
                if (plans[i].IsFloat)
                {
                    LoadFloatOperand(instruction.Arguments[i].Operand, 5, op);
                    Emit(0xF2, Rex(w: true, r: intRegs[intPos] >= 8), 0x0F, 0x2C, ModRm(3, intRegs[intPos], 5)); // cvttsd2si
                }
                else if (plans[i].ClassIndex != intPos)
                {
                    LoadIntOperand(instruction.Arguments[i].Operand, intRegs[intPos], op);
                }
            }
            // Float bank by explicit position, descending so position reloads
            // never clobber a later argument's sequence-placed register:
            // xmm[i] ends holding argument i's float conversion. (Mixed
            // int-before-float signatures on indirect callees would need
            // identity dispatch; uniform signatures are exact.)
            for (int i = plans.Count - 1; i >= 0; i--)
            {
                if (plans[i].IsStack || i > 3) continue;
                if (plans[i].IsFloat)
                {
                    if (plans[i].ClassIndex != i)
                        LoadFloatOperand(instruction.Arguments[i].Operand, i, op);
                }
                else
                {
                    LoadFloatConverted(instruction.Arguments[i].Operand, i, op);
                }
            }
        }

        private static int CallFrameSubAmount(IReadOnlyList<ArgPlan> plans, int zeroStackSlots = 0) =>
            Align16(32 + (plans.Count(p => p.IsStack) + zeroStackSlots) * 8);

        /// <summary>Stack zero-fill range for missing arguments: first zeroed
        /// outgoing slot and count, so omitted trailing parameters read as
        /// undefined instead of caller stack garbage (see LoadRegisterArguments).</summary>
        private static (int FirstSlot, int Count) StackZeroFill(int suppliedOverall, int targetOverall)
        {
            int first = Math.Max(0, suppliedOverall - 4);
            int count = Math.Max(0, targetOverall - Math.Max(suppliedOverall, 4));
            return (first, count);
        }

        private void EmitZeroStackArguments(int subAmount, int firstSlot, int count)
        {
            for (int s = firstSlot; s < firstSlot + count; s++)
            {
                EmitSubRsp(subAmount);
                EmitXor32(Rax);
                EmitMovMemFromReg(32 + s * 8, Rax);
                EmitAddRsp(subAmount);
            }
        }

        /// <summary>Store stack arguments one at a time: load value (pre-sub addressing),
        /// sub the full call frame, store at [rsp+32+slot*8], add back.</summary>
        private void EmitStackArguments(IrInstruction instruction, IReadOnlyList<ArgPlan> plans, int subAmount)
        {
            for (int i = 0; i < plans.Count; i++)
            {
                if (!plans[i].IsStack) continue;
                IrOperand operand = instruction.Arguments[i].Operand;
                int slotOffset = 32 + plans[i].StackSlot * 8;
                if (plans[i].IsFloat)
                {
                    LoadFloatConverted(operand, 4, OperationName(instruction));
                    EmitSubRsp(subAmount);
                    EmitMovsdMemFromXmm(slotOffset, 4);
                    EmitAddRsp(subAmount);
                }
                else
                {
                    LoadIntOperand(operand, Rax, OperationName(instruction));
                    EmitSubRsp(subAmount);
                    EmitMovMemFromReg(slotOffset, Rax);
                    EmitAddRsp(subAmount);
                }
            }
        }

        // ---------- value-to-string conversion (TR-038) ----------

        private void EmitCall(IrInstruction instruction)
        {
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeConsoleLog" })
            {
                EmitConsoleLog(instruction);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeConsoleError" })
            {
                EmitConsoleLog(instruction, stderr: true);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeStdoutWrite" })
            {
                EmitConsoleLog(instruction, newline: false, returnTrue: true);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeStderrWrite" })
            {
                EmitConsoleLog(instruction, stderr: true, newline: false, returnTrue: true);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } fsTarget }
                && fsTarget.StartsWith("$nodeFs", StringComparison.Ordinal))
            {
                EmitFsPrimCall(instruction, fsTarget);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeCryptoPrimRandomBytes" })
            {
                EmitCryptoPrimRandomBytes(instruction);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } childTarget }
                && childTarget.StartsWith("$nodeChild", StringComparison.Ordinal))
            {
                EmitChildCall(instruction, childTarget);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } dgramTarget }
                && dgramTarget.StartsWith("$nodeDgram", StringComparison.Ordinal))
            {
                EmitDgramCall(instruction, dgramTarget);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } dnsTarget }
                && dnsTarget.StartsWith("$nodeDns", StringComparison.Ordinal))
            {
                EmitDnsCall(instruction, dnsTarget);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } osTarget }
                && osTarget.StartsWith("$nodeOs", StringComparison.Ordinal))
            {
                EmitOsCall(instruction, osTarget);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } pathTarget }
                && pathTarget.StartsWith("$nodePath", StringComparison.Ordinal))
            {
                EmitPathCall(instruction, pathTarget);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } processTarget }
                && ((processTarget.StartsWith("$nodeProcess", StringComparison.Ordinal)
                        && processTarget != "$nodeProcessNextTick")
                    || processTarget.StartsWith("$nodeEnv", StringComparison.Ordinal)))
            {
                EmitProcessCall(instruction, processTarget);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeToStringString" })
            {
                if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
                EmitConvertToString(instruction.Arguments[0].Operand, SlotOffset(instruction.Result), instruction);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$envGlobal" })
            {
                EmitEnvGlobal(instruction);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$protoOf" })
            {
                if (instruction.Result is null || instruction.Name is null) throw Unsupported(instruction);
                EmitLoadProtoObject(instruction.Name);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$protoSet" })
            {
                // obj.proto = baseProto (TR-040 extends): slot at (header0+3)*8.
                if (instruction.Arguments.Count != 2) throw Unsupported(instruction);
                LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$protoSet");
                EmitMovRegFromMemDisp(Rcx, Rax, 0);
                Emit(0x48, 0x83, 0xC1, 0x03);            // add rcx, 3
                LoadIntOperand(instruction.Arguments[1].Operand, Rdx, "$protoSet");
                EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 0);
                if (instruction.Result is not null)
                {
                    EmitXor32(Rax);
                    EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                }
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } timerTarget }
                && timerTarget is "$nodeSetTimeout" or "$nodeSetInterval" or "$nodeClearTimeout" or "$nodeProcessNextTick")
            {
                EmitTimerCall(instruction, timerTarget);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } bufferTarget }
                && bufferTarget.StartsWith("$nodeBuffer", StringComparison.Ordinal))
            {
                EmitBufferCall(instruction, bufferTarget);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeObjectKeys" })
            {
                EmitObjectKeys(instruction);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodePlatform" })
            {
                // process.platform / os.platform() (TR-049-E): target string.
                if (instruction.Result is null) throw Unsupported(instruction);
                EmitLeaString(Rax, internStringBlob(linuxMode ? "linux" : "win32"));
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeNetCreateServer" })
            {
                EmitNetCreateServer(instruction);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeNetConnect" })
            {
                EmitNetConnect(instruction);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeTlsConnect" })
            {
                EmitTlsConnect(instruction);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeTlsCreateServer" })
            {
                EmitTlsCreateServer(instruction);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeStreamPipeStdout" })
            {
                EmitStreamPipeStd(instruction, stderr: false);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeStreamPipeStderr" })
            {
                EmitStreamPipeStd(instruction, stderr: true);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } promiseTarget }
                && promiseTarget.StartsWith("$promise", StringComparison.Ordinal))
            {
                EmitPromiseCall(instruction, promiseTarget);
                return;
            }
            if (instruction.MethodName is not null && !instruction.IsNew)
            {
                EmitMethodCall(instruction);
                return;
            }

            IrOperand? thisOperand = instruction.IsNew && instruction.Arguments.Count > 0
                ? instruction.Arguments[0].Operand
                : null;
            EmitCallWithCallee(instruction, thisOperand);
        }

        private void EmitCallWithCallee(IrInstruction instruction, IrOperand? thisOperand)
        {
            string? directTarget = instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } n } ? n : null;
            if (directTarget is null && instruction.Left is not { Kind: IrOperandKind.Register or IrOperandKind.Variable })
                throw Unsupported(instruction);

            if (instruction.Arguments.Any(a => a.IsSpread))
            {
                // Spread calls (residual cleanup): resolve the callee first
                // (placement clobbers rax/rcx/rdx/rsi/rdi but preserves r10 and
                // the slot-parked code pointer), then expand + place arguments.
                if (instruction.IsNew) throw Unsupported("spread arguments in a new expression", instruction);
                if (directTarget is null)
                {
                    LoadIntOperand(instruction.Left!.Value, Rax, OperationName(instruction));
                    if (instruction.CalleeIsClosure)
                    {
                        EmitMovRegFromMemDisp(R10, Rax, 24);   // env
                        EmitMovRegFromMemDisp(Rax, Rax, 16);   // code
                    }
                    else if (_slotOffsets.TryGetValue("$envSelf", out int legacyEnvOff))
                    {
                        EmitMovRegFromMem(R10, legacyEnvOff);
                    }
                    EmitMovMemFromReg(ArrTmpSlot, Rax);        // park code pointer
                }
                else if (_slotOffsets.TryGetValue("$envSelf", out int envOff))
                {
                    EmitMovRegFromMem(R10, envOff);
                }
                if (directTarget is null)
                {
                    // Identity dispatch by signature group (P1.3): placement
                    // flags follow the matched callee's parameter classes.
                    string spreadCallDone = NewLocalLabel("spread-call-done");
                    void EmitSpreadCallTail(int overallOffset, IReadOnlyList<NumType>? fullClasses, bool returnsFloat)
                    {
                        EmitSpreadPlacement(instruction, overallOffset, overallOffset, fullClasses);
                        if (overallOffset == 1) EmitXor32(Rcx); // this = undefined
                        EmitMovRegFromMem(Rax, ArrTmpSlot);
                        EmitSubRsp(544);
                        Emit(0xFF, 0xD0); // call rax
                        EmitAddRsp(544);
                        if (instruction.Result is not null)
                        {
                            int resultOffset = SlotOffset(instruction.Result);
                            if (returnsFloat) EmitMovsdMemFromXmm(resultOffset, 0);
                            else EmitMovMemFromReg(resultOffset, Rax);
                        }
                    }
                    var spreadGroups = IndirectCallGroups(methodContext: false);
                    var spreadGroupLabels = spreadGroups.Select(_ => NewLocalLabel("spread-call-sig")).ToList();
                    for (int gi = 0; gi < spreadGroups.Count; gi++)
                        EmitJumpIfCallableInGroup(spreadGroups[gi].Names, spreadGroupLabels[gi]);
                    EmitSpreadCallTail(0, null, returnsFloat: false);
                    EmitJmp(spreadCallDone);
                    for (int gi = 0; gi < spreadGroups.Count; gi++)
                    {
                        MarkLocalLabel(spreadGroupLabels[gi]);
                        var group = spreadGroups[gi];
                        EmitSpreadCallTail(group.ExpectsThis ? 1 : 0,
                            SpreadFullClasses(group.ExpectsThis, group.Classes), group.ReturnsFloat);
                        EmitJmp(spreadCallDone);
                    }
                    MarkLocalLabel(spreadCallDone);
                    return;
                }
                IReadOnlyList<NumType>? spreadParamClasses = signatureByFunction.TryGetValue(directTarget, out var directSpreadSig)
                    ? directSpreadSig.Classes
                    : null;
                bool directSpreadThis = directSpreadSig.ExpectsThisParam && !instruction.IsNew;
                EmitSpreadPlacement(instruction, overallOffset: directSpreadThis ? 1 : 0, intClassStart: directSpreadThis ? 1 : 0, spreadParamClasses);
                if (directSpreadThis) EmitXor32(Rcx); // this = undefined
                if (directTarget is null) EmitMovRegFromMem(Rax, ArrTmpSlot); // before sub (slot offsets are pre-sub)
                EmitSubRsp(544); // fixed spread frame: stack args were placed at this depth
                if (directTarget is not null && functionsByName.ContainsKey(directTarget))
                {
                    Emit(0xE8);
                    _callFixups.Add((_code.Count, directTarget));
                    EmitInt32(0);
                }
                else if (directTarget is not null && linuxMode)
                {
                    Emit(0xE8);
                    _callFixups.Add((_code.Count, "$thunk$" + directTarget));
                    EmitInt32(0);
                }
                else if (directTarget is not null && externBindings.TryGetValue(directTarget, out IntPtr externAddress))
                {
                    if (importExternCalls)
                    {
                        Emit(0xFF, 0x15);
                        ExternCallSites.Add(new ExternCallSite(directTarget, _code.Count));
                        EmitInt32(0);
                    }
                    else
                    {
                        EmitMovRegImm64(Rax, (long)externAddress);
                        Emit(0xFF, 0xD0);
                    }
                }
                else if (directTarget is not null)
                {
                    throw Unsupported(instruction);
                }
                else
                {
                    Emit(0xFF, 0xD0);                        // call rax (loaded pre-sub above)
                }
                EmitAddRsp(544);
                if (instruction.Result is not null)
                {
                    int resultOffset = SlotOffset(instruction.Result);
                    bool calleeReturnsFloat = directTarget is not null
                        && ((signatureByFunction.TryGetValue(directTarget, out var calleeSig) && calleeSig.ReturnsFloat)
                            || (functionsByName.TryGetValue(directTarget, out var calleeFunction)
                                && TypeOfRuntime(calleeFunction.ReturnType) == NumType.Float));
                    if (calleeReturnsFloat) EmitMovsdMemFromXmm(resultOffset, 0);
                    else EmitMovMemFromReg(resultOffset, Rax);
                }
                return;
            }

            if (directTarget is null && !instruction.IsNew)
            {
                // Resolve-first identity dispatch (P1.2): resolve the callee
                // before loading arguments, then branch to a tail planned
                // with the matched signature group's parameter classes.
                // Unknown callees fall back to the dual-load offset-0 tail.
                LoadIntOperand(instruction.Left!.Value, Rax, OperationName(instruction));
                if (instruction.CalleeIsClosure)
                {
                    EmitMovRegFromMemDisp(R10, Rax, 24);   // env
                    EmitMovRegFromMemDisp(Rax, Rax, 16);   // code
                }
                else if (_slotOffsets.TryGetValue("$envSelf", out int legacyEnvOff2))
                {
                    EmitMovRegFromMem(R10, legacyEnvOff2);
                }
                EmitMovMemFromReg(ArrTmpSlot, Rax);
                string indirectDoneLabel = NewLocalLabel("call-indirect-done");
                void EmitPlainIndirectTail(int overallOffset, IReadOnlyList<NumType>? classes, bool dual, bool returnsFloat)
                {
                    if (overallOffset == 1) EmitXor32(Rcx); // this = undefined
                    var tailPlans = classes is null
                        ? PlanArguments(instruction, overallOffset, overallOffset)
                        : PlanArgumentsWithClasses(instruction, overallOffset, overallOffset, classes);
                    if (dual) LoadRegisterArgumentsDual(instruction, tailPlans, overallOffset);
                    else LoadRegisterArguments(instruction, tailPlans, overallOffset);
                    var (zfFirst, zfCount) = StackZeroFill(overallOffset + tailPlans.Count, classes is null ? 8 : overallOffset + classes.Count);
                    int tailSubAmount = CallFrameSubAmount(tailPlans, zfCount);
                    EmitStackArguments(instruction, tailPlans, tailSubAmount);
                    EmitZeroStackArguments(tailSubAmount, zfFirst, zfCount);
                    EmitMovRegFromMem(Rax, ArrTmpSlot);
                    EmitSubRsp(tailSubAmount);
                    Emit(0xFF, 0xD0); // call rax
                    EmitAddRsp(tailSubAmount);
                    if (instruction.Result is not null)
                    {
                        int resultOffset = SlotOffset(instruction.Result);
                        if (returnsFloat) EmitMovsdMemFromXmm(resultOffset, 0);
                        else EmitMovMemFromReg(resultOffset, Rax);
                    }
                }
                var groups = IndirectCallGroups(methodContext: false);
                var groupLabels = groups.Select(_ => NewLocalLabel("call-sig")).ToList();
                for (int gi = 0; gi < groups.Count; gi++)
                    EmitJumpIfCallableInGroup(groups[gi].Names, groupLabels[gi]);
                EmitPlainIndirectTail(0, null, dual: true, returnsFloat: false);
                EmitJmp(indirectDoneLabel);
                for (int gi = 0; gi < groups.Count; gi++)
                {
                    MarkLocalLabel(groupLabels[gi]);
                    var group = groups[gi];
                    EmitPlainIndirectTail(group.ExpectsThis ? 1 : 0, group.Classes, dual: false, group.ReturnsFloat);
                    EmitJmp(indirectDoneLabel);
                }
                MarkLocalLabel(indirectDoneLabel);
                return;
            }

            // Direct calls to $this-first functions (methods reached by name,
            // plain functions with implicit $this operands from P1.4) pass an
            // undefined receiver at overall offset 1 unless this is a `new`
            // (whose Arguments[0] already carries the allocated this).
            bool directExpectsThis = directTarget is not null && !instruction.IsNew
                && signatureByFunction.TryGetValue(directTarget, out var directSig2)
                && directSig2.ExpectsThisParam;
            var plans = directTarget is not null && signatureByFunction.TryGetValue(directTarget, out var directSig3)
                ? PlanArgumentsWithClasses(instruction,
                    overallOffset: directExpectsThis ? 1 : 0,
                    intClassStart: directExpectsThis ? 1 : 0,
                    directExpectsThis ? directSig3.Classes.Skip(1).ToArray() : directSig3.Classes)
                : PlanArguments(instruction, overallOffset: 0, intClassStart: 0);
            if (directExpectsThis) EmitXor32(Rcx); // this = undefined
            int directOverallOffset = directExpectsThis ? 1 : 0;
            if (directTarget is null)
                LoadRegisterArgumentsDual(instruction, plans, overallOffset: 0);
            else
                LoadRegisterArguments(instruction, plans, directOverallOffset);
            int declaredOverall = directTarget is not null && signatureByFunction.TryGetValue(directTarget, out var directSig4)
                ? directSig4.Classes.Length : 8;
            var (dzfFirst, dzfCount) = StackZeroFill(directOverallOffset + plans.Count, declaredOverall);
            int subAmount = CallFrameSubAmount(plans, dzfCount);
            EmitStackArguments(instruction, plans, subAmount);
            EmitZeroStackArguments(subAmount, dzfFirst, dzfCount);

            // Indirect callees are closure objects {code(+16), env(+24)} (TR-036):
            // load env into r10 and code into rax BEFORE the final sub (slot
            // offsets are relative to the pre-shadow rsp). Direct callees get the
            // caller's current environment in r10.
            if (directTarget is null)
            {
                LoadIntOperand(instruction.Left!.Value, Rax, OperationName(instruction));
                if (instruction.CalleeIsClosure)
                {
                    if (instruction.IsNew)
                    {
                        // Constructor objects {code(+16), proto(+24), env(+32),
                        // tag(+40)=1} (returned/stored classes): link
                        // this.proto and call with the defining env.
                        string notCtorLabel = NewLocalLabel("new-not-ctor");
                        string readyLabel = NewLocalLabel("new-ready");
                        EmitMovRegFromMemDisp(R11, Rax, 0);
                        EmitMovRegImm64(R10, 4);
                        EmitRegReg(0x39, R11, R10);
                        EmitJccLocal(0x5, notCtorLabel); // jne notCtor (header0 != 4)
                        EmitMovRegFromMemDisp(R11, Rax, 8);
                        EmitRegReg(0x39, R11, R10);
                        EmitJccLocal(0x5, notCtorLabel); // jne notCtor (header8 != 4)
                        EmitMovRegFromMemDisp(R11, Rax, 40);
                        EmitMovRegImm64(R10, 1);
                        EmitRegReg(0x39, R11, R10);
                        EmitJccLocal(0x5, notCtorLabel); // jne notCtor (tag != 1)
                        EmitMovRegFromMemDisp(Rsi, Rax, 24);  // proto
                        EmitMovRegFromMemDisp(R10, Rax, 32);  // env
                        EmitMovRegFromMemDisp(R11, Rcx, 0);   // this header0 (rcx = this)
                        Emit(0x49, 0x83, 0xC3, 0x03);          // add r11, 3
                        EmitMovMemIndexFromReg(Rcx, R11, Rsi, 0); // this.proto slot = proto
                        EmitMovRegFromMemDisp(Rax, Rax, 16);  // code
                        EmitJmp(readyLabel);
                        MarkLocalLabel(notCtorLabel);
                        EmitMovRegFromMemDisp(R10, Rax, 24);   // env
                        EmitMovRegFromMemDisp(Rax, Rax, 16);   // code
                        MarkLocalLabel(readyLabel);
                    }
                    else
                    {
                        EmitMovRegFromMemDisp(R10, Rax, 24);   // env
                        EmitMovRegFromMemDisp(Rax, Rax, 16);   // code
                    }
                }
                else if (_slotOffsets.TryGetValue("$envSelf", out int legacyEnvOff))
                {
                    EmitMovRegFromMem(R10, legacyEnvOff);
                }
            }
            else if (_slotOffsets.TryGetValue("$envSelf", out int envOff))
            {
                EmitMovRegFromMem(R10, envOff);
            }

            EmitSubRsp(subAmount); // shadow space + stack arguments (TR-020)
            if (directTarget is not null && functionsByName.ContainsKey(directTarget))
            {
                Emit(0xE8);                   // call rel32
                _callFixups.Add((_code.Count, directTarget));
                EmitInt32(0);
            }
            else if (directTarget is not null && linuxMode)
            {
                Emit(0xE8);                   // call rel32 (Linux syscall thunk, TR-049)
                _callFixups.Add((_code.Count, "$thunk$" + directTarget));
                EmitInt32(0);
            }
            else if (directTarget is not null && externBindings.TryGetValue(directTarget, out IntPtr externAddress))
            {
                if (importExternCalls)
                {
                    Emit(0xFF, 0x15);             // call qword ptr [rip + disp32] (PE import, TR-016)
                    ExternCallSites.Add(new ExternCallSite(directTarget, _code.Count));
                    EmitInt32(0);
                }
                else
                {
                    EmitMovRegImm64(Rax, (long)externAddress);
                    Emit(0xFF, 0xD0);             // call rax (bound SDK extern, TR-015)
                }
            }
            else if (directTarget is not null)
            {
                throw Unsupported(instruction); // unreachable: Compile resolves externs up front
            }
            else
            {
                Emit(0xFF, 0xD0);                 // call rax (indirect function value, TR-018)
            }
            EmitAddRsp(subAmount);

            if (instruction.Result is not null)
            {
                int resultOffset = SlotOffset(instruction.Result);
                if (instruction.IsNew && thisOperand is not null)
                {
                    LoadIntOperand(thisOperand.Value, Rax, OperationName(instruction));
                    EmitMovMemFromReg(resultOffset, Rax);
                }
                else
                {
                    bool calleeReturnsFloat = directTarget is not null
                        && ((signatureByFunction.TryGetValue(directTarget, out var calleeSig) && calleeSig.ReturnsFloat)
                            || (functionsByName.TryGetValue(directTarget, out var calleeFunction)
                                && TypeOfRuntime(calleeFunction.ReturnType) == NumType.Float));
                    if (calleeReturnsFloat) EmitMovsdMemFromXmm(resultOffset, 0);
                    else EmitMovMemFromReg(resultOffset, Rax);
                }
            }
        }

        // ---------- string methods (TR-038) ----------

        /// <summary>Splat-call argument expansion (residual cleanup): expand all
        /// arguments (spread sources read as arrays/strings at runtime) into the
        /// $spread scratch, then place them MS x64-style â€” overall positions 0..3
        /// by int/float class into registers, the rest to stack slots. Values are
        /// int64-class qwords; per-slot float flags (from statically float-typed
        /// non-spread args) route those values to xmm registers. Caller owns the
        /// shadow-space sub/call. At most 64 expanded arguments are placed.</summary>
        private void EmitSpreadPlacement(IrInstruction instruction, int overallOffset, int intClassStart, IReadOnlyList<NumType>? paramClasses = null)
        {
            string op = OperationName(instruction);
            const int spreadMax = 64;
            int bufOff = SlotOffset("$spread0");
            int flagOff = SlotOffset("$spreadF0");
            int countSlot = SlotOffset("$spreadCount");
            int idxSlot = SlotOffset("$spreadIdx");
            int posSlot = SlotOffset("$spreadPos");
            int intClsSlot = SlotOffset("$spreadIntCls");
            int floatClsSlot = SlotOffset("$spreadFloatCls");

            EmitXor32(Rax);
            EmitMovMemFromReg(countSlot, Rax);
            EmitMovMemFromReg(idxSlot, Rax);

            int constPos = 0;
            bool seenSpread = false;
            foreach (IrArgument argument in instruction.Arguments)
            {
                if (!argument.IsSpread)
                {
                    IrOperand value = argument.Operand;
                    // Known float parameter at a compile-time position
                    // converts int operands (P1.3); after a spread the
                    // position is runtime-only and inference stands.
                    bool wantFloat = paramClasses is not null && !seenSpread
                        && overallOffset + constPos < paramClasses.Count
                        && paramClasses[overallOffset + constPos] == NumType.Float;
                    EmitMovRegFromMem(Rcx, idxSlot);
                    EmitLeaRegRspDisp(Rax, bufOff);
                    if (wantFloat || IsFloatOperand(value))
                    {
                        LoadFloatConverted(value, 0, op);
                        EmitMovsdMemIndexFromXmm(Rax, Rcx, 0, 0);
                        EmitMovRegImm64(Rdx, 1);
                    }
                    else
                    {
                        LoadIntOperand(value, Rdx, op);
                        EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 0);
                        EmitXor32(Rdx);
                    }
                    EmitMovRegFromMem(Rcx, idxSlot);
                    EmitLeaRegRspDisp(Rax, flagOff);
                    EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 0);
                    EmitIncSlot("$spreadIdx");
                    EmitIncSlot("$spreadCount");
                    constPos++;
                }
                else
                {
                    seenSpread = true;
                    IrOperand source = argument.Operand;
                    string loopLabel = NewLocalLabel("spread-call-loop");
                    string doneLabel = NewLocalLabel("spread-call-done");
                    string skipLenLabel = NewLocalLabel("spread-call-skiplen");
                    LoadIntOperand(source, Rax, op);
                    EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                    EmitXor32(Rax);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, skipLenLabel);     // je skip (null source)
                    EmitMovRegImm64(Rcx, 0x10000);
                    EmitRegReg(0x39, Rax, Rcx);
                    EmitJccLocal(0x2, skipLenLabel);     // jb skip (small int source)
                    EmitMovRegFromMemDisp(Rax, Rax, 0);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    MarkLocalLabel(skipLenLabel);
                    EmitXor32(Rax);
                    EmitMovMemFromReg(SlotOffset("$strJ"), Rax);
                    MarkLocalLabel(loopLabel);
                    EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
                    EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
                    EmitRegReg(0x39, Rax, Rcx);
                    EmitJccLocal(0x3, doneLabel);        // jae done (j >= len)
                    EmitMovRegFromMem(Rax, idxSlot);
                    EmitMovRegImm64(Rcx, spreadMax);
                    EmitRegReg(0x39, Rax, Rcx);
                    EmitJccLocal(0x3, doneLabel);        // jae done (scratch full)
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                    EmitMovRegFromMem(Rcx, SlotOffset("$strJ"));
                    if (IsStringOperand(source))
                    {
                        EmitMovzxRegFromIndex(Rax, Rax, Rcx, 16);
                        EmitMovMemFromReg(ArrResSlot, Rax);
                        EmitAllocRaw(1, 2, 32);
                        EmitMovRegFromMem(Rcx, ArrResSlot);
                        EmitXor32(Rdx);
                        EmitStoreCharWord(Rcx, Rax, Rdx);
                        EmitRegReg(0x89, Rdx, Rax);      // mov rdx, rax (char string value)
                    }
                    else
                    {
                        EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
                        EmitRegReg(0x89, Rdx, Rax);      // mov rdx, rax (value)
                    }
                    // Float flag first (runtime index vs float positions),
                    // then convert the element to double bits before storing
                    // so placement never reinterprets int bits (P1.3).
                    EmitXor32(11);
                    if (paramClasses is not null)
                    {
                        for (int p = overallOffset; p < paramClasses.Count; p++)
                        {
                            if (paramClasses[p] != NumType.Float) continue;
                            string floatNextLabel = NewLocalLabel("spread-elem-float-next");
                            EmitMovRegFromMem(Rax, idxSlot);
                            Emit(0x48, 0x83, 0xF8, (byte)(p - overallOffset)); // cmp rax, pos
                            EmitJccLocal(0x5, floatNextLabel); // jne next
                            EmitMovRegImm64(11, 1);
                            MarkLocalLabel(floatNextLabel);
                        }
                    }
                    // Convert only when elements are known ints: genuine
                    // double elements already carry double bits (P1.3).
                    // Heterogeneous literals convert per-index (P3.15).
                    AllocLayout? sourceLayoutForConv = OperandLayout(source);
                    bool convertElements = !IsStringOperand(source) && sourceLayoutForConv is not null
                        && ((sourceLayoutForConv.ElementType == NumType.Int && !sourceLayoutForConv.ElementTypeMixed)
                            || sourceLayoutForConv.ElementTypesByIndex.Count > 0);
                    if (convertElements)
                    {
                        string noConvLabel = NewLocalLabel("spread-elem-noconv");
                        EmitRegReg(0x85, 11, 11);
                        EmitJccLocal(0x4, noConvLabel); // je noconv (int element)
                        if (sourceLayoutForConv!.ElementTypesByIndex is { Count: > 0 } byIdx)
                        {
                            foreach ((int floatIdx, NumType elemT) in byIdx)
                            {
                                if (elemT != NumType.Float) continue;
                                EmitMovRegFromMem(Rax, idxSlot);
                                Emit(0x48, 0x83, 0xF8, (byte)floatIdx); // cmp rax, idx
                                EmitJccLocal(0x4, noConvLabel); // je noconv (known float element)
                            }
                        }
                        Emit(0xF2, 0x48, 0x0F, 0x2A, ModRm(3, 0, Rdx)); // cvtsi2sd xmm0, rdx
                        Emit(0x66, 0x48, 0x0F, 0x7E, ModRm(3, 0, Rdx)); // movq rdx, xmm0
                        MarkLocalLabel(noConvLabel);
                    }
                    EmitMovRegFromMem(Rcx, idxSlot);
                    EmitLeaRegRspDisp(Rax, bufOff);
                    EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 0);
                    EmitMovRegFromMem(Rcx, idxSlot);
                    EmitLeaRegRspDisp(Rax, flagOff);
                    EmitMovMemIndexFromReg(Rax, Rcx, 11, 0);
                    EmitIncSlot("$spreadIdx");
                    EmitIncSlot("$spreadCount");
                    EmitIncSlot("$strJ");
                    EmitJmp(loopLabel);
                    MarkLocalLabel(doneLabel);
                }
            }

            // Placement walk: rsi = value cursor, rdi = flag cursor.
            EmitMovRegImm64(Rax, overallOffset);
            EmitMovMemFromReg(posSlot, Rax);
            EmitMovRegImm64(Rax, intClassStart);
            EmitMovMemFromReg(intClsSlot, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(floatClsSlot, Rax);
            EmitMovMemFromReg(idxSlot, Rax);
            EmitLeaRegRspDisp(Rsi, bufOff);
            EmitLeaRegRspDisp(Rdi, flagOff);
            string placeLoopLabel = NewLocalLabel("spread-place-loop");
            string placeDoneLabel = NewLocalLabel("spread-place-done");
            string stackPathLabel = NewLocalLabel("spread-place-stack");
            string advanceLabel = NewLocalLabel("spread-place-advance");
            MarkLocalLabel(placeLoopLabel);
            EmitMovRegFromMem(Rax, idxSlot);
            EmitMovRegFromMem(11, countSlot);            // r11 temp (rcx holds arg0)
            EmitRegReg(0x39, Rax, 11);
            EmitJccLocal(0x3, placeDoneLabel);           // jae done (idx >= count)
            EmitMovRegFromMem(Rax, posSlot);
            Emit(0x48, 0x83, 0xF8, 0x04);                // cmp rax, 4
            EmitJccLocal(0x3, stackPathLabel);           // jae stack (overall >= 4)
            EmitMovRegFromMemDisp(Rax, Rdi, 0);          // float flag
            EmitRegReg(0x85, Rax, Rax);
            string floatPathLabel = NewLocalLabel("spread-place-float");
            EmitJccLocal(0x5, floatPathLabel);           // jne float
            // int dispatch on intCls
            EmitMovRegFromMem(Rax, intClsSlot);
            int[] intRegs = [Rcx, Rdx, R8, R9];
            for (int c = 0; c < 4; c++)
            {
                string setLabel = NewLocalLabel($"spread-place-int{c}");
                string nextLabel = NewLocalLabel($"spread-place-int{c}-next");
                Emit(0x48, 0x83, 0xF8, (byte)c);         // cmp rax, c
                EmitJccLocal(0x4, setLabel);             // je set
                EmitJmp(nextLabel);
                MarkLocalLabel(setLabel);
                EmitMovRegFromMemDisp(intRegs[c], Rsi, 0);
                EmitIncSlot("$spreadIntCls");
                EmitJmp(advanceLabel);
                MarkLocalLabel(nextLabel);
            }
            EmitJmp(stackPathLabel);                     // intCls exhausted â†’ stack
            MarkLocalLabel(floatPathLabel);
            EmitMovRegFromMem(Rax, floatClsSlot);
            for (int c = 0; c < 4; c++)
            {
                string setLabel = NewLocalLabel($"spread-place-flt{c}");
                string nextLabel = NewLocalLabel($"spread-place-flt{c}-next");
                Emit(0x48, 0x83, 0xF8, (byte)c);         // cmp rax, c
                EmitJccLocal(0x4, setLabel);             // je set
                EmitJmp(nextLabel);
                MarkLocalLabel(setLabel);
                Emit(0xF2, 0x0F, 0x10, ModRm(0, c, Rsi)); // movsd xmmC, [rsi]
                EmitIncSlot("$spreadFloatCls");
                EmitJmp(advanceLabel);
                MarkLocalLabel(nextLabel);
            }
            EmitJmp(stackPathLabel);                     // floatCls exhausted â†’ stack
            MarkLocalLabel(stackPathLabel);
            EmitMovRegFromMemDisp(Rax, Rsi, 0);          // value bits
            EmitMovRegFromMem(11, posSlot);              // r11 = pos (before sub: slots are rsp-relative)
            Emit(0x49, 0x83, 0xEB, 0x04);                // sub r11, 4
            EmitSubRsp(544);
            Emit(0x4A, 0x89, 0x84, 0xDC);                // mov [rsp+r11*8], rax (SIB scale8, idx=r11)
            EmitInt32(32);
            EmitAddRsp(544);
            MarkLocalLabel(advanceLabel);
            Emit(0x48, 0x83, 0xC6, 0x08);                // add rsi, 8
            Emit(0x48, 0x83, 0xC7, 0x08);                // add rdi, 8
            EmitIncSlot("$spreadIdx");
            EmitIncSlot("$spreadPos");
            EmitJmp(placeLoopLabel);
            MarkLocalLabel(placeDoneLabel);
        }

        /// <summary>Jump to <paramref name="label"/> when the code pointer
        /// parked in $arrTmp is one of <paramref name="names"/> (identity
        /// dispatch for indirect calls, residual cleanup P1.2).</summary>
        private void EmitJumpIfCallableExpectsThis(string expectsThisLabel)
        {
            var names = signatureByFunction
                .Where(kv => kv.Value.ExpectsThisAny)
                .Select(kv => kv.Key)
                .ToList();
            EmitJumpIfCallableInGroup(names, expectsThisLabel);
        }

        private void EmitJumpIfCallableInGroup(IReadOnlyList<string> names, string label)
        {
            foreach (string name in names)
            {
                EmitLeaFunction(Rax, name);
                Emit(0x48, 0x3B, 0x84, 0x24); // cmp rax, [rsp + disp32] ($arrTmp; mod=10)
                EmitInt32(ArrTmpSlot);
                EmitJccLocal(0x4, label); // je group
            }
        }

        /// <summary>Module functions grouped by call signature for identity
        /// dispatch: expects-this, explicit parameter classes (excluding a
        /// $this parameter), and float-return. Method contexts also treat
        /// plain functions whose bodies use `this` as expects-this (their
        /// prologue parks rcx, TR-037); plain-call contexts only count a
        /// real $this parameter.</summary>
        /// <summary>Full parameter-class array for spread placement, indexed
        /// by overall position (a leading Int slot for the implicit this).</summary>
        private static NumType[] SpreadFullClasses(bool expectsThis, IReadOnlyList<NumType> explicitClasses) =>
            expectsThis ? new[] { NumType.Int }.Concat(explicitClasses).ToArray() : explicitClasses.ToArray();

        private List<(bool ExpectsThis, NumType[] Classes, bool ReturnsFloat, List<string> Names)> IndirectCallGroups(bool methodContext)
        {
            var groups = new Dictionary<string, (bool, NumType[], bool, List<string>)>(StringComparer.Ordinal);
            foreach ((string name, var sig) in signatureByFunction)
            {
                bool expectsThis = methodContext ? sig.ExpectsThisAny : sig.ExpectsThisParam;
                NumType[] classes = sig.ExpectsThisParam ? sig.Classes.Skip(1).ToArray() : sig.Classes;
                string key = $"{expectsThis}|{string.Join(",", classes)}|{sig.ReturnsFloat}";
                if (!groups.TryGetValue(key, out var group))
                    groups[key] = group = (expectsThis, classes, sig.ReturnsFloat, []);
                group.Item4.Add(name);
            }
            return groups.Values.ToList();
        }

        private void EmitMethodCall(IrInstruction instruction)
        {
            if (instruction.Left is null || instruction.MethodName is null) throw Unsupported(instruction);
            IrOperand objOperand = instruction.Left.Value;
            AllocLayout? layout = OperandLayout(objOperand);

            // String intrinsics and numeric toString (TR-038).
            if (layout is { IsString: true })
            {
                EmitStringMethodCall(instruction, instruction.MethodName);
                return;
            }
            string callDoneLabel = NewLocalLabel("method-call-done");
            // Buffer receivers answer toString(enc) at runtime regardless of
            // the static operand type (P3.11: unannotated chunk params).
            if (instruction.MethodName == "toString")
            {
                string notBufferLabel = NewLocalLabel("tostring-notbuffer");
                LoadIntOperand(objOperand, Rax, OperationName(instruction));
                EmitJumpIfNotHeapShaped(notBufferLabel);
                EmitMovRegFromMemDisp(Rcx, Rax, 8);
                EmitMovRegImm64(Rdx, BufferMagic);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, notBufferLabel); // jne notBuffer
                EmitBufferToString(instruction, objOperand);
                EmitJmp(callDoneLabel);
                MarkLocalLabel(notBufferLabel);
                bool numericToString = OperandType(objOperand) is NumType.Int or NumType.Float or NumType.Bool;
                if (numericToString)
                {
                    if (instruction.Result is null) throw Unsupported(instruction);
                    EmitConvertToString(objOperand, SlotOffset(instruction.Result), instruction);
                }
                MarkLocalLabel(callDoneLabel);
                if (numericToString) return;
            }

            // Array library (TR-039): intrinsic loops over header[0] length.
            if (layout is { IsArray: true })
            {
                EmitArrayMethodCall(instruction, objOperand);
                return;
            }

            string? directName = null;
            if (layout?.ClassName is { } className)
            {
                string candidate = $"{className}.{instruction.MethodName}";
                if (functionsByName.ContainsKey(candidate)) directName = candidate;
            }
            if (instruction.Name == "super")
            {
                // super.m(): lookup starts at the base prototype, never direct.
                directName = null;
            }
            else if (directName is null && objOperand is { Kind: IrOperandKind.FunctionReference, Name: { } ctorRef }
                && functionsByName.ContainsKey($"{ctorRef}.{instruction.MethodName}"))
            {
                // Static method call on the class name (TR-040).
                directName = $"{ctorRef}.{instruction.MethodName}";
            }

            if (instruction.Arguments.Any(a => a.IsSpread))
            {
                // Spread method calls (residual cleanup): resolve the callable
                // first (the find clobbers argument registers), then expand.
                // Own done label: the C# return below skips the tail mark.
                string spreadDoneLabel = NewLocalLabel("spread-method-done");
                string op = OperationName(instruction);
                LoadIntOperand(objOperand, Rcx, op);
                EmitMovMemFromReg(SlotOffset("$concatL"), Rcx); // park `this`
                if (directName is null)
                {
                    if (layout is not null && layout.Fields.Contains(instruction.MethodName))
                    {
                        int disp = 16 + FieldIndex(layout, instruction.MethodName) * 8;
                        LoadIntOperand(objOperand, Rax, op);
                        EmitMovRegFromMemDisp(Rax, Rax, disp);
                        // Unwrap closure-valued fields like the dyn path.
                        string spreadFieldLegacyLabel = NewLocalLabel("spread-field-method-legacy");
                        string spreadFieldReadyLabel = NewLocalLabel("spread-field-method-ready");
                        EmitMovRegFromMemDisp(Rcx, Rax, 0);
                        EmitMovRegImm64(Rdx, 2);
                        EmitRegReg(0x39, Rcx, Rdx);
                        EmitJccLocal(0x5, spreadFieldLegacyLabel);
                        EmitMovRegFromMemDisp(Rcx, Rax, 8);
                        EmitRegReg(0x39, Rcx, Rdx);
                        EmitJccLocal(0x5, spreadFieldLegacyLabel);
                        EmitMovRegFromMemDisp(R10, Rax, 24);        // closure env
                        EmitMovRegFromMemDisp(Rax, Rax, 16);        // closure code
                        EmitJmp(spreadFieldReadyLabel);
                        MarkLocalLabel(spreadFieldLegacyLabel);
                        if (_slotOffsets.TryGetValue("$envSelf", out int spreadFieldEnvOff))
                            EmitMovRegFromMem(R10, spreadFieldEnvOff);
                        MarkLocalLabel(spreadFieldReadyLabel);
                        EmitMovMemFromReg(ArrTmpSlot, Rax);
                    }
                    else
                    {
                        string legacyLabel = NewLocalLabel("spread-method-legacy");
                        string readyLabel = NewLocalLabel("spread-method-ready");
                        string missLabel = NewLocalLabel("spread-method-miss");
                        if (instruction.Name == "super" && _slotOffsets.TryGetValue("$super", out int superSlotOff))
                            EmitMovRegFromMem(Rax, superSlotOff);
                        else
                            LoadIntOperand(objOperand, Rax, op);
                        EmitMovMemFromReg(DynObjSlot, Rax);
                        EmitLeaString(Rax, internStringBlob(instruction.MethodName));
                        EmitMovMemFromReg(DynKeySlot, Rax);
                        EmitDynFindChain(mayBeString: layout is null);
                        EmitMovRegFromMem(Rax, DynNodeSlot);
                        EmitRegReg(0x85, Rax, Rax);
                        EmitJccLocal(0x4, missLabel);
                        EmitMovRegFromMemDisp(Rax, Rax, 24);
                        EmitMovRegFromMemDisp(Rcx, Rax, 0);
                        EmitMovRegImm64(Rdx, 2);
                        EmitRegReg(0x39, Rcx, Rdx);
                        EmitJccLocal(0x5, legacyLabel);
                        EmitMovRegFromMemDisp(Rcx, Rax, 8);
                        EmitRegReg(0x39, Rcx, Rdx);
                        EmitJccLocal(0x5, legacyLabel);
                        EmitMovRegFromMemDisp(R10, Rax, 24);
                        EmitMovRegFromMemDisp(Rax, Rax, 16);
                        EmitJmp(readyLabel);
                        MarkLocalLabel(legacyLabel);
                        if (_slotOffsets.TryGetValue("$envSelf", out int legacyEnvOff))
                            EmitMovRegFromMem(R10, legacyEnvOff);
                        EmitJmp(readyLabel);
                        MarkLocalLabel(missLabel);
                        {
                            string notStringLabel2 = NewLocalLabel("spread-method-notstring");
                            string fbTrapLabel = NewLocalLabel("spread-method-trap");
                            LoadIntOperand(objOperand, Rax, op);
                            EmitJumpIfNotStringShaped(notStringLabel2);
                            if (instruction.MethodName is "slice" or "substring" or "charAt" or "at" or "charCodeAt"
                                or "indexOf" or "includes" or "startsWith" or "endsWith" or "split"
                                or "trim" or "trimStart" or "trimEnd" or "toUpperCase" or "toLowerCase"
                                or "replace" or "replaceAll" or "repeat" or "padStart" or "padEnd" or "concat")
                            {
                                EmitStringMethodCall(instruction, instruction.MethodName);
                                EmitJmp(spreadDoneLabel);
                            }
                            EmitJmp(fbTrapLabel);
                            MarkLocalLabel(notStringLabel2);
                            LoadIntOperand(objOperand, Rax, op);
                            EmitJumpIfNotHeapShaped(fbTrapLabel);
                            if (instruction.MethodName is "push" or "pop" or "shift" or "unshift"
                                or "includes" or "indexOf" or "map" or "filter" or "forEach"
                                or "find" or "some" or "every" or "reduce"
                                or "join" or "slice" or "concat" or "fill" or "reverse")
                            {
                                EmitArrayMethodCall(instruction, objOperand);
                                EmitJmp(spreadDoneLabel);
                            }
                            MarkLocalLabel(fbTrapLabel);
                        }
                        Emit(0x0F, 0x0B);
                        MarkLocalLabel(readyLabel);
                        EmitMovMemFromReg(ArrTmpSlot, Rax);
                    }
                }
                else if (_slotOffsets.TryGetValue("$envSelf", out int methodEnvOff2))
                {
                    EmitMovRegFromMem(R10, methodEnvOff2);
                }
                IReadOnlyList<NumType>? spreadParamClasses = directName is not null
                    && signatureByFunction.TryGetValue(directName, out var directSpreadSig)
                    ? directSpreadSig.Classes
                    : null;
                if (directName is null)
                {
                    // Identity dispatch by signature group (P1.3): placement
                    // flags follow the matched callee's parameter classes;
                    // unknown callees keep the expects-this fallback tails.
                    // Plain functions/arrows called as methods take spread
                    // arguments from overall offset 0 (no `this` shift).
                    string spreadFallbackThis = NewLocalLabel("spread-method-fb-this");
                    string spreadFallbackCall = NewLocalLabel("spread-method-fb-call");
                    void EmitSpreadMethodTail(int overallOffset, IReadOnlyList<NumType>? fullClasses, bool returnsFloat)
                    {
                        EmitSpreadPlacement(instruction, overallOffset, overallOffset, fullClasses);
                        if (overallOffset == 1) EmitMovRegFromMem(Rcx, SlotOffset("$concatL")); // restore `this`
                        EmitMovRegFromMem(Rax, ArrTmpSlot);
                        EmitSubRsp(544);
                        Emit(0xFF, 0xD0); // call rax
                        EmitAddRsp(544);
                        if (instruction.Result is not null)
                        {
                            int resultOffset = SlotOffset(instruction.Result);
                            if (returnsFloat) EmitMovsdMemFromXmm(resultOffset, 0);
                            else EmitMovMemFromReg(resultOffset, Rax);
                        }
                    }
                    var spreadGroups = IndirectCallGroups(methodContext: true);
                    var spreadGroupLabels = spreadGroups.Select(_ => NewLocalLabel("spread-method-sig")).ToList();
                    for (int gi = 0; gi < spreadGroups.Count; gi++)
                        EmitJumpIfCallableInGroup(spreadGroups[gi].Names, spreadGroupLabels[gi]);
                    EmitJumpIfCallableExpectsThis(spreadFallbackThis);
                    EmitSpreadMethodTail(0, null, returnsFloat: false);
                    EmitJmp(spreadFallbackCall);
                    MarkLocalLabel(spreadFallbackThis);
                    EmitSpreadMethodTail(1, null, returnsFloat: false);
                    MarkLocalLabel(spreadFallbackCall);
                    EmitJmp(spreadDoneLabel);
                    for (int gi = 0; gi < spreadGroups.Count; gi++)
                    {
                        MarkLocalLabel(spreadGroupLabels[gi]);
                        var group = spreadGroups[gi];
                        EmitSpreadMethodTail(group.ExpectsThis ? 1 : 0,
                            SpreadFullClasses(group.ExpectsThis, group.Classes), group.ReturnsFloat);
                        EmitJmp(spreadDoneLabel);
                    }
                }
                else
                {
                    EmitSpreadPlacement(instruction, overallOffset: 1, intClassStart: 1, spreadParamClasses);
                    EmitMovRegFromMem(Rcx, SlotOffset("$concatL")); // restore `this`
                }
                if (directName is null) EmitMovRegFromMem(Rax, ArrTmpSlot); // before sub (slot offsets are pre-sub)
                EmitSubRsp(544); // fixed spread frame: stack args were placed at this depth
                if (directName is not null)
                {
                    Emit(0xE8);
                    _callFixups.Add((_code.Count, directName));
                    EmitInt32(0);
                }
                else
                {
                    Emit(0xFF, 0xD0); // call rax (loaded pre-sub above)
                }
                EmitAddRsp(544);
                if (instruction.Result is not null)
                {
                    int resultOffset = SlotOffset(instruction.Result);
                    bool calleeReturnsFloat = directName is not null
                        && TypeOfRuntime(functionsByName[directName].ReturnType) == NumType.Float;
                    if (calleeReturnsFloat) EmitMovsdMemFromXmm(resultOffset, 0);
                    else EmitMovMemFromReg(resultOffset, Rax);
                }
                MarkLocalLabel(spreadDoneLabel);
                return;
            }

            // Resolve the callable BEFORE loading arguments: the dynamic find
            // clobbers rcx/rdx scratch (residual cleanup â€” dyn method calls with
            // arguments previously lost them). The code pointer is parked in
            // $arrTmp; closure env (r10) survives the argument loads below.
            if (directName is null)
            {
                // Load the function-valued field into rax BEFORE adjusting rsp
                // (slot offsets are relative to the pre-shadow rsp).
                if (layout is not null && layout.Fields.Contains(instruction.MethodName))
                {
                    int disp = 16 + FieldIndex(layout, instruction.MethodName) * 8;
                    LoadIntOperand(objOperand, Rax, OperationName(instruction));
                    EmitMovRegFromMemDisp(Rax, Rax, disp);
                    // Function-valued fields may hold closures (capturing
                    // arrows/functions): unwrap {code, env} like the dyn path.
                    string fieldLegacyLabel = NewLocalLabel("field-method-legacy");
                    string fieldReadyLabel = NewLocalLabel("field-method-ready");
                    EmitMovRegFromMemDisp(Rcx, Rax, 0);
                    EmitMovRegImm64(Rdx, 2);
                    EmitRegReg(0x39, Rcx, Rdx);
                    EmitJccLocal(0x5, fieldLegacyLabel);        // jne legacy (raw code pointer)
                    EmitMovRegFromMemDisp(Rcx, Rax, 8);
                    EmitRegReg(0x39, Rcx, Rdx);
                    EmitJccLocal(0x5, fieldLegacyLabel);        // jne legacy
                    EmitMovRegFromMemDisp(R10, Rax, 24);        // closure env
                    EmitMovRegFromMemDisp(Rax, Rax, 16);        // closure code
                    EmitJmp(fieldReadyLabel);
                    MarkLocalLabel(fieldLegacyLabel);
                    if (_slotOffsets.TryGetValue("$envSelf", out int fieldEnvOff))
                        EmitMovRegFromMem(R10, fieldEnvOff); // caller env for raw function values
                    MarkLocalLabel(fieldReadyLabel);
                    EmitMovMemFromReg(ArrTmpSlot, Rax); // park code pointer across argument loads
                }
                else
                {
                    if (layout is { IsString: true })
                        throw Unsupported($"Call '{instruction.MethodName}' on a string value", instruction);
                    // Dynamic/prototype method lookup (TR-037): find the callable
                    // in the dyn map chain; closures unwrap to {code, env}.
                    string legacyLabel = NewLocalLabel("dyn-method-legacy");
                    string readyLabel = NewLocalLabel("dyn-method-ready");
                    string trapLabel = NewLocalLabel("dyn-method-trap");
                    // The find sequence clobbers rcx; park `this` across it (TR-037).
                    LoadIntOperand(objOperand, Rcx, OperationName(instruction));
                    EmitMovMemFromReg(SlotOffset("$concatL"), Rcx);
                    if (instruction.Name == "super" && _slotOffsets.TryGetValue("$super", out int superSlotOff2))
                        EmitMovRegFromMem(Rax, superSlotOff2); // lookup starts at base prototype (TR-040)
                    else
                        LoadIntOperand(objOperand, Rax, OperationName(instruction));
                    EmitMovMemFromReg(DynObjSlot, Rax);
                    EmitLeaString(Rax, internStringBlob(instruction.MethodName));
                    EmitMovMemFromReg(DynKeySlot, Rax);
                    EmitDynFindChain(mayBeString: layout is null);
                    EmitMovRegFromMem(Rax, DynNodeSlot);
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, trapLabel);          // je trap (undefined method)
                    EmitMovRegFromMemDisp(Rax, Rax, 24);   // value
                    EmitMovRegFromMemDisp(Rcx, Rax, 0);
                    EmitMovRegImm64(Rdx, 2);
                    EmitRegReg(0x39, Rcx, Rdx);            // cmp rcx, rdx (closure header count)
                    EmitJccLocal(0x5, legacyLabel);        // jne legacy
                    EmitMovRegFromMemDisp(Rcx, Rax, 8);
                    EmitRegReg(0x39, Rcx, Rdx);            // cmp rcx, rdx (capacity 2)
                    EmitJccLocal(0x5, legacyLabel);        // jne legacy
                    EmitMovRegFromMemDisp(R10, Rax, 24);   // closure env
                    EmitMovRegFromMemDisp(Rax, Rax, 16);   // closure code
                    EmitJmp(readyLabel);
                    MarkLocalLabel(legacyLabel);
                    if (_slotOffsets.TryGetValue("$envSelf", out int legacyEnvOff2))
                        EmitMovRegFromMem(R10, legacyEnvOff2); // caller env for raw function values
                    EmitJmp(readyLabel);
                    MarkLocalLabel(trapLabel);
                    {
                        // Unannotated receivers (layout unknown at compile time)
                        // miss the dynamic map; string-shaped values dispatch to
                        // the string intrinsics, other heap-shaped values to the
                        // array library (residual cleanup).
                        string notStringLabel = NewLocalLabel("method-fb-notstring");
                        string fbTrapLabel = NewLocalLabel("method-fb-trap");
                        LoadIntOperand(objOperand, Rax, OperationName(instruction));
                        EmitJumpIfNotStringShaped(notStringLabel);
                        if (instruction.MethodName is "slice" or "substring" or "charAt" or "at" or "charCodeAt"
                            or "indexOf" or "includes" or "startsWith" or "endsWith" or "split"
                            or "trim" or "trimStart" or "trimEnd" or "toUpperCase" or "toLowerCase"
                            or "replace" or "replaceAll" or "repeat" or "padStart" or "padEnd" or "concat")
                        {
                            EmitStringMethodCall(instruction, instruction.MethodName);
                            EmitJmp(callDoneLabel);
                        }
                        EmitJmp(fbTrapLabel);
                        MarkLocalLabel(notStringLabel);
                        LoadIntOperand(objOperand, Rax, OperationName(instruction));
                        EmitJumpIfNotHeapShaped(fbTrapLabel);
                        if (instruction.MethodName is "push" or "pop" or "shift" or "unshift"
                            or "includes" or "indexOf" or "map" or "filter" or "forEach"
                            or "find" or "some" or "every" or "reduce"
                            or "join" or "slice" or "concat" or "fill" or "reverse")
                        {
                            EmitArrayMethodCall(instruction, objOperand);
                            EmitJmp(callDoneLabel);
                        }
                        // Buffer receivers (TR-043): values whose header[8]
                        // holds the buffer magic answer toString(enc).
                        {
                            string bufMissLabel = NewLocalLabel("method-buf-miss");
                            LoadIntOperand(objOperand, Rax, OperationName(instruction));
                            EmitJumpIfNotHeapShaped(bufMissLabel);
                            EmitRegReg(0x89, Rcx, Rax);
                            Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
                            EmitJccLocal(0x5, bufMissLabel);
                            EmitMovRegFromMemDisp(Rcx, Rax, 8);
                            EmitMovRegImm64(Rdx, BufferMagic);
                            EmitRegReg(0x39, Rcx, Rdx);
                            EmitJccLocal(0x5, bufMissLabel); // header8 != buffer magic
                            if (instruction.MethodName == "toString")
                            {
                                EmitBufferToString(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            MarkLocalLabel(bufMissLabel);
                        }
                        // Stream receivers (TR-046): header[8] == stream magic
                        // answer .on(event, callback).
                        {
                            string streamMissLabel = NewLocalLabel("method-stream-miss");
                            LoadIntOperand(objOperand, Rax, OperationName(instruction));
                            EmitJumpIfNotHeapShaped(streamMissLabel);
                            EmitRegReg(0x89, Rcx, Rax);
                            Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
                            EmitJccLocal(0x5, streamMissLabel);
                            EmitMovRegFromMemDisp(Rcx, Rax, 8);
                            EmitMovRegImm64(Rdx, StreamMagic);
                            EmitRegReg(0x39, Rcx, Rdx);
                            EmitJccLocal(0x5, streamMissLabel); // header8 != stream magic
                            if (instruction.MethodName == "on")
                            {
                                EmitStreamOn(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "pipe")
                            {
                                EmitStreamPipeGeneric(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            MarkLocalLabel(streamMissLabel);
                        }
                        // Write-stream receivers (P3.16): header[8] ==
                        // WriteStreamMagic answers write/end.
                        {
                            string writeMissLabel = NewLocalLabel("method-writestream-miss");
                            LoadIntOperand(objOperand, Rax, OperationName(instruction));
                            EmitJumpIfNotHeapShaped(writeMissLabel);
                            EmitRegReg(0x89, Rcx, Rax);
                            Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
                            EmitJccLocal(0x5, writeMissLabel);
                            EmitMovRegFromMemDisp(Rcx, Rax, 8);
                            EmitMovRegImm64(Rdx, WriteStreamMagic);
                            EmitRegReg(0x39, Rcx, Rdx);
                            EmitJccLocal(0x5, writeMissLabel); // header8 != write-stream magic
                            if (instruction.MethodName == "write")
                            {
                                EmitWriteStreamWrite(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "end")
                            {
                                EmitWriteStreamEnd(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            MarkLocalLabel(writeMissLabel);
                        }
                        // NetServer receivers (layered SDK): listen/close/address
                        // reuse the http server emitters (same prop conventions).
                        {
                            string missLabel = NewLocalLabel("method-netserver-miss");
                            LoadIntOperand(objOperand, Rax, OperationName(instruction));
                            EmitJumpIfNotHeapShaped(missLabel);
                            EmitRegReg(0x89, Rcx, Rax);
                            Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
                            EmitJccLocal(0x5, missLabel);
                            EmitMovRegFromMemDisp(Rcx, Rax, 8);
                            EmitMovRegImm64(Rdx, NetServerMagic);
                            EmitRegReg(0x39, Rcx, Rdx);
                            EmitJccLocal(0x5, missLabel); // header8 != net-server magic
                            if (instruction.MethodName == "listen")
                            {
                                EmitHttpListen(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "close")
                            {
                                EmitHttpClose(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "address")
                            {
                                EmitHttpAddress(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            MarkLocalLabel(missLabel);
                        }
                        // TlsServer receivers (TR-057): listen/close/address
                        // reuse the http server emitters (same prop conventions);
                        // accepted sockets take the Schannel path in SocketStep.
                        if (!linuxMode && moduleUsesTls)
                        {
                            string missLabel = NewLocalLabel("method-tlsserver-miss");
                            LoadIntOperand(objOperand, Rax, OperationName(instruction));
                            EmitJumpIfNotHeapShaped(missLabel);
                            EmitRegReg(0x89, Rcx, Rax);
                            Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
                            EmitJccLocal(0x5, missLabel);
                            EmitMovRegFromMemDisp(Rcx, Rax, 8);
                            EmitMovRegImm64(Rdx, TlsServerMagic);
                            EmitRegReg(0x39, Rcx, Rdx);
                            EmitJccLocal(0x5, missLabel); // header8 != tls-server magic
                            if (instruction.MethodName == "listen")
                            {
                                EmitHttpListen(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "close")
                            {
                                EmitHttpClose(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "address")
                            {
                                EmitHttpAddress(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            MarkLocalLabel(missLabel);
                        }
                        // NetSocket receivers (layered SDK): write/end/on.
                        {
                            string missLabel = NewLocalLabel("method-netsocket-miss");
                            LoadIntOperand(objOperand, Rax, OperationName(instruction));
                            EmitJumpIfNotHeapShaped(missLabel);
                            EmitRegReg(0x89, Rcx, Rax);
                            Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
                            EmitJccLocal(0x5, missLabel);
                            EmitMovRegFromMemDisp(Rcx, Rax, 8);
                            EmitMovRegImm64(Rdx, NetSocketMagic);
                            EmitRegReg(0x39, Rcx, Rdx);
                            EmitJccLocal(0x5, missLabel); // header8 != net-socket magic
                            if (instruction.MethodName == "write")
                            {
                                EmitNetSocketWrite(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "end")
                            {
                                EmitNetSocketEnd(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "on")
                            {
                                EmitNetSocketOn(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            MarkLocalLabel(missLabel);
                        }
                        // TlsSocket receivers: write/end/on over the WinHTTP
                        // transport (same surface as net sockets). Emitted
                        // only for tls-using Windows builds (see Net.cs pump gate).
                        if (!linuxMode && moduleUsesTls) {
                            string missLabel = NewLocalLabel("method-tlssocket-miss");
                            LoadIntOperand(objOperand, Rax, OperationName(instruction));
                            EmitJumpIfNotHeapShaped(missLabel);
                            EmitRegReg(0x89, Rcx, Rax);
                            Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
                            EmitJccLocal(0x5, missLabel);
                            EmitMovRegFromMemDisp(Rcx, Rax, 8);
                            EmitMovRegImm64(Rdx, TlsSocketMagic);
                            EmitRegReg(0x39, Rcx, Rdx);
                            EmitJccLocal(0x5, missLabel); // header8 != tls-socket magic
                            if (instruction.MethodName == "write")
                            {
                                EmitTlsSocketWrite(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "end")
                            {
                                EmitTlsSocketEnd(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "on")
                            {
                                EmitTlsSocketOn(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            MarkLocalLabel(missLabel);
                        }
                        MarkLocalLabel(fbTrapLabel);
                    }
                    Emit(0x0F, 0x0B);                      // ud2: calling an undefined method
                    MarkLocalLabel(readyLabel);
                    EmitMovMemFromReg(ArrTmpSlot, Rax);    // park code pointer across argument loads
                }
            }

            // Emit one argument-load + call tail. $this-first callees receive
            // `this` as overall argument 0 (offset 1); plain functions and
            // arrows called as methods receive explicit arguments from
            // offset 0 (residual cleanup). Direct callees are known
            // $this-first methods/statics (offset 1); indirect callees are
            // discriminated by code-pointer identity against the module's
            // $this-first functions.
            void EmitMethodCallTail(int overallOffset, IReadOnlyList<NumType>? classes, bool dual, bool returnsFloat)
            {
                if (overallOffset == 1)
                    LoadIntOperand(objOperand, Rcx, OperationName(instruction)); // this = overall argument 0
                var plans = classes is null
                    ? PlanArguments(instruction, overallOffset, overallOffset)
                    : PlanArgumentsWithClasses(instruction, overallOffset, overallOffset, classes);
                if (dual)
                    LoadRegisterArgumentsDual(instruction, plans, overallOffset);
                else
                    LoadRegisterArguments(instruction, plans, overallOffset);
                int declaredOverall = classes is null ? 8 : overallOffset + classes.Count;
                var (mzfFirst, mzfCount) = StackZeroFill(overallOffset + plans.Count, declaredOverall);
                int subAmount = CallFrameSubAmount(plans, mzfCount);
                EmitStackArguments(instruction, plans, subAmount);
                EmitZeroStackArguments(subAmount, mzfFirst, mzfCount);

                // Method activations receive the caller's environment in r10 (TR-036);
                // closure env was already loaded by the dynamic find above (the
                // layout-field unwrap sets r10 itself now, so no reload here).
                if (directName is not null && _slotOffsets.TryGetValue("$envSelf", out int methodEnvOff))
                    EmitMovRegFromMem(R10, methodEnvOff);
                if (directName is null) EmitMovRegFromMem(Rax, ArrTmpSlot);

                EmitSubRsp(subAmount); // shadow space + stack arguments (TR-020)
                if (directName is not null)
                {
                    Emit(0xE8);
                    _callFixups.Add((_code.Count, directName));
                    EmitInt32(0);
                }
                else
                {
                    Emit(0xFF, 0xD0); // call rax (function-valued field, TR-018)
                }
                EmitAddRsp(subAmount);

                if (instruction.Result is not null)
                {
                    int resultOffset = SlotOffset(instruction.Result);
                    if (returnsFloat) EmitMovsdMemFromXmm(resultOffset, 0);
                    else EmitMovMemFromReg(resultOffset, Rax);
                }
            }

            if (directName is not null)
            {
                var directSig = signatureByFunction[directName];
                NumType[] directClasses = directSig.ExpectsThisParam ? directSig.Classes.Skip(1).ToArray() : directSig.Classes;
                EmitMethodCallTail(1, directClasses, dual: false, directSig.ReturnsFloat);
            }
            else
            {
                // Identity dispatch by signature group (P1.2); unknown
                // callees fall back to the previous offset-1 dual-load tail.
                var groups = IndirectCallGroups(methodContext: true);
                var groupLabels = groups.Select(_ => NewLocalLabel("method-sig")).ToList();
                for (int gi = 0; gi < groups.Count; gi++)
                    EmitJumpIfCallableInGroup(groups[gi].Names, groupLabels[gi]);
                EmitMethodCallTail(1, null, dual: true, returnsFloat: false);
                EmitJmp(callDoneLabel);
                for (int gi = 0; gi < groups.Count; gi++)
                {
                    MarkLocalLabel(groupLabels[gi]);
                    var group = groups[gi];
                    EmitMethodCallTail(group.ExpectsThis ? 1 : 0, group.Classes, dual: false, group.ReturnsFloat);
                    EmitJmp(callDoneLabel);
                }
            }
            MarkLocalLabel(callDoneLabel);
        }
    }
}
