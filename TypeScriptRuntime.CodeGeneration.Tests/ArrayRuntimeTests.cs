using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>Array library, dynamic length and iteration (TR-039), executed
/// through the in-process native harness with weighted-sum results.</summary>
public class ArrayRuntimeTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new IrLoweringPipeline().Lower(AstParser.Parse(source)));

    [Fact]
    [SpecificationTest("TR-039-A")]
    public void PushPopMaintainLengthAndContents()
    {
        var image = Compile("""
            function run() {
                const a = [1, 2];
                a.push(3);
                const pushed = a.push(4, 5);
                const p1 = a.pop();
                return pushed * 100000 + p1 * 10000 + a.length * 1000
                     + a[0] * 100 + a[2] * 10 + a[3];
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // pushed=5, p1=5, length=4, a[0]=1, a[2]=3, a[3]=4
        Assert.Equal(554134, result);
    }

    [Fact]
    [SpecificationTest("TR-039-A")]
    public void PushBeyondCapacityGrowsArray()
    {
        var image = Compile("""
            function run() {
                const a = [7];
                let i = 0;
                while (i < 200) { a.push(i); i += 1; }
                let s = 0;
                for (const x of a) { s += x; }
                return a.length * 1000000 + s;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // length 201; contents 7 followed by 0..199 (sum 19900) => 201*10^6 + 19907
        Assert.Equal(201019907, result);
    }

    [Fact]
    [SpecificationTest("TR-039-A")]
    public void AliasedArrayGrowthPreservesIdentity()
    {
        var image = Compile("""
            function run() {
                const a = [1];
                const b = a;
                let i = 0;
                while (i < 200) { b.push(i); i += 1; }
                return a.length * 100000 + a[200] * 1000 + a[1];
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // growth commits in place: alias a sees all 200 pushes (a[200]=199, a[1]=0)
        Assert.Equal(20299000, result);
    }

    [Fact]
    [SpecificationTest("TR-039-B")]
    public void MapFilterReduceProduceExpectedValues()
    {
        var image = Compile("""
            function run() {
                const a = [1, 2, 3, 4];
                const mapped = a.map(x => x * 10);
                const evens = a.filter(x => x % 2 === 0);
                const sumInit = a.reduce((acc, x) => acc + x, 0);
                const sumBare = a.reduce((acc, x) => acc + x);
                return mapped[2] * 1000000 + evens.length * 100000
                     + evens[1] * 10000 + sumInit * 100 + sumBare;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // mapped[2]=30, evens=[2,4] len 2, sum=10 both ways
        Assert.Equal(30241010, result);
    }

    [Fact]
    [SpecificationTest("TR-039-D")]
    public void ShiftUnshiftAndPredicateAndSearchMethodsWork()
    {
        var image = Compile("""
            function run() {
                const a = [5, 6, 7];
                let s = 0;
                a.forEach(x => { s += x; });
                const shifted = a.shift();
                a.unshift(9);
                const found = a.find(x => x > 6);
                const some = a.some(x => x === 9);
                const every = a.every(x => x > 4);
                const inc = a.includes(7) ? 100 : 0;
                const idx = a.indexOf(6);
                return s * 1000000 + shifted * 100000 + found * 10000
                     + (some ? 1000 : 0) + (every ? 100 : 0) + inc + idx;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // s=18, shifted=5, a=[9,6,7], found=9 (first > 6), some/every true, inc=100, idx(6)=1
        Assert.Equal(18591201, result);
    }

    [Fact]
    [SpecificationTest("TR-039-C")]
    public void ForOfIteratesArraysAndStringCharactersInOrder()
    {
        var image = Compile("""
            function run() {
                const a = [3, 1, 4];
                let s = 0;
                let last = 0;
                for (const x of a) { s += x; last = x; }
                let codes = 0;
                let bCount = 0;
                for (const ch of "abca") {
                    codes += ch.charCodeAt(0);
                    if (ch === "b") { bCount += 1; }
                }
                return s * 100000 + last * 10000 + codes + bCount * 1000000;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // array sum 8, last 4; "abca" codes 97+98+99+97=391, one 'b'
        Assert.Equal(1840391, result);
    }

    [Fact]
    [SpecificationTest("TR-039-E")]
    public void UnannotatedArrayParameterSupportsReadsLengthPushAndStores()
    {
        var image = Compile("""
            function probe(a) {
                const before = a[1] * 100 + a.length;
                a.push(40);
                a[0] = 9;
                return before * 1000 + a[3] * 10 + a[0];
            }
            function run() { return probe([10, 20, 30]); }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // before = 20*100+3 = 2003; then 2003*1000 + 40*10 + 9
        Assert.Equal(2003409, result);
    }

    [Fact]
    [SpecificationTest("TR-039-D")]
    public void SpreadCallsExpandArrayAndStringArguments()
    {
        var image = Compile("""
            function sum5(a, b, c, d, e) { return a * 10000 + b * 1000 + c * 100 + d * 10 + e; }
            function total(a, b, c, d, e, g) { return a + b + c + d + e + g; }
            function lens(a, b, c) { return a.length * 100 + b.length * 10 + c.length; }
            function make() { let k = 5; return function(a, b) { return a + b + k; }; }
            function run() {
                const a = [2, 3];
                const f = make();
                const m = [1, 2];
                m.push(...[3, 4], 5);
                return sum5(1, ...a, 4, 5) * 100000000
                     + total(...[1, 2, 3, 4, 5, 6]) * 1000000
                     + lens(... "xyz") * 10000
                     + f(...[10, 20]) * 100
                     + m.length * 10 + m[4];
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // 12345 * 10^8 + 21 * 10^6 + 111 * 10^4 + 35 * 100 + 5 * 10 + 5
        Assert.Equal(1234500000000L + 21000000L + 1110000L + 3500L + 55L, result);
    }

    [Fact]
    [SpecificationTest("TR-039-G")]
    public void JoinSliceConcatFillReverseWork()
    {
        var image = Compile("""
            function run() {
                let a = [1, 2, 3, 4, 5];
                const sliced = a.slice(1, 4);
                const tail = a.slice(-2);
                const joined = a.join("-");
                const cat = a.concat([6], 7);
                const filled = [0, 0, 0, 0];
                filled.fill(9, 1, 3);
                const rev = [1, 2, 3].reverse();
                return (joined === "1-2-3-4-5" ? 100000000 : 0)
                     + sliced.length * 1000000 + sliced[0] * 100000
                     + tail.length * 10000 + tail[1] * 1000
                     + cat.length * 100 + cat[6]
                     + filled[1] * 10 + rev[0];
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // joined ok; sliced=[2,3,4] len3 [0]=2; tail=[4,5] len2 [1]=5;
        // cat len7 [6]=7; filled[1]=9; rev[0]=3
        Assert.Equal(100000000L + 3000000L + 200000L + 20000L + 5000L + 700L + 7L + 90L + 3L, result);
    }

    [Fact]
    [SpecificationTest("TR-039-D")]
    public void ArraySpreadCopiesElementsInOrder()
    {
        var image = Compile("""
            function run() {
                const a = [1, 2];
                const b = [...a, 3];
                const c = [0, ...b, 9];
                return b.length * 100000 + b[2] * 10000
                     + c.length * 1000 + c[1] * 100 + c[3] * 10 + c[4];
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // b=[1,2,3] len 3; c=[0,1,2,3,9] len 5
        Assert.Equal(335139, result);
    }

    [Fact]
    [SpecificationTest("TR-039-D")]
    public void SpreadIntoFloatParametersPassesFloatElements()
    {
        var image = Compile("""
            function add(a: number, b: number) { return a + b; }
            function run() {
                const arr = [1.5, 2.5];
                const r = add(...arr);
                return r === 4 ? 1 : 0;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(1, result);
    }

    [Fact]
    [SpecificationTest("TR-039-A")]
    public void OutOfRangeReadsYieldUndefinedInsteadOfTrapping()
    {
        var image = Compile("""
            function run() {
                const a = [10, 20, 30];
                let i = 10;
                return (a[10] ? 1000 : 0) + (a[-1] ? 100 : 0) + (a[i] ? 10 : 0)
                     + a[1] + ("abc"[99] ? 10000 : 0) + a[2];
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // all out-of-range reads are falsy (undefined); a[1]=20, a[2]=30
        Assert.Equal(50, result);
    }
}
