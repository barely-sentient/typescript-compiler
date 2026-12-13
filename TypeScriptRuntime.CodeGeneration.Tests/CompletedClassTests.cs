using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>Completed class semantics (TR-040): inheritance with super,
/// accessors, statics and #private members, executed in-process.</summary>
public class CompletedClassTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new IrLoweringPipeline().Lower(AstParser.Parse(source)));

    [Fact]
    [SpecificationTest("TR-040-A")]
    public void SubclassSuperCallInitializesInheritedFields()
    {
        var image = Compile("""
            function run() {
                class A { constructor(v) { this.x = v; } }
                class B extends A {
                    constructor() { super(41); this.y = 2; }
                    m() { return super.m() + 1; }
                }
                A.prototype.m = function () { return 5; };
                const b = new B();
                return b.x * 100 + b.y * 10 + b.m() + (b instanceof A ? 1000 : 0);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // x=41 (via super), y=2, super.m()=5 -> 6, instanceof A true
        Assert.Equal(4126 + 1000, result);
    }

    [Fact]
    [SpecificationTest("TR-040-A")]
    public void SuperAccessorsRunWithCurrentThis()
    {
        var image = Compile("""
            function run() {
                class A {
                    get v() { return this.x; }
                    set v(val) { this.x = val; }
                }
                class B extends A {
                    constructor() { super(); this.x = 0; }
                    get w() { return super.v; }
                    get wc() { return super["v"]; }
                    setViaSuper(val) { super.v = val; }
                }
                const b = new B();
                const named = b.w;
                const computed = b.wc;
                b.setViaSuper(33);
                const afterSuper = b.x;
                const viaGetter = b.w;
                b.x = 7;
                b.v = 5;
                const afterPlain = b.x;
                // named/computed read the pre-set own x (0); the super setter
                // writes the instance (33); the plain setter overwrites the
                // direct field (5): 0*10000 + 0*1000 + 33*100 + 33*10 + 5
                return named * 10000 + computed * 1000 + afterSuper * 100 + viaGetter * 10 + afterPlain;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(3635, result);
    }

    [Fact]
    [SpecificationTest("TR-040-A")]
    public void ReturnedClassMethodsCaptureDefiningEnvironment()
    {
        var image = Compile("""
            function outer() {
                let base = 100;
                class C { get() { return base; } }
                return C;
            }
            function run() {
                const C = outer();
                const c = new C();
                return c.get();
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(100, result);
    }

    [Fact]
    [SpecificationTest("TR-040-A")]
    public void InheritedMethodsAndFieldInitializersWork()
    {
        var image = Compile("""
            function run() {
                class A { hello() { return 7; } }
                class B extends A { a = 3; b = this.a + 1; }
                const b = new B();
                return b.hello() * 100 + b.a * 10 + b.b;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(734, result);
    }

    [Fact]
    [SpecificationTest("TR-040-B")]
    public void GetterSetterPropertiesInterceptReadsAndWrites()
    {
        var image = Compile("""
            function run() {
                class C {
                    constructor() { this._v = 3; }
                    get v() { return this._v; }
                    set v(x) { this._v = x * 2; }
                }
                const c = new C();
                const before = c.v;
                c.v = 10;
                return before * 100 + c.v;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(320, result);
    }

    [Fact]
    [SpecificationTest("TR-040-B")]
    public void StaticMethodsAndFieldsWork()
    {
        var image = Compile("""
            function run() {
                class C {
                    static count = 5;
                    static sm() { return 42; }
                }
                C.count = 9;
                return C.sm() * 100 + C.count;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(4209, result);
    }

    [Fact]
    [SpecificationTest("TR-040-D")]
    public void ComputedSettersInterceptWrites()
    {
        var image = Compile("""
            function run() {
                class A { set v(val) { this.x = val; } }
                class B extends A {
                    constructor() { super(); this.x = 0; }
                    setViaSuper(val) { super["v"] = val; }
                }
                const a = new A();
                const k = "v";
                a["v"] = 5;
                a[k] = 7;
                const b = new B();
                b.setViaSuper(33);
                // plain computed setter: 7 (var key overwrites literal key);
                // super computed setter writes the instance: 33
                return a.x * 100 + b.x;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(733, result);
    }

    [Fact]
    [SpecificationTest("TR-040-B")]
    public void StaticBlocksAndInitializersBindThisToClass()
    {
        var image = Compile("""
            function run() {
                class Outer {
                    constructor() { this.tag = 77; }
                    make() {
                        class C {
                            static y = 5;
                            static x = this.y;
                            static { this.z = 8; C.x = this.x * 10 + this.z + this.tag; }
                        }
                        return C.x * 100 + C.z;
                    }
                }
                const o = new Outer();
                // this.y in the initializer reads the static field (5);
                // the block's this is the class: this.x=5, this.z=8,
                // this.tag is undefined (0) -> C.x = 58; make() = 5808.
                // The enclosing instance this is restored afterwards.
                return o.make() + thisTag(o);
            }
            function thisTag(o) { return o.tag; }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(5808 + 77, result);
    }

    [Fact]
    [SpecificationTest("TR-040-C")]
    public void PrivateFieldReadableInsideClass()
    {
        var image = Compile("""
            function run() {
                class C {
                    #p = 9;
                    #secret() { return 11; }
                    getP() { return this.#p; }
                    reveal() { return this.#secret(); }
                }
                const c = new C();
                return c.getP() * 100 + c.reveal();
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(911, result);
    }

    [Fact]
    [SpecificationTest("TR-040-C")]
    public void PrivateAccessOutsideClassIsRejected()
    {
        string source = """
            function run() {
                class C { #p = 9; getP() { return this.#p; } }
                const c = new C();
                return c.#p;
            }
            """;

        var ex = Assert.ThrowsAny<Exception>(() => Compile(source));
        Assert.Contains("Private member", ex.Message);
    }
}
