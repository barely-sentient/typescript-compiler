using Specman.Testing;
using TypeScriptRuntime.CodeGeneration;
using TypeScriptRuntime.IntermediateRepresentation;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>crypto module (TR-061): pure-TypeScript hashes/HMAC/PBKDF2
/// over Buffer plus the BCryptGenRandom/getrandom primitive behind
/// crypto-primitives. Programs execute via $main with results written
/// to files (linked-module direct entry is not a supported harness
/// shape — see FsMinimisationTests). Digest expectations are published
/// known-answer vectors, cross-checked against .NET/Python.</summary>
public class CryptoTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new CompilerDriver().CompileModuleFromText(source));

    private static string TempDir(string label) =>
        Path.Combine(Path.GetTempPath(), $"tsrt-{label}-{Guid.NewGuid():N}").Replace('\\', '/');

    private static string RunMain(string label, string programBody)
    {
        string dir = TempDir(label);
        Directory.CreateDirectory(dir);
        try
        {
            string outFile = dir + "/out.txt";
            var image = Compile(
                "import * as crypto from 'crypto';\n" +
                "import * as fs from 'fs';\n" +
                programBody.Replace("OUTFILE", outFile));
            NativeExecution.Execute<Int64Func, long>(image, "$main", f => f());
            return File.ReadAllText(outFile);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    [SpecificationTest("TR-061-A")]
    public void RandomBytesLengthAndDistinctness()
    {
        string text = RunMain("rand",
            "const a = crypto.randomBytes(16);\n" +
            "const b = crypto.randomBytes(16);\n" +
            "const z = crypto.randomBytes(0);\n" +
            "fs.writeFileSync('OUTFILE', a.length + '|' + b.length + '|' + z.length + '|' + (a.toString('hex') === b.toString('hex') ? 'same' : 'diff'));\n");
        Assert.Equal("16|16|0|diff", text);
    }

    [Fact]
    [SpecificationTest("TR-061-A")]
    public void LinuxRandomBytesEmitsGetrandomThunk()
    {
        var module = new CompilerDriver().CompileModuleFromText(
            "import * as crypto from 'crypto';\n" +
            "const b = crypto.randomBytes(16);\n");
        var image = new LinuxX64Backend().Compile(module);
        Assert.Contains("$thunk$BCryptGenRandom", image.FunctionOffsets.Keys);
        int offset = image.FunctionOffsets["$thunk$BCryptGenRandom"];
        ReadOnlySpan<byte> thunk = image.Bytes.AsSpan(offset, 256);
        // getrandom syscall number 318 = mov eax, 318 (B8 3E 01 00 00).
        Assert.True(thunk.IndexOf(new byte[] { 0xB8, 0x3E, 0x01, 0x00, 0x00 }) >= 0,
            "getrandom nr");
    }

    [Fact]
    [SpecificationTest("TR-061-B")]
    public void HashDigestsMatchKnownAnswers()
    {
        string text = RunMain("hash",
            "function d(algo, s) { return crypto.createHash(algo).update(s).digest('hex'); }\n" +
            "fs.writeFileSync('OUTFILE',\n" +
            "  d('md5', 'abc') + '|' + d('md5', '') + '|' +\n" +
            "  d('sha1', 'abc') + '|' + d('sha1', '') + '|' +\n" +
            "  d('sha256', 'abc') + '|' + d('sha256', '') + '|' +\n" +
            "  d('sha224', 'abc') + '|' + d('sha512', 'abc') + '|' + d('sha384', 'abc'));\n");
        Assert.Equal(
            "900150983cd24fb0d6963f7d28e17f72|d41d8cd98f00b204e9800998ecf8427e|" +
            "a9993e364706816aba3e25717850c26c9cd0d89d|da39a3ee5e6b4b0d3255bfef95601890afd80709|" +
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad|" +
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855|" +
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7|" +
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f|" +
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
            text);
    }

    [Fact]
    [SpecificationTest("TR-061-C")]
    public void HmacAndPbkdf2MatchKnownAnswers()
    {
        string text = RunMain("hmac",
            "const h = crypto.createHmac('sha256', 'key').update('The quick brown fox jumps over the lazy dog').digest('hex');\n" +
            "const p1 = crypto.pbkdf2Sync('password', 'salt', 1, 32, 'sha256').toString('hex');\n" +
            // iter=2 (not the classic 4096 vector): generated-code SHA-256
            // byte loops make 4096 iterations ~24s; loop coverage identical.
            "const p2 = crypto.pbkdf2Sync('password', 'salt', 2, 32, 'sha256').toString('hex');\n" +
            "fs.writeFileSync('OUTFILE', h + '|' + p1 + '|' + p2);\n");
        Assert.Equal(
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8|" +
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b|" +
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
            text);
    }

    [Fact]
    [SpecificationTest("TR-061-D")]
    public void RandomUuidShapeAndTimingSafeEqual()
    {
        string text = RunMain("uuid",
            "const u = crypto.randomUUID();\n" +
            "const shape = u.length === 36 && u.charAt(8) === '-' && u.charAt(13) === '-' && u.charAt(18) === '-' && u.charAt(23) === '-' ? 1 : 0;\n" +
            "const ver = u.charAt(14) === '4' ? 1 : 0;\n" +
            "const va = u.charAt(19);\n" +
            "const variant = (va === '8' || va === '9' || va === 'a' || va === 'b') ? 1 : 0;\n" +
            "const eq = crypto.timingSafeEqual(Buffer.from('abc'), Buffer.from('abc')) ? 1 : 0;\n" +
            "const ne = crypto.timingSafeEqual(Buffer.from('abc'), Buffer.from('abd')) ? 1 : 0;\n" +
            "fs.writeFileSync('OUTFILE', '' + shape + ver + variant + eq + ne);\n");
        Assert.Equal("11110", text);
    }

    [Fact]
    [SpecificationTest("TR-061-E")]
    public void UnsupportedApiThrowsNamingIt()
    {
        string text = RunMain("unsup",
            "let msg = 'no-throw';\n" +
            "try { crypto.createCipheriv('aes-256-cbc', Buffer.alloc(32), Buffer.alloc(16)); }\n" +
            "catch (e) { msg = e.message; }\n" +
            "fs.writeFileSync('OUTFILE', msg);\n");
        Assert.Equal("crypto.createCipheriv is not supported in this runtime", text);
    }
}
