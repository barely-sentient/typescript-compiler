using System.Diagnostics;
using Specman.Testing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>
/// Stdlib embedding and bare-specifier resolution (TR-059, ADR-0002):
/// stdlib TypeScript sources live as files under the repo-root
/// <c>stdlib/</c> directory and reach the linker as embedded assembly
/// resources (no C# string literals); bare specifiers additionally
/// resolve through <c>node_modules</c> walk-up below stdlib precedence.
/// </summary>
[Collection("HttpServerSerial")]
public class StdlibResolutionTests
{
    private static readonly string ExePath =
        Path.Combine(Path.GetTempPath(), "tsrt-http-server.exe");

    [Fact]
    [SpecificationTest("TR-059-A")]
    public void StdlibSourcesAreEmbeddedResourcesNotStringLiterals()
    {
        var assembly = typeof(CompilerDriver).Assembly;
        // The library ships inside the assembly under stable logical names.
        Assert.Contains("stdlib/http.ts", assembly.GetManifestResourceNames());
        // The old string-literal holder is gone; the resource reader remains.
        Assert.Null(assembly.GetType("TypeScriptRuntime.CodeGeneration.SdkSources"));
        Assert.NotNull(assembly.GetType("TypeScriptRuntime.CodeGeneration.StdlibSources"));
    }

    [Fact]
    [SpecificationTest("TR-059-B")]
    public void NodeModulesWalkUpExecutesFixturePackages()
    {
        string root = Path.Combine(Path.GetTempPath(), $"tsrt-nm-{Guid.NewGuid():N}");
        try
        {
            // node_modules/shout — plain package directory with index.ts.
            WriteFixture(root, "node_modules/shout/index.ts",
                "export function shout(s) { return s + '!'; }\n");
            // node_modules/@acme/epoch — scoped package, package.json main.
            WriteFixture(root, "node_modules/@acme/epoch/package.json",
                "{ \"main\": \"lib/epoch.ts\" }\n");
            WriteFixture(root, "node_modules/@acme/epoch/lib/epoch.ts",
                "export function epoch() { return 42; }\n");
            // node_modules/single.ts — bare file package (specifier + ".ts").
            WriteFixture(root, "node_modules/single.ts",
                "export const v = 7;\n");
            // A decoy http package: stdlib must win over node_modules/http.
            WriteFixture(root, "node_modules/http/index.ts",
                "export function get() { return 'decoy'; }\n");

            string outFile = Path.Combine(root, "out.txt").Replace('\\', '/');
            // Entry sits two levels below the node_modules root to prove walk-up.
            string entry = Path.Combine(root, "src", "deep", "main.ts");
            Directory.CreateDirectory(Path.GetDirectoryName(entry)!);
            File.WriteAllText(entry, """
                import { shout } from 'shout';
                import { epoch } from '@acme/epoch';
                import { v } from 'single';
                import * as fs from 'fs';
                fs.writeFileSync('OUTFILE', shout('hi') + '|' + epoch() + '|' + v);
                """.Replace("OUTFILE", outFile));

            // Shared fixed exe path (serialized collection): one stable
            // Windows Firewall identity for every PE test in this suite.
            string exe = ExePath;
            File.WriteAllBytes(exe, new CompilerDriver().EmitExecutable(
                new CompilerDriver().CompileModule(entry), "windows"));
            using var process = Process.Start(new ProcessStartInfo(exe)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
            });
            Assert.NotNull(process);
            Assert.True(process.WaitForExit(15000), "fixture program did not exit");
            Assert.Equal(0, process.ExitCode);
            Assert.Equal("hi!|42|7", File.ReadAllText(outFile));
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    [SpecificationTest("TR-059-B")]
    public void StdlibSpecifierWinsOverNodeModulesPackage()
    {
        string root = Path.Combine(Path.GetTempPath(), $"tsrt-nm-{Guid.NewGuid():N}");
        try
        {
            WriteFixture(root, "node_modules/http/index.ts",
                "export function decoyGet() { return 'decoy'; }\n");
            string entry = Path.Combine(root, "main.ts");
            File.WriteAllText(entry,
                "import * as http from 'http';\nconst g = http.get;\n");

            var module = new CompilerDriver().CompileModule(entry);
            var names = module.Functions.Select(f => f.Name).ToHashSet();
            // The stdlib module (m1$) provides get; the decoy package's
            // export was never linked.
            Assert.Contains("m1$get", names);
            Assert.DoesNotContain(names, n => n.Contains("decoyGet"));
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    [SpecificationTest("TR-059-B")]
    public void UnresolvablePackageDirectoryFailsWithClearDiagnostic()
    {
        string root = Path.Combine(Path.GetTempPath(), $"tsrt-nm-{Guid.NewGuid():N}");
        try
        {
            // Package directory exists but has no entry point at all.
            Directory.CreateDirectory(Path.Combine(root, "node_modules", "broken-pkg"));
            string entry = Path.Combine(root, "main.ts");
            File.WriteAllText(entry, "import { x } from 'broken-pkg';\n");

            var ex = Assert.Throws<InvalidOperationException>(
                () => new CompilerDriver().CompileModule(entry));
            Assert.Contains("broken-pkg", ex.Message);
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    private static void WriteFixture(string root, string relativePath, string content)
    {
        string path = Path.Combine(root, relativePath.Replace('/', Path.DirectorySeparatorChar));
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content);
    }
}
