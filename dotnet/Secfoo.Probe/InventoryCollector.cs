using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Text.Json;

namespace Secfoo.Probe;

/// <summary>
/// Maps loaded assemblies (AppDomain.GetAssemblies + AssemblyLoad) and *.deps.json
/// to NuGet package IDs and versions (#68).
/// </summary>
internal sealed class InventoryCollector
{
    public sealed record PackageInfo(string Package, string Version, string Path);

    private readonly ConcurrentDictionary<string, PackageInfo> _depsAssemblyMap =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _seenPackages =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentQueue<PackageInfo> _pendingLoads = new();

    public void Initialize()
    {
        LoadDepsJson(AppContext.BaseDirectory);
        AppDomain.CurrentDomain.AssemblyLoad += (_, args) =>
        {
            try
            {
                RecordAssembly(args.LoadedAssembly);
            }
            catch
            {
                // Fail-open
            }
        };
        foreach (Assembly asm in AppDomain.CurrentDomain.GetAssemblies())
        {
            try
            {
                RecordAssembly(asm);
            }
            catch
            {
                // Fail-open
            }
        }
    }

    public List<PackageInfo> DrainPending()
    {
        var outList = new List<PackageInfo>();
        while (_pendingLoads.TryDequeue(out var pkg))
        {
            outList.Add(pkg);
        }
        return outList;
    }

    internal void LoadDepsJson(string baseDir)
    {
        if (string.IsNullOrEmpty(baseDir) || !Directory.Exists(baseDir))
        {
            return;
        }
        foreach (string depsFile in Directory.EnumerateFiles(baseDir, "*.deps.json", SearchOption.TopDirectoryOnly))
        {
            try
            {
                ParseDepsJson(File.ReadAllText(depsFile), baseDir);
            }
            catch
            {
                // Fail-open
            }
        }
    }

    internal void ParseDepsJson(string json, string baseDir)
    {
        using JsonDocument doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("targets", out JsonElement targets) ||
            targets.ValueKind != JsonValueKind.Object)
        {
            return;
        }

        foreach (JsonProperty targetProp in targets.EnumerateObject())
        {
            if (targetProp.Value.ValueKind != JsonValueKind.Object)
            {
                continue;
            }
            foreach (JsonProperty libProp in targetProp.Value.EnumerateObject())
            {
                // Key shape: "Newtonsoft.Json/13.0.3"
                int slash = libProp.Name.IndexOf('/');
                if (slash <= 0 || slash >= libProp.Name.Length - 1)
                {
                    continue;
                }
                string pkgName = libProp.Name[..slash];
                string pkgVer = libProp.Name[(slash + 1)..];
                if (libProp.Value.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }
                if (libProp.Value.TryGetProperty("runtime", out JsonElement runtimeObj) &&
                    runtimeObj.ValueKind == JsonValueKind.Object)
                {
                    foreach (JsonProperty dllProp in runtimeObj.EnumerateObject())
                    {
                        string asmName = Path.GetFileNameWithoutExtension(dllProp.Name);
                        if (!string.IsNullOrEmpty(asmName))
                        {
                            _depsAssemblyMap[asmName] = new PackageInfo(
                                pkgName,
                                pkgVer,
                                Path.Combine(baseDir, Path.GetFileName(dllProp.Name)));
                        }
                    }
                }
            }
        }
    }

    private void RecordAssembly(Assembly asm)
    {
        if (asm.IsDynamic)
        {
            return;
        }
        AssemblyName name = asm.GetName();
        string? simpleName = name.Name;
        if (string.IsNullOrEmpty(simpleName) || simpleName.StartsWith("Secfoo.Probe", StringComparison.Ordinal))
        {
            return;
        }

        if (_depsAssemblyMap.TryGetValue(simpleName, out var info))
        {
            EnqueueUnique(info);
            return;
        }

        // Skip framework assemblies not listed in *.deps.json unless they carry a NuGet-like version
        if (simpleName.StartsWith("System.", StringComparison.Ordinal) ||
            simpleName.StartsWith("Microsoft.Win32", StringComparison.Ordinal) ||
            string.Equals(simpleName, "mscorlib", StringComparison.Ordinal) ||
            string.Equals(simpleName, "netstandard", StringComparison.Ordinal))
        {
            return;
        }

        string ver = name.Version?.ToString() ?? "0.0.0";
        string loc = "";
        try
        {
            loc = asm.Location;
        }
        catch
        {
            loc = simpleName;
        }
        if (string.IsNullOrEmpty(loc))
        {
            loc = simpleName;
        }
        EnqueueUnique(new PackageInfo(simpleName, ver, loc));
    }

    private void EnqueueUnique(PackageInfo info)
    {
        string key = $"{info.Package}@{info.Version}";
        if (_seenPackages.TryAdd(key, 1))
        {
            _pendingLoads.Enqueue(info);
        }
    }
}
