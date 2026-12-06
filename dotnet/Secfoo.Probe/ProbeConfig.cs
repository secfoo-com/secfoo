using System;
using System.Collections.Generic;
using System.IO;

namespace Secfoo.Probe;

internal sealed class ProbeConfig
{
    public const string ProbeVersion = "0.1.0";
    public const string SecfooProfilerClsid = "{9E6F3A50-4B1C-4D82-9F2A-7C3B1E4A7500}";
    public const double DefaultFlushSeconds = 10.0;
    public const double MinFlushSeconds = 0.05;
    public const double MaxFlushSeconds = 3600.0;
    public const double DefaultRecheckSeconds = 30.0;

    public bool Enabled { get; init; }
    public string? SensorAddr { get; init; }
    public string? EventsOut { get; init; }
    public string? WatchlistPath { get; init; }
    public double FlushSeconds { get; init; }
    public string? SensorKey { get; init; }
    public string? ApiKey { get; init; }
    public string? Project { get; init; }
    public string? App { get; init; }
    public string? Env { get; init; }
    public string AppRoot { get; init; } = Directory.GetCurrentDirectory();
    public double WatchlistRecheckSeconds { get; init; } = DefaultRecheckSeconds;
    public string? ConflictingApmProfiler { get; init; }

    public static ProbeConfig FromEnvironment()
    {
        return FromDictionary(GetEnvDict());
    }

    internal static ProbeConfig FromDictionary(IReadOnlyDictionary<string, string?> env)
    {
        bool enabled = TrimOrNull(Get(env, "SECFOO_SENSOR")) == "1";
        double flush = ParseFlush(Get(env, "SECFOO_FLUSH_INTERVAL"));
        double recheck = ParseRecheck(Get(env, "SECFOO_WATCHLIST_RECHECK_SECONDS"));
        string? apiKey = ResolveApiKey(env);
        string appRoot = TrimOrNull(Get(env, "SECFOO_APP_ROOT")) ?? Directory.GetCurrentDirectory();

        return new ProbeConfig
        {
            Enabled = enabled,
            SensorAddr = TrimOrNull(Get(env, "SECFOO_SENSOR_ADDR")),
            EventsOut = TrimOrNull(Get(env, "SECFOO_EVENTS_OUT")),
            WatchlistPath = TrimOrNull(Get(env, "SECFOO_WATCHLIST")),
            FlushSeconds = flush,
            SensorKey = TrimOrNull(Get(env, "SECFOO_SENSOR_KEY")),
            ApiKey = apiKey,
            Project = TrimOrNull(Get(env, "SECFOO_PROJECT")),
            App = TrimOrNull(Get(env, "SECFOO_APP")),
            Env = TrimOrNull(Get(env, "SECFOO_ENV")),
            AppRoot = appRoot,
            WatchlistRecheckSeconds = recheck,
            ConflictingApmProfiler = DetectExternalProfiler(env),
        };
    }

    public static double ClampFlush(double value)
    {
        if (double.IsNaN(value) || double.IsInfinity(value) || value <= 0.0)
        {
            return DefaultFlushSeconds;
        }
        return Math.Clamp(value, MinFlushSeconds, MaxFlushSeconds);
    }

    internal static string? DetectExternalProfiler(IReadOnlyDictionary<string, string?> env)
    {
        bool coreClrEnabled = TrimOrNull(Get(env, "CORECLR_ENABLE_PROFILING")) == "1";
        string? coreClrClsid = TrimOrNull(Get(env, "CORECLR_PROFILER"));
        if (coreClrEnabled && !string.IsNullOrEmpty(coreClrClsid) &&
            !string.Equals(coreClrClsid, SecfooProfilerClsid, StringComparison.OrdinalIgnoreCase))
        {
            return coreClrClsid;
        }

        bool corEnabled = TrimOrNull(Get(env, "COR_ENABLE_PROFILING")) == "1";
        string? corClsid = TrimOrNull(Get(env, "COR_PROFILER"));
        if (corEnabled && !string.IsNullOrEmpty(corClsid) &&
            !string.Equals(corClsid, SecfooProfilerClsid, StringComparison.OrdinalIgnoreCase))
        {
            return corClsid;
        }
        return null;
    }

    private static double ParseFlush(string? raw)
    {
        return double.TryParse(raw, System.Globalization.NumberStyles.Float,
            System.Globalization.CultureInfo.InvariantCulture, out double val)
            ? ClampFlush(val)
            : DefaultFlushSeconds;
    }

    private static double ParseRecheck(string? raw)
    {
        if (double.TryParse(raw, System.Globalization.NumberStyles.Float,
            System.Globalization.CultureInfo.InvariantCulture, out double val) &&
            double.IsFinite(val) && val > 0.0)
        {
            return Math.Max(val, 0.05);
        }
        return DefaultRecheckSeconds;
    }

    private static string? ResolveApiKey(IReadOnlyDictionary<string, string?> env)
    {
        string? file = TrimOrNull(Get(env, "SECFOO_API_KEY_FILE"));
        if (file != null && File.Exists(file))
        {
            try
            {
                string content = File.ReadAllText(file).Trim();
                if (!string.IsNullOrEmpty(content))
                {
                    return content;
                }
            }
            catch
            {
                // Fail-open
            }
        }
        return TrimOrNull(Get(env, "SECFOO_API_KEY"));
    }

    private static IReadOnlyDictionary<string, string?> GetEnvDict()
    {
        var dict = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            if (entry.Key is string key)
            {
                dict[key] = entry.Value as string;
            }
        }
        return dict;
    }

    private static string? Get(IReadOnlyDictionary<string, string?> env, string key)
        => env.TryGetValue(key, out string? val) ? val : null;

    private static string? TrimOrNull(string? val)
    {
        if (string.IsNullOrWhiteSpace(val))
        {
            return null;
        }
        return val.Trim();
    }
}
