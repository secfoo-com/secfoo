using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Secfoo.Probe;

internal sealed class WatchlistManager
{
    private static readonly Regex NuGetSymbolRegex = new(
        @"^[A-Za-z_][\w$]*(?:\.[A-Za-z_][\w$]*)*#[A-Za-z_][\w$]*$",
        RegexOptions.Compiled);

    public sealed record WatchedSymbol(string Symbol, IReadOnlyList<string> Fingerprints);

    private readonly string? _path;
    private readonly double _recheckSeconds;
    private readonly object _lock = new();
    private DateTime _lastChecked = DateTime.MinValue;
    private DateTime _lastMtime = DateTime.MinValue;
    private IReadOnlyDictionary<string, WatchedSymbol> _symbols =
        new Dictionary<string, WatchedSymbol>(StringComparer.Ordinal);

    public WatchlistManager(string? path, double recheckSeconds = 30.0)
    {
        _path = string.IsNullOrWhiteSpace(path) ? null : path.Trim();
        _recheckSeconds = Math.Max(recheckSeconds, 0.05);
    }

    public IReadOnlyDictionary<string, WatchedSymbol> Current => _symbols;

    public WatchedSymbol? Find(string symbol)
        => _symbols.TryGetValue(symbol, out var entry) ? entry : null;

    public bool ReloadIfNeeded(bool force = false)
    {
        if (_path == null)
        {
            return false;
        }
        lock (_lock)
        {
            DateTime now = DateTime.UtcNow;
            if (!force && (now - _lastChecked).TotalSeconds < _recheckSeconds)
            {
                return false;
            }
            _lastChecked = now;
            try
            {
                if (!File.Exists(_path))
                {
                    return false;
                }
                DateTime mtime = File.GetLastWriteTimeUtc(_path);
                if (!force && mtime == _lastMtime)
                {
                    return false;
                }
                string raw = File.ReadAllText(_path).TrimStart('\uFEFF');
                var next = ParseWatchlist(raw);
                _symbols = next;
                _lastMtime = mtime;
                return true;
            }
            catch
            {
                return false;
            }
        }
    }

    private static IReadOnlyDictionary<string, WatchedSymbol> ParseWatchlist(string json)
    {
        var grouped = new Dictionary<string, SortedSet<string>>(StringComparer.Ordinal);
        using JsonDocument doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("entries", out JsonElement entries) ||
            entries.ValueKind != JsonValueKind.Array)
        {
            return new Dictionary<string, WatchedSymbol>(StringComparer.Ordinal);
        }

        foreach (JsonElement entry in entries.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.Object)
            {
                continue;
            }
            string? eco = entry.TryGetProperty("ecosystem", out var ecoEl) && ecoEl.ValueKind == JsonValueKind.String
                ? ecoEl.GetString()
                : null;
            if (!string.IsNullOrEmpty(eco) && !string.Equals(eco, "NuGet", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            if (!entry.TryGetProperty("finding_fingerprint", out var fpEl) || fpEl.ValueKind != JsonValueKind.String)
            {
                continue;
            }
            string? fp = fpEl.GetString()?.Trim();
            if (string.IsNullOrEmpty(fp))
            {
                continue;
            }
            if (!entry.TryGetProperty("symbols", out var symsEl) || symsEl.ValueKind != JsonValueKind.Array)
            {
                continue;
            }
            foreach (JsonElement symEl in symsEl.EnumerateArray())
            {
                if (symEl.ValueKind != JsonValueKind.String)
                {
                    continue;
                }
                string? sym = symEl.GetString()?.Trim();
                if (string.IsNullOrEmpty(sym) || !NuGetSymbolRegex.IsMatch(sym))
                {
                    continue;
                }
                if (!grouped.TryGetValue(sym, out var fps))
                {
                    fps = new SortedSet<string>(StringComparer.Ordinal);
                    grouped[sym] = fps;
                }
                fps.Add(fp);
            }
        }

        var result = new Dictionary<string, WatchedSymbol>(grouped.Count, StringComparer.Ordinal);
        foreach (var kv in grouped)
        {
            result[kv.Key] = new WatchedSymbol(kv.Key, new List<string>(kv.Value));
        }
        return result;
    }
}
