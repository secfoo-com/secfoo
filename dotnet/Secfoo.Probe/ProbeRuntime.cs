using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Threading;

namespace Secfoo.Probe;

internal sealed class ProbeRuntime : IControlListener
{
    private const int MaxStackFrames = 10;
    private const int ShutdownWaitMs = 200;

    public static ProbeRuntime? Current { get; private set; }

    private readonly ProbeConfig _config;
    private readonly WatchlistManager _watchlist;
    private readonly InventoryCollector _inventory = new();
    private readonly RouteContext _routes = new();
    private readonly Transport _transport;

    private readonly string _sessionId = Guid.NewGuid().ToString();
    private readonly string _startedAt = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture);
    private readonly ConcurrentDictionary<HitKey, HitStats> _hits = new();
    private readonly ConcurrentDictionary<string, long> _routesSeen = new(StringComparer.Ordinal);
    private readonly List<InventoryCollector.PackageInfo> _recordedLoads = new();
    private readonly ManualResetEventSlim _stopEvent = new(false);
    private readonly object _flushLock = new();

    private volatile bool _active;
    private volatile bool _broken;
    private int _stopped;
    private double _flushSeconds;
    private int _sampleEvery = 1;
    private int _sampleSeq;
    private Thread? _flushThread;

    private readonly record struct HitKey(string Symbol, string Route, string Auth);

    private sealed class HitStats
    {
        public long Count;
        public string FirstSeen = "";
        public string LastSeen = "";
        public string? EntryFrame;
        public IReadOnlyList<string> StackSample = Array.Empty<string>();
        public volatile bool Dirty;
    }

    public ProbeRuntime(ProbeConfig config, Transport transport)
    {
        _config = config;
        _transport = transport;
        _watchlist = new WatchlistManager(config.WatchlistPath, config.WatchlistRecheckSeconds);
        _flushSeconds = config.FlushSeconds;
    }

    public void Start()
    {
        try
        {
            Current = this;
            _watchlist.ReloadIfNeeded(force: true);
            _inventory.Initialize();
            _routes.Start();
            _active = true;

            _flushThread = new Thread(RunFlushLoop)
            {
                IsBackground = true,
                Name = "secfoo-probe-flush",
            };
            _flushThread.Start();
            AppDomain.CurrentDomain.ProcessExit += (_, _) => Stop();
        }
        catch (Exception ex)
        {
            Disable(ex);
        }
    }

    public void Stop()
    {
        if (Interlocked.Exchange(ref _stopped, 1) != 0)
        {
            return;
        }
        bool wasActive = _active;
        _active = false;
        _stopEvent.Set();
        _flushThread?.Join(ShutdownWaitMs);
        _routes.Stop();

        try
        {
            if (wasActive && !_broken)
            {
                lock (_flushLock)
                {
                    FlushNow(ended: true);
                }
            }
        }
        catch
        {
            // Fail-open on shutdown
        }
        finally
        {
            _transport.Dispose();
            if (ReferenceEquals(Current, this))
            {
                Current = null;
            }
        }
    }

    public void RecordHit(string symbol)
    {
        if (!_active || _broken)
        {
            return;
        }
        try
        {
            if (_watchlist.Find(symbol) == null)
            {
                return;
            }
            int factor = Volatile.Read(ref _sampleEvery);
            if (factor > 1 && (Interlocked.Increment(ref _sampleSeq) % factor) != 0)
            {
                return;
            }

            RouteContext.Snapshot snap = RouteContext.CurrentSnapshot();
            var key = new HitKey(symbol, snap.Route, snap.Auth);
            if (_hits.TryGetValue(key, out var existing))
            {
                Interlocked.Increment(ref existing.Count);
                existing.Dirty = true;
                return;
            }
            if (_hits.Count >= 8192)
            {
                return;
            }

            IReadOnlyList<string> frames = CaptureStackSample();
            string now = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture);
            var created = new HitStats
            {
                Count = 0,
                FirstSeen = now,
                LastSeen = now,
                EntryFrame = frames.Count > 0 ? frames[0] : null,
                StackSample = frames,
                Dirty = true,
            };
            HitStats target = _hits.GetOrAdd(key, created);
            Interlocked.Increment(ref target.Count);
        }
        catch (Exception ex)
        {
            Disable(ex);
        }
    }

    public void RecordRoute(string route)
    {
        if (!_active || _broken || string.IsNullOrEmpty(route) ||
            route == "unknown" || route == "startup" || route.StartsWith("job:", StringComparison.Ordinal))
        {
            return;
        }
        if (_routesSeen.Count >= 1024 && !_routesSeen.ContainsKey(route))
        {
            return;
        }
        _routesSeen.AddOrUpdate(route, 1, static (_, prev) => prev + 1);
    }

    public bool FlushNow(bool ended)
    {
        foreach (var pkg in _inventory.DrainPending())
        {
            lock (_recordedLoads)
            {
                _recordedLoads.Add(pkg);
            }
        }
        var batch = BuildEvents(ended);
        if (batch.Count == 0)
        {
            return true;
        }
        return _transport.Send(batch, this);
    }

    public void OnWelcome(double flushIntervalSeconds) => _flushSeconds = flushIntervalSeconds;

    public void OnSlow(int sampleEvery) => Volatile.Write(ref _sampleEvery, Math.Max(1, sampleEvery));

    private void RunFlushLoop()
    {
        while (_active && !_broken)
        {
            int waitMs = Math.Max(50, (int)(_flushSeconds * 1000.0));
            if (_stopEvent.Wait(waitMs))
            {
                break;
            }
            if (!_active || _broken)
            {
                break;
            }
            try
            {
                _watchlist.ReloadIfNeeded(force: false);
                lock (_flushLock)
                {
                    FlushNow(ended: false);
                }
            }
            catch (Exception ex)
            {
                Disable(ex);
                break;
            }
        }
    }

    private List<Dictionary<string, object?>> BuildEvents(bool ended)
    {
        var events = new List<Dictionary<string, object?>>();
        var session = new Dictionary<string, object?>
        {
            ["type"] = "session",
            ["id"] = _sessionId,
            ["language"] = "dotnet",
            ["runtime"] = Environment.Version.ToString(),
            ["source"] = "sensor",
            ["instance"] = Transport.ResolveHostname(),
            ["sensor_version"] = ProbeConfig.ProbeVersion,
            ["started_at"] = _startedAt,
        };
        if (_config.App != null)
        {
            session["app"] = _config.App;
        }
        if (_config.Env != null)
        {
            session["env"] = _config.Env;
        }
        if (ended)
        {
            session["ended_at"] = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture);
        }
        if (!_routesSeen.IsEmpty)
        {
            session["routes_seen"] = new Dictionary<string, long>(_routesSeen);
        }
        events.Add(session);

        string now = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.ffffffZ", CultureInfo.InvariantCulture);
        lock (_recordedLoads)
        {
            foreach (var pkg in _recordedLoads)
            {
                events.Add(new Dictionary<string, object?>
                {
                    ["type"] = "load",
                    ["session"] = _sessionId,
                    ["ecosystem"] = "NuGet",
                    ["package"] = pkg.Package,
                    ["version"] = pkg.Version,
                    ["path"] = pkg.Path,
                    ["first_seen"] = now,
                });
            }
        }

        foreach (var kv in _hits)
        {
            long count = Interlocked.Read(ref kv.Value.Count);
            if (count <= 0)
            {
                continue;
            }
            WatchlistManager.WatchedSymbol? sym = _watchlist.Find(kv.Key.Symbol);
            if (sym == null)
            {
                continue;
            }
            if (kv.Value.Dirty)
            {
                kv.Value.LastSeen = now;
                kv.Value.Dirty = false;
            }
            foreach (string fp in sym.Fingerprints)
            {
                var hit = new Dictionary<string, object?>
                {
                    ["type"] = "hit",
                    ["session"] = _sessionId,
                    ["finding_fingerprint"] = fp,
                    ["symbol"] = kv.Key.Symbol,
                    ["route"] = kv.Key.Route,
                    ["auth"] = kv.Key.Auth,
                    ["count"] = count,
                    ["first_seen"] = kv.Value.FirstSeen,
                    ["last_seen"] = kv.Value.LastSeen,
                };
                if (kv.Value.EntryFrame != null)
                {
                    hit["entry_frame"] = kv.Value.EntryFrame;
                }
                if (kv.Value.StackSample.Count > 0)
                {
                    hit["stack_sample"] = kv.Value.StackSample;
                }
                events.Add(hit);
            }
        }
        return events;
    }

    private static IReadOnlyList<string> CaptureStackSample()
    {
        var trace = new StackTrace(fNeedFileInfo: true);
        var frames = new List<string>(MaxStackFrames);
        for (int i = 0; i < trace.FrameCount && frames.Count < MaxStackFrames; i++)
        {
            StackFrame? sf = trace.GetFrame(i);
            var method = sf?.GetMethod();
            string? ns = method?.DeclaringType?.Namespace;
            if (ns != null && (ns.StartsWith("Secfoo.Probe", StringComparison.Ordinal) ||
                               ns.StartsWith("System.", StringComparison.Ordinal)))
            {
                continue;
            }
            int line = sf?.GetFileLineNumber() ?? 0;
            string? file = sf?.GetFileName();
            string label = !string.IsNullOrWhiteSpace(file) && !file.Contains(' ')
                ? Path.GetFileName(file)
                : (method?.DeclaringType?.FullName ?? "unknown") + ".cs";
            frames.Add($"{label}:{(line > 0 ? line : 1)}");
        }
        return frames;
    }

    private void Disable(Exception ex)
    {
        if (!_broken)
        {
            _broken = true;
            _active = false;
            Console.Error.WriteLine($"[secfoo-dotnet-probe] disabled (fail-open): {ex.GetType().Name}: {ex.Message}");
        }
    }
}

/// <summary>
/// Entry point invoked by the native CLR profiler ReJIT hook or sample integrations.
/// </summary>
public static class SecfooHookBridge
{
    public static void RecordHit(string symbol)
    {
        ProbeRuntime.Current?.RecordHit(symbol);
    }
}
