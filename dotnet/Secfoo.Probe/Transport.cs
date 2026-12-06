using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.IO.Pipes;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace Secfoo.Probe;

internal interface IControlListener
{
    void OnWelcome(double flushIntervalSeconds);
    void OnSlow(int sampleEvery);
}

internal abstract class Transport : IDisposable
{
    public const int ProtocolVersion = 1;
    public const int SocketTimeoutMs = 1000;
    public const int DirectTimeoutMs = 200;
    public const int MaxLineBytes = 64 * 1024;

    public abstract bool Send(IReadOnlyList<Dictionary<string, object?>> events, IControlListener? listener);
    public virtual void Dispose() {}

    public static Transport FromConfig(ProbeConfig config)
    {
        string? addr = config.SensorAddr;
        if (string.IsNullOrEmpty(addr))
        {
            if (!string.IsNullOrEmpty(config.EventsOut))
            {
                return new FileTransport(config.EventsOut);
            }
            addr = OperatingSystem.IsWindows()
                ? "npipe:////./pipe/secfoo-sensor"
                : "unix:///var/run/secfoo/sensor.sock";
        }

        if (addr.StartsWith("tcp://", StringComparison.Ordinal))
        {
            return TcpTransport.Parse(addr, config.SensorKey);
        }
        if (addr.StartsWith("unix://", StringComparison.Ordinal))
        {
            return new UnixTransport(addr["unix://".Length..], config.SensorKey);
        }
        if (addr.StartsWith("npipe://", StringComparison.Ordinal))
        {
            return new NamedPipeTransport(addr["npipe://".Length..]);
        }
        if (addr.StartsWith("file://", StringComparison.Ordinal))
        {
            return new FileTransport(addr["file://".Length..]);
        }
        if (addr.StartsWith("https://", StringComparison.Ordinal))
        {
            return new DirectHttpsTransport(addr, config);
        }
        throw new ArgumentException($"Unsupported SECFOO_SENSOR_ADDR scheme: {addr}");
    }

    public static Dictionary<string, object?> BuildHello()
    {
        return new Dictionary<string, object?>
        {
            ["type"] = "hello",
            ["protocol"] = ProtocolVersion,
            ["runtime"] = "dotnet",
            ["runtime_version"] = Environment.Version.ToString(),
            ["probe_version"] = ProbeConfig.ProbeVersion,
            ["pid"] = Environment.ProcessId,
            ["host"] = ResolveHostname(),
        };
    }

    public static string ResolveHostname()
    {
        string? envHost = Environment.GetEnvironmentVariable("HOSTNAME");
        if (!string.IsNullOrWhiteSpace(envHost))
        {
            return envHost.Trim();
        }
        try
        {
            string name = Dns.GetHostName();
            return string.IsNullOrWhiteSpace(name) ? "localhost" : name.Trim();
        }
        catch
        {
            return "localhost";
        }
    }

    protected static byte[] EncodeLines(IEnumerable<Dictionary<string, object?>> messages)
    {
        var sb = new StringBuilder(512);
        foreach (var msg in messages)
        {
            string line = JsonSerializer.Serialize(msg);
            if (Encoding.UTF8.GetByteCount(line) >= MaxLineBytes)
            {
                continue;
            }
            sb.Append(line).Append('\n');
        }
        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    protected static void DispatchControlLine(string line, IControlListener? listener)
    {
        if (listener == null || string.IsNullOrWhiteSpace(line))
        {
            return;
        }
        try
        {
            using JsonDocument doc = JsonDocument.Parse(line.Trim());
            if (!doc.RootElement.TryGetProperty("type", out JsonElement typeEl))
            {
                return;
            }
            string? type = typeEl.GetString();
            if (type == "welcome" && doc.RootElement.TryGetProperty("flush_interval", out var iv) &&
                iv.TryGetDouble(out double secs))
            {
                listener.OnWelcome(ProbeConfig.ClampFlush(secs));
            }
            else if (type == "slow" && doc.RootElement.TryGetProperty("sample_every", out var se) &&
                     se.TryGetInt32(out int factor) && factor >= 1)
            {
                listener.OnSlow(factor);
            }
        }
        catch
        {
            // Ignore malformed control line
        }
    }

    internal sealed class FileTransport : Transport
    {
        private readonly string _path;
        private readonly object _lock = new();

        public FileTransport(string rawPath)
        {
            string expanded = rawPath.Replace("{pid}", Environment.ProcessId.ToString());
            if (OperatingSystem.IsWindows() && expanded.StartsWith('/') && expanded.Length > 2 && expanded[2] == ':')
            {
                expanded = expanded[1..];
            }
            _path = expanded;
        }

        public override bool Send(IReadOnlyList<Dictionary<string, object?>> events, IControlListener? listener)
        {
            if (events.Count == 0)
            {
                return true;
            }
            lock (_lock)
            {
                try
                {
                    string? dir = Path.GetDirectoryName(_path);
                    if (!string.IsNullOrEmpty(dir))
                    {
                        Directory.CreateDirectory(dir);
                    }
                    byte[] payload = EncodeLines(events);
                    using var fs = new FileStream(_path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
                    fs.Write(payload, 0, payload.Length);
                    return true;
                }
                catch
                {
                    return false;
                }
            }
        }
    }

    internal abstract class StreamTransportBase : Transport
    {
        private readonly string? _sensorKey;
        private readonly object _lock = new();
        private Socket? _socket;
        private readonly MemoryStream _readBuf = new();

        protected StreamTransportBase(string? sensorKey)
        {
            _sensorKey = sensorKey;
        }

        protected abstract Socket OpenSocket();

        public override bool Send(IReadOnlyList<Dictionary<string, object?>> events, IControlListener? listener)
        {
            lock (_lock)
            {
                try
                {
                    bool fresh = false;
                    if (_socket == null || !_socket.Connected)
                    {
                        _socket = OpenSocket();
                        _socket.SendTimeout = SocketTimeoutMs;
                        _socket.ReceiveTimeout = SocketTimeoutMs;
                        fresh = true;
                    }
                    if (fresh)
                    {
                        var helloList = new List<Dictionary<string, object?>>(2) { BuildHello() };
                        if (!string.IsNullOrEmpty(_sensorKey))
                        {
                            helloList.Add(new Dictionary<string, object?> { ["type"] = "auth", ["key"] = _sensorKey });
                        }
                        SendAll(_socket, EncodeLines(helloList));
                    }
                    if (events.Count > 0)
                    {
                        SendAll(_socket, EncodeLines(events));
                    }
                    DrainControl(_socket, listener, fresh ? 100 : 0);
                    return true;
                }
                catch
                {
                    Dispose();
                    return false;
                }
            }
        }

        private static void SendAll(Socket sock, byte[] data)
        {
            int sent = 0;
            while (sent < data.Length)
            {
                sent += sock.Send(data, sent, data.Length - sent, SocketFlags.None);
            }
        }

        private void DrainControl(Socket sock, IControlListener? listener, int waitMs)
        {
            if (listener == null)
            {
                return;
            }
            if (waitMs > 0 && sock.Available == 0)
            {
                sock.Poll(waitMs * 1000, SelectMode.SelectRead);
            }
            byte[] buf = new byte[4096];
            while (sock.Available > 0)
            {
                int n = sock.Receive(buf, 0, Math.Min(buf.Length, sock.Available), SocketFlags.None);
                if (n <= 0)
                {
                    break;
                }
                for (int i = 0; i < n; i++)
                {
                    byte b = buf[i];
                    if (b == (byte)'\n')
                    {
                        string line = Encoding.UTF8.GetString(_readBuf.ToArray());
                        _readBuf.SetLength(0);
                        DispatchControlLine(line, listener);
                    }
                    else if (_readBuf.Length < MaxLineBytes)
                    {
                        _readBuf.WriteByte(b);
                    }
                }
            }
        }

        public override void Dispose()
        {
            try
            {
                _socket?.Dispose();
            }
            catch
            {
                // Ignore
            }
            _socket = null;
            _readBuf.SetLength(0);
        }
    }

    internal sealed class TcpTransport : StreamTransportBase
    {
        private readonly string _host;
        private readonly int _port;

        private TcpTransport(string host, int port, string? sensorKey) : base(sensorKey)
        {
            _host = host;
            _port = port;
        }

        public static TcpTransport Parse(string addr, string? sensorKey)
        {
            var uri = new Uri(addr);
            if (string.IsNullOrEmpty(uri.Host) || uri.Port <= 0)
            {
                throw new ArgumentException($"Invalid tcp:// address: {addr}");
            }
            IPAddress[] resolved = Dns.GetHostAddresses(uri.Host);
            if (resolved.Length == 0 || !Array.TrueForAll(resolved, IPAddress.IsLoopback))
            {
                throw new ArgumentException($"SECFOO_SENSOR_ADDR tcp:// must be loopback, got {uri.Host}");
            }
            return new TcpTransport(uri.Host, uri.Port, sensorKey);
        }

        protected override Socket OpenSocket()
        {
            var sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
            {
                NoDelay = true,
            };
            sock.Connect(_host, _port);
            return sock;
        }
    }

    internal sealed class UnixTransport : StreamTransportBase
    {
        private readonly string _path;

        public UnixTransport(string path, string? sensorKey) : base(sensorKey)
        {
            _path = path;
        }

        protected override Socket OpenSocket()
        {
            var sock = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            sock.Connect(new UnixDomainSocketEndPoint(_path));
            return sock;
        }
    }

    internal sealed class NamedPipeTransport : Transport
    {
        private readonly string _pipeName;
        private readonly object _lock = new();

        public NamedPipeTransport(string rawPath)
        {
            string normalized = rawPath.Replace('\\', '/').TrimStart('/');
            if (normalized.StartsWith("./pipe/", StringComparison.OrdinalIgnoreCase))
            {
                normalized = normalized["./pipe/".Length..];
            }
            else if (normalized.StartsWith("pipe/", StringComparison.OrdinalIgnoreCase))
            {
                normalized = normalized["pipe/".Length..];
            }
            _pipeName = normalized;
        }

        public override bool Send(IReadOnlyList<Dictionary<string, object?>> events, IControlListener? listener)
        {
            lock (_lock)
            {
                try
                {
                    using var client = new NamedPipeClientStream(".", _pipeName, PipeDirection.Out);
                    client.Connect(SocketTimeoutMs);
                    var batch = new List<Dictionary<string, object?>>(1 + events.Count) { BuildHello() };
                    batch.AddRange(events);
                    byte[] payload = EncodeLines(batch);
                    client.Write(payload, 0, payload.Length);
                    client.Flush();
                    return true;
                }
                catch
                {
                    return false;
                }
            }
        }
    }

    internal sealed class DirectHttpsTransport : Transport
    {
        private readonly string _endpointUrl;
        private readonly string? _apiKey;
        private readonly HttpClient _http = new() { Timeout = TimeSpan.FromMilliseconds(DirectTimeoutMs) };

        public DirectHttpsTransport(string baseUrl, ProbeConfig config)
        {
            string trimmed = baseUrl.TrimEnd('/');
            _endpointUrl = $"{trimmed}/api/runtime/v1/events" +
                           $"?project={Uri.EscapeDataString(config.Project ?? "")}" +
                           $"&app={Uri.EscapeDataString(config.App ?? "")}" +
                           $"&env={Uri.EscapeDataString(config.Env ?? "")}";
            _apiKey = config.ApiKey;
        }

        public override bool Send(IReadOnlyList<Dictionary<string, object?>> events, IControlListener? listener)
        {
            if (events.Count == 0 || string.IsNullOrEmpty(_apiKey))
            {
                return false;
            }
            try
            {
                byte[] plain = EncodeLines(events);
                using var ms = new MemoryStream();
                using (var gz = new GZipStream(ms, CompressionLevel.Fastest, leaveOpen: true))
                {
                    gz.Write(plain, 0, plain.Length);
                }
                using var req = new HttpRequestMessage(HttpMethod.Post, _endpointUrl);
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _apiKey);
                req.Content = new ByteArrayContent(ms.ToArray());
                req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/x-ndjson");
                req.Content.Headers.ContentEncoding.Add("gzip");
                using HttpResponseMessage resp = _http.Send(req);
                return resp.IsSuccessStatusCode;
            }
            catch
            {
                return false;
            }
        }

        public override void Dispose() => _http.Dispose();
    }
}
