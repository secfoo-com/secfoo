using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Reflection;
using System.Text.RegularExpressions;
using System.Threading;

namespace Secfoo.Probe;

/// <summary>
/// AsyncLocal request/job context and ASP.NET Core DiagnosticListener hook (#69 / #75).
/// </summary>
internal sealed class RouteContext : IObserver<DiagnosticListener>, IObserver<KeyValuePair<string, object?>>
{
    private static readonly Regex UnsafeRouteRegex = new(@"://|[?#\r\n\t]", RegexOptions.Compiled);
    private static readonly HashSet<string> HttpMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE",
    };
    private static readonly HashSet<string> SessionCookieNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ".aspnetcore.cookies", ".aspnetcore.session", "session", "sessionid", "session_id",
        "sid", "connect.sid", "phpsessid", "jsessionid", "auth", "auth_token", "access_token", "jwt", "_session",
    };

    private static readonly AsyncLocal<RouteFrame?> CurrentFrame = new();
    private IDisposable? _allListenersSub;
    private IDisposable? _aspNetCoreSub;

    public sealed class RouteFrame
    {
        public string Route { get; set; } = "unknown";
        public string Auth { get; set; } = "unknown";
        public object? HttpContextCarrier { get; init; }
        public RouteFrame? Parent { get; init; }
    }

    public readonly record struct Snapshot(string Route, string Auth);

    public static Snapshot CurrentSnapshot()
    {
        RouteFrame? frame = CurrentFrame.Value;
        if (frame == null)
        {
            return new Snapshot("unknown", "unknown");
        }
        if (frame.Route == "unknown" && frame.HttpContextCarrier != null)
        {
            string resolved = ExtractRouteFromHttpContext(frame.HttpContextCarrier);
            if (resolved != "unknown")
            {
                frame.Route = resolved;
            }
        }
        return new Snapshot(frame.Route, frame.Auth);
    }

    public static void Push(string route, string auth, object? httpContextCarrier = null)
    {
        CurrentFrame.Value = new RouteFrame
        {
            Route = string.IsNullOrEmpty(route) ? "unknown" : route,
            Auth = NormalizeAuth(auth),
            HttpContextCarrier = httpContextCarrier,
            Parent = CurrentFrame.Value,
        };
    }

    public static void Pop()
    {
        RouteFrame? frame = CurrentFrame.Value;
        if (frame != null)
        {
            CurrentFrame.Value = frame.Parent;
        }
    }

    public void Start()
    {
        _allListenersSub = DiagnosticListener.AllListeners.Subscribe(this);
    }

    public void Stop()
    {
        _aspNetCoreSub?.Dispose();
        _allListenersSub?.Dispose();
    }

    public void OnNext(DiagnosticListener listener)
    {
        if (string.Equals(listener.Name, "Microsoft.AspNetCore", StringComparison.Ordinal))
        {
            _aspNetCoreSub = listener.Subscribe(this);
        }
    }

    public void OnNext(KeyValuePair<string, object?> ev)
    {
        try
        {
            if (string.Equals(ev.Key, "Microsoft.AspNetCore.Hosting.HttpRequestIn.Start", StringComparison.Ordinal))
            {
                string auth = ev.Value != null ? DetectAuthFromHttpContext(ev.Value) : "unknown";
                string route = ev.Value != null ? ExtractRouteFromHttpContext(ev.Value) : "unknown";
                Push(route, auth, ev.Value);
            }
            else if (string.Equals(ev.Key, "Microsoft.AspNetCore.Hosting.HttpRequestIn.Stop", StringComparison.Ordinal))
            {
                RouteFrame? frame = CurrentFrame.Value;
                if (frame != null && ev.Value != null)
                {
                    string resolved = ExtractRouteFromHttpContext(ev.Value);
                    if (resolved != "unknown")
                    {
                        frame.Route = resolved;
                    }
                    string auth = DetectAuthFromHttpContext(ev.Value);
                    if (auth != "unknown")
                    {
                        frame.Auth = auth;
                    }
                    ProbeRuntime.Current?.RecordRoute(frame.Route);
                }
                Pop();
            }
        }
        catch
        {
            // Fail-open
        }
    }

    public void OnError(Exception error) {}
    public void OnCompleted() {}

    internal static string ExtractRouteFromHttpContext(object httpContext)
    {
        object? request = GetProp(httpContext, "Request");
        string? method = request != null ? GetProp(request, "Method") as string : null;

        // 1. RouteEndpoint.RoutePattern.RawText via IEndpointFeature on HttpContext.Features
        object? endpoint = FindEndpointFromFeatures(httpContext);
        if (endpoint != null)
        {
            object? routePattern = GetProp(endpoint, "RoutePattern");
            string? rawText = routePattern != null ? GetProp(routePattern, "RawText") as string : null;
            if (!string.IsNullOrEmpty(rawText))
            {
                string sanitized = SanitizeRouteTemplate(method, rawText);
                if (sanitized != "unknown")
                {
                    return sanitized;
                }
            }
        }

        // 2. Explicit HttpContext.Items["secfoo.route"]
        object? itemsObj = GetProp(httpContext, "Items");
        if (itemsObj is System.Collections.IDictionary items && items.Contains("secfoo.route"))
        {
            string? explicitRoute = items["secfoo.route"]?.ToString();
            string sanitized = SanitizeRouteTemplate(method, explicitRoute);
            if (sanitized != "unknown")
            {
                return sanitized;
            }
        }

        return "unknown";
    }

    internal static string DetectAuthFromHttpContext(object httpContext)
    {
        try
        {
            object? user = GetProp(httpContext, "User");
            object? identity = user != null ? GetProp(user, "Identity") : null;
            if (identity != null && GetProp(identity, "IsAuthenticated") is true)
            {
                return "authenticated";
            }

            object? request = GetProp(httpContext, "Request");
            object? headersObj = request != null ? GetProp(request, "Headers") : null;
            if (headersObj is System.Collections.IEnumerable headerEntries)
            {
                foreach (object? item in headerEntries)
                {
                    if (item == null)
                    {
                        continue;
                    }
                    string? key = GetProp(item, "Key")?.ToString();
                    string? val = GetProp(item, "Value")?.ToString();
                    if (string.Equals(key, "Authorization", StringComparison.OrdinalIgnoreCase) &&
                        !string.IsNullOrWhiteSpace(val))
                    {
                        return "authenticated";
                    }
                }
            }

            object? cookiesObj = request != null ? GetProp(request, "Cookies") : null;
            if (cookiesObj is IEnumerable<KeyValuePair<string, string>> cookies)
            {
                foreach (var kv in cookies)
                {
                    if (!string.IsNullOrEmpty(kv.Value) && IsSessionCookieName(kv.Key))
                    {
                        return "authenticated";
                    }
                }
            }
            return "anonymous";
        }
        catch
        {
            return "unknown";
        }
    }

    public static string SanitizeRouteTemplate(string? method, string? template)
    {
        if (string.IsNullOrWhiteSpace(template))
        {
            return "unknown";
        }
        string raw = template.Trim();
        if (raw.Length > 512 || UnsafeRouteRegex.IsMatch(raw))
        {
            return "unknown";
        }
        string normalized = "/" + raw.TrimStart('/');
        if (normalized.Length > 1 && normalized.EndsWith('/'))
        {
            normalized = normalized.TrimEnd('/');
        }
        if (normalized.Contains(' '))
        {
            return "unknown";
        }
        string verb = NormalizeMethod(method);
        return string.IsNullOrEmpty(verb) ? normalized : $"{verb} {normalized}";
    }

    internal static bool IsSessionCookieName(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return false;
        }
        return SessionCookieNames.Contains(name.Trim()) ||
               name.Contains("session", StringComparison.OrdinalIgnoreCase);
    }

    private static bool HasNonEmptyHeader(System.Collections.IDictionary headers, string key)
    {
        if (!headers.Contains(key))
        {
            return false;
        }
        return !string.IsNullOrWhiteSpace(headers[key]?.ToString());
    }

    private static string NormalizeMethod(string? method)
    {
        if (string.IsNullOrWhiteSpace(method))
        {
            return "";
        }
        string up = method.Trim().ToUpperInvariant();
        return HttpMethods.Contains(up) ? up : "";
    }

    private static string NormalizeAuth(string? auth)
        => auth is "authenticated" or "anonymous" ? auth : "unknown";

    private static object? FindEndpointFromFeatures(object httpContext)
    {
        object? featuresObj = GetProp(httpContext, "Features");
        if (featuresObj is System.Collections.IEnumerable features)
        {
            foreach (object? entry in features)
            {
                if (entry == null)
                {
                    continue;
                }
                object? keyObj = GetProp(entry, "Key");
                if (keyObj is Type t &&
                    string.Equals(t.FullName, "Microsoft.AspNetCore.Http.Features.IEndpointFeature", StringComparison.Ordinal))
                {
                    object? feature = GetProp(entry, "Value");
                    return feature != null ? t.GetProperty("Endpoint")?.GetValue(feature) : null;
                }
            }
        }
        return null;
    }

    private static object? GetProp(object target, string name)
        => target.GetType().GetProperty(name, BindingFlags.Public | BindingFlags.Instance)?.GetValue(target);

    private static object? InvokeNoArg(object target, string name)
        => target.GetType().GetMethod(name, BindingFlags.Public | BindingFlags.Instance, null, Type.EmptyTypes, null)
            ?.Invoke(target, null);
}
