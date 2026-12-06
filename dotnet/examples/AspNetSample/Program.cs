using System;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Reflection;
using System.Threading;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AspNetSample;

public static class Vulnerable
{
    private static readonly Action<string>? HitRecorder = ResolveHitRecorder();

    public static string Parse(string input)
    {
        HitRecorder?.Invoke("AspNetSample.Vulnerable#Parse");
        return (input ?? string.Empty).ToUpperInvariant();
    }

    public static string Safe(string input)
    {
        return input ?? string.Empty;
    }

    private static Action<string>? ResolveHitRecorder()
    {
        // Only binds when Secfoo.Probe is loaded via DOTNET_STARTUP_HOOKS; inert otherwise.
        Type? bridge = AppDomain.CurrentDomain.GetAssemblies()
            .Select(a => a.GetType("Secfoo.Probe.SecfooHookBridge", throwOnError: false))
            .FirstOrDefault(t => t != null);
        MethodInfo? method = bridge?.GetMethod("RecordHit", BindingFlags.Public | BindingFlags.Static);
        return method == null ? null : (Action<string>)Delegate.CreateDelegate(typeof(Action<string>), method);
    }
}

public static class Program
{
    public static volatile int Sink = 0;

    public static int Main(string[] args)
    {
        string step = Environment.GetEnvironmentVariable("SECFOO_CONFORMANCE_STEP") ?? "call";
        string sentinel = Environment.GetEnvironmentVariable("SECFOO_CONFORMANCE_SENTINEL") ?? "";

        if (step == "loop")
        {
            int n = int.TryParse(Environment.GetEnvironmentVariable("SECFOO_CONFORMANCE_N"), out int parsed)
                ? parsed
                : 100000;
            int acc = 0;
            for (int i = 0; i < n; i++)
            {
                acc += Vulnerable.Parse("payload").Length;
            }
            Sink = acc;
            Console.WriteLine($"conformance step {step} ok");
            return 0;
        }

        if (step == "call")
        {
            for (int i = 0; i < 3; i++)
            {
                Sink += Vulnerable.Parse("payload").Length;
            }
            Console.WriteLine($"conformance step {step} ok");
            return 0;
        }

        if (step == "slow")
        {
            DateTime deadline = DateTime.UtcNow.AddSeconds(1.5);
            while (DateTime.UtcNow < deadline)
            {
                Sink += Vulnerable.Parse("payload").Length;
                Thread.Sleep(50);
            }
            Console.WriteLine($"conformance step {step} ok");
            return 0;
        }

        var builder = WebApplication.CreateBuilder(args);
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");

        var app = builder.Build();
        app.MapGet("/users/{id}", (string id, string? token, Microsoft.AspNetCore.Http.HttpRequest req) =>
        {
            string auth = req.Headers.Authorization.ToString();
            Sink += Vulnerable.Parse($"{id}:{token}:{auth}").Length;
            return "ok";
        });
        app.MapGet("/safe", () =>
        {
            Sink += Vulnerable.Safe("payload").Length;
            return "safe";
        });

        app.Start();
        try
        {
            var addresses = app.Services.GetRequiredService<IServer>()
                .Features.Get<IServerAddressesFeature>()!.Addresses;
            string baseUrl = addresses.First();
            using var client = new HttpClient();

            if (step == "nocall")
            {
                using var resp = client.GetAsync($"{baseUrl}/safe").GetAwaiter().GetResult();
                resp.EnsureSuccessStatusCode();
            }
            else if (step == "request")
            {
                using var req = new HttpRequestMessage(
                    HttpMethod.Get,
                    $"{baseUrl}/users/8675309?token={Uri.EscapeDataString(sentinel)}");
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", sentinel);
                using var resp = client.Send(req);
                resp.EnsureSuccessStatusCode();
            }
            else
            {
                Console.Error.WriteLine($"unknown step: {step}");
                return 2;
            }
        }
        finally
        {
            app.StopAsync().GetAwaiter().GetResult();
            app.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }

        Console.WriteLine($"conformance step {step} ok");
        return 0;
    }
}
