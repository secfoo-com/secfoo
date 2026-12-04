using System;

/// <summary>
/// .NET DOTNET_STARTUP_HOOKS entry point (#75).
/// Rule 0: completely inert unless SECFOO_SENSOR=1 is set.
/// </summary>
internal static class StartupHook
{
    public static void Initialize()
    {
        try
        {
            var config = Secfoo.Probe.ProbeConfig.FromEnvironment();
            if (!config.Enabled)
            {
                return;
            }
            if (config.ConflictingApmProfiler != null)
            {
                Console.Error.WriteLine(
                    $"[secfoo-dotnet-probe] External profiler {config.ConflictingApmProfiler} detected; " +
                    "falling back to managed startup hook (Step 1) only.");
            }
            var transport = Secfoo.Probe.Transport.FromConfig(config);
            var runtime = new Secfoo.Probe.ProbeRuntime(config, transport);
            runtime.Start();
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[secfoo-dotnet-probe] init failed (fail-open): {ex.GetType().Name}: {ex.Message}");
        }
    }
}
