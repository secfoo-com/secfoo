# .NET Runtime Probe (`DOTNET_STARTUP_HOOKS` + CLR Profiler)

The .NET probe (`dotnet/`) instruments .NET 6+ applications in two layers
with zero application code changes, and supports .NET Framework 4.x via the
native CLR profiler.

## Usage

```sh
# Step 1: Managed startup hook (.NET 6+): inventory + ASP.NET Core routes
DOTNET_STARTUP_HOOKS=/opt/secfoo/probe/dotnet/Secfoo.Probe.dll dotnet app.dll

# Step 2: Native CLR profiler (opt-in ReJIT function hits)
CORECLR_ENABLE_PROFILING=1 \
CORECLR_PROFILER={9E6F3A50-4B1C-4D82-9F2A-7C3B1E4A7500} \
CORECLR_PROFILER_PATH=/opt/secfoo/probe/dotnet/secfoo_profiler.so \
dotnet app.dll
```

By default both components are inert unless `SECFOO_SENSOR=1` is set (Rule 0).

## Capabilities

- **Inventory (`#68`):** Parses `*.deps.json` and monitors
  `AppDomain.CurrentDomain.GetAssemblies()` / `AssemblyLoad` to map loaded
  assemblies to `NuGet` package IDs and versions.
- **Routes & auth (`#69`):** Subscribes to `DiagnosticListener`
  (`Microsoft.AspNetCore.Hosting.HttpRequestIn`), extracts
  `RouteEndpoint.RoutePattern.RawText`, and tracks per-request context in
  `AsyncLocal<T>` with presence-only auth classification.
- **APM coexistence:** If another `CORECLR_PROFILER` / `COR_PROFILER` CLSID is
  already attached, the probe logs a warning and runs Step 1 (managed hook) only.
- **.NET Framework 4.x:** Startup hooks are a .NET Core / .NET 6+ feature; on
  .NET Framework 4.x only the native CLR profiler (`COR_ENABLE_PROFILING=1`,
  `COR_PROFILER={9E6F3A50-4B1C-4D82-9F2A-7C3B1E4A7500}`, `COR_PROFILER_PATH`)
  applies for ReJIT method hits.

## Building

```sh
dotnet build dotnet/Secfoo.Probe/Secfoo.Probe.csproj -c Release
cmake -S dotnet/secfoo-profiler -B dotnet/secfoo-profiler/build && cmake --build dotnet/secfoo-profiler/build --config Release
```

## Conformance & Overhead

Measured with `secfoo sensor conformance` against `dotnet/examples/AspNetSample` (.NET 8.0):

- `6/6` conformance checks passed (`inert`, `call`, `nocall`, `privacy`, `fail-open`, `overhead`)
- Bare per call: `0.05 µs` → Probed per call: `0.25 µs` (**`+0.20 µs/call`**, budget `50 µs/call`)
- One-time start/exit delta: `0.08 s` (budget `5 s`)

