# Ruby Runtime Probe (`TracePoint`)

The Ruby probe (`ruby/secfoo-probe`) instruments Ruby 3.0+ applications
(Rails, Sinatra, Rack, Puma, Unicorn, Sidekiq) using targeted
`TracePoint#enable(target:)` hooks without reading arguments, locals, or
bindings.

## Usage

```sh
RUBYOPT="-r/opt/secfoo/probe/ruby/secfoo_probe" bundle exec puma
```

By default the probe is completely inert unless `SECFOO_SENSOR=1` is set
(Rule 0): no `TracePoint`, thread, file, or socket is created.

## Capabilities

- **Targeted `TracePoint` (`#52` / `#53`):** Resolves `Module::Class#method`
  and `Module::Class.method` targets and enables `TracePoint#enable(target:)`
  only on watched methods, so unwatched code has zero hook overhead. Captures
  `caller_locations` once on first hit.
- **Inventory (`#68`):** Reads `Gem.loaded_specs` for loaded gem names,
  versions, and paths (`RubyGems`).
- **Routes (`#69`):** `SecfooProbe::Middleware` (Rack) extracts
  `action_dispatch.route_uri_pattern` (Rails), `sinatra.route` (Sinatra), or
  `secfoo.route`, and classifies auth state (`authenticated` / `anonymous` /
  `unknown`) from header/session presence only.
- **Forking servers:** Hooks `Process._fork` (Ruby 3.1+) and exposes
  `SecfooProbe.after_fork` so forked Puma/Unicorn/Sidekiq workers start fresh
  sessions and reconnect cleanly.

## Overhead Benchmark

Measured with `examples/overhead_benchmark.rb` on Ruby 3.3.14 (100k vs 500k calls):

- Bare per call: `0.0856 µs`
- Probed per call: `0.6024 µs`
- Marginal overhead: **`+0.5168 µs/call`** (conformance budget: `50 µs/call`)

