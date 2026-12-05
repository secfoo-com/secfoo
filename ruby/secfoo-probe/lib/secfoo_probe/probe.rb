# frozen_string_literal: true

require "securerandom"
require "time"

module SecfooProbe
  # Targeted TracePoint#enable(target:) probe, Gem.loaded_specs inventory,
  # and Process._fork-safe background flusher (#77).
  class Probe
    MAX_STACK_FRAMES = 10
    SHUTDOWN_WAIT_SECONDS = 0.2

    attr_reader :session_id, :dropped_batches

    def initialize(config:, transport:)
      @config = config
      @transport = transport
      @watchlist = Watchlist.new(config.watchlist_path, recheck_seconds: config.watchlist_recheck_seconds)
      @flush_seconds = config.flush_seconds
      @sample_every = 1
      @sample_seq = 0

      @lock = Mutex.new
      @flush_lock = Mutex.new
      @active = false
      @broken = false
      @stopped = false
      @tracepoints = {} # symbol -> TracePoint
      @pending_targets = {} # symbol -> Watchlist::Target
      @class_watcher = nil
      @thread = nil
      @stop_queue = Queue.new

      reset_session
    end

    def start
      @watchlist.reload_if_needed(force: true)
      @active = true
      attach_targets(@watchlist.targets.values)
      start_flusher
      at_exit { stop }
    rescue StandardError => e
      disable(e)
    end

    def stop
      return if @stopped

      @stopped = true
      was_active = @active
      @active = false
      @stop_queue << :stop
      @thread&.join(SHUTDOWN_WAIT_SECONDS)
      release_tracepoints

      if was_active && !@broken
        @flush_lock.synchronize { flush_now(ended: true) }
      end
    rescue StandardError
      nil
    ensure
      @transport.close
    end

    def after_fork
      @lock = Mutex.new
      @flush_lock = Mutex.new
      @stop_queue = Queue.new
      @stopped = false
      reset_session
      @transport = @transport.reopen
      start_flusher if @active && !@broken
    rescue StandardError => e
      disable(e)
    end

    def record_route(route)
      return unless @active && !@broken
      return if route.nil? || route == "unknown" || route == "startup" || route.start_with?("job:")

      @lock.synchronize do
        return if @routes_seen.size >= 1024 && !@routes_seen.key?(route)

        @routes_seen[route] = (@routes_seen[route] || 0) + 1
      end
    rescue StandardError => e
      disable(e)
    end

    def flush_now(ended: false)
      events = build_events(ended: ended)
      return true if events.empty?

      ok = @transport.send_batch(events, self)
      @dropped_batches += 1 unless ok
      ok
    end

    def on_welcome(interval)
      @flush_seconds = Config.clamp_flush(interval)
    end

    def on_slow(factor)
      n = factor.to_i
      @sample_every = n >= 1 ? n : 1
    end

    private

    def reset_session
      @session_id = SecureRandom.uuid
      @started_at = Time.now.utc.iso8601(6)
      @fast_hits = {}
      @hits = {}
      @routes_seen = {}
      @seen_gems = {}
      @dropped_batches = 0
    end

    def start_flusher
      @thread = Thread.new do
        loop do
          break unless @active && !@broken

          sleep_done = wait_or_stop(@flush_seconds)
          break if sleep_done || !@active || @broken

          added = @watchlist.reload_if_needed(force: false)
          attach_targets(added) unless added.empty?
          retry_pending_targets
          @flush_lock.synchronize { flush_now(ended: false) }
        rescue StandardError => e
          disable(e)
          break
        end
      end
    end

    def wait_or_stop(seconds)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
      loop do
        return true unless @stop_queue.empty?

        remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        return false if remaining <= 0

        sleep([remaining, 0.05].min)
      end
    end

    def attach_targets(targets)
      targets.each do |target|
        next if @tracepoints.key?(target.symbol)

        unless try_attach_target(target)
          @pending_targets[target.symbol] = target
        end
      end
      ensure_class_watcher unless @pending_targets.empty?
    end

    def retry_pending_targets
      return if @pending_targets.empty?

      resolved = []
      @pending_targets.each do |sym, target|
        resolved << sym if try_attach_target(target)
      end
      resolved.each { |sym| @pending_targets.delete(sym) }
      disable_class_watcher if @pending_targets.empty?
    end

    def try_attach_target(target)
      mod = resolve_constant(target.const_path)
      return false unless mod

      method_obj = if target.kind == :instance
                     return false unless mod.method_defined?(target.method_name) || mod.private_method_defined?(target.method_name)

                     mod.instance_method(target.method_name)
                   else
                     return false unless mod.respond_to?(target.method_name, true)

                     mod.method(target.method_name)
                   end

      tp = TracePoint.new(:call) do |_trace|
        on_hit(target)
      end
      tp.enable(target: method_obj)
      @tracepoints[target.symbol] = tp
      true
    rescue StandardError
      false
    end

    def ensure_class_watcher
      return if @class_watcher

      @class_watcher = TracePoint.new(:end) do |_trace|
        retry_pending_targets
      end
      @class_watcher.enable
    rescue StandardError
      nil
    end

    def disable_class_watcher
      cw = @class_watcher
      @class_watcher = nil
      cw&.disable
    rescue StandardError
      nil
    end

    def release_tracepoints
      disable_class_watcher
      @tracepoints.each_value do |tp|
        tp.disable
      rescue StandardError
        nil
      end
      @tracepoints.clear
    end

    def on_hit(target)
      return unless @active && !@broken

      if @sample_every > 1
        @sample_seq += 1
        return unless (@sample_seq % @sample_every).zero?
      end

      stack = Thread.current[Context::THREAD_KEY]
      if stack.nil? || stack.empty?
        entry = @fast_hits[target.symbol]
        if entry
          entry[:count] += 1
          entry[:dirty] = true
          return
        end
        now = Time.now.utc.iso8601(6)
        frames = sample_frames
        @lock.synchronize do
          @fast_hits[target.symbol] ||= {
            target: target,
            route: "unknown",
            auth: "unknown",
            count: 0,
            first_seen: now,
            last_seen: now,
            dirty: true,
            entry_frame: frames.first,
            stack_sample: frames
          }
          @fast_hits[target.symbol][:count] += 1
        end
        return
      end

      ctx = stack.last
      key = [target.symbol, ctx[:route], ctx[:auth]]
      @lock.synchronize do
        entry = @hits[key]
        if entry
          entry[:count] += 1
          entry[:dirty] = true
        else
          return if @hits.size >= 8192

          now = Time.now.utc.iso8601(6)
          frames = sample_frames
          @hits[key] = {
            target: target,
            route: ctx[:route],
            auth: ctx[:auth],
            count: 1,
            first_seen: now,
            last_seen: now,
            dirty: false,
            entry_frame: frames.first,
            stack_sample: frames
          }
        end
      end
    rescue StandardError => e
      disable(e)
    end

    def sample_frames
      locs = caller_locations(2, 20) || []
      frames = []
      probe_root = File.expand_path("..", __dir__)
      locs.each do |loc|
        path = loc.path.to_s
        next if path.empty? || path.start_with?(probe_root) || path.start_with?("<internal:")

        rel = path.start_with?(@config.app_root) ? path.delete_prefix("#{@config.app_root}/") : File.basename(path)
        frames << "#{rel}:#{loc.lineno}"
        break if frames.size >= MAX_STACK_FRAMES
      end
      frames
    end

    def collect_loaded_gems
      events = []
      now = Time.now.utc.iso8601(6)
      Gem.loaded_specs.each_value do |spec|
        key = "#{spec.name}@#{spec.version}"
        next if @seen_gems.key?(key)

        @seen_gems[key] = true
        events << {
          type: "load",
          session: @session_id,
          ecosystem: "RubyGems",
          package: spec.name,
          version: spec.version.to_s,
          path: spec.full_gem_path.to_s,
          first_seen: now
        }
      end
      events
    rescue StandardError
      []
    end

    def build_events(ended:)
      events = []
      session = {
        type: "session",
        id: @session_id,
        language: "ruby",
        runtime: RUBY_VERSION,
        source: "sensor",
        instance: Transport.resolve_hostname,
        sensor_version: SecfooProbe::VERSION,
        started_at: @started_at
      }
      session[:app] = @config.app if @config.app
      session[:env] = @config.env if @config.env
      session[:ended_at] = Time.now.utc.iso8601(6) if ended

      flush_ts = Time.now.utc.iso8601(6)
      @lock.synchronize do
        session[:routes_seen] = @routes_seen.dup unless @routes_seen.empty?
        events << session
        events.concat(collect_loaded_gems)

        (@fast_hits.values + @hits.values).each do |h|
          if h[:dirty]
            h[:last_seen] = flush_ts
            h[:dirty] = false
          end
          h[:target].fingerprints.each do |fp|
            hit = {
              type: "hit",
              session: @session_id,
              finding_fingerprint: fp,
              symbol: h[:target].symbol,
              route: h[:route],
              auth: h[:auth],
              count: h[:count],
              first_seen: h[:first_seen],
              last_seen: h[:last_seen]
            }
            hit[:entry_frame] = h[:entry_frame] if h[:entry_frame]
            hit[:stack_sample] = h[:stack_sample] unless h[:stack_sample].empty?
            events << hit
          end
        end
      end
      events
    end

    def resolve_constant(const_path)
      parts = const_path.split("::")
      cur = Object
      parts.each do |part|
        return nil unless cur.const_defined?(part, false)

        cur = cur.const_get(part, false)
      end
      cur.is_a?(Module) ? cur : nil
    end

    def disable(err)
      return if @broken

      @broken = true
      @active = false
      release_tracepoints
      warn "[secfoo-ruby-probe] disabled (fail-open): #{err.class}: #{err.message}"
    end
  end
end
