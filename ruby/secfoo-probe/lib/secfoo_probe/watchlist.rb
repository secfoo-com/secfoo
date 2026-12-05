# frozen_string_literal: true

require "json"

module SecfooProbe
  # Loads and reloads #52 watchlists in RubyGems notation:
  #   Module::Class#instance_method
  #   Module::Class.class_method
  class Watchlist
    SYMBOL_RE = /\A([A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)([#.])([A-Za-z_]\w*[?!=]?)\z/

    Target = Struct.new(:symbol, :const_path, :kind, :method_name, :fingerprints, keyword_init: true)

    def initialize(path, recheck_seconds: 30.0)
      @path = path
      @recheck_seconds = [recheck_seconds.to_f, 0.05].max
      @last_mtime = nil
      @last_checked = 0.0
      @targets = {}
      @mutex = Mutex.new
    end

    def targets
      @mutex.synchronize { @targets.dup }
    end

    def reload_if_needed(force: false)
      return [] if @path.nil? || @path.empty?

      @mutex.synchronize do
        now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        return [] if !force && (now - @last_checked) < @recheck_seconds

        @last_checked = now
        return [] unless File.file?(@path)

        mtime = File.mtime(@path).to_f
        return [] if !force && mtime == @last_mtime

        raw = File.read(@path, encoding: "UTF-8")
        raw = raw.delete_prefix("\uFEFF")
        parsed = JSON.parse(raw)
        next_targets = build_targets(parsed)
        added = next_targets.keys - @targets.keys
        @targets = next_targets
        @last_mtime = mtime
        added.map { |sym| next_targets[sym] }
      end
    rescue StandardError
      []
    end

    private

    def build_targets(parsed)
      entries = parsed.is_a?(Hash) ? parsed["entries"] : nil
      return {} unless entries.is_a?(Array)

      grouped = Hash.new { |h, k| h[k] = [] }
      entries.each do |entry|
        next unless entry.is_a?(Hash)

        eco = entry["ecosystem"].to_s
        next unless eco.empty? || eco.casecmp("RubyGems").zero?

        fp = entry["finding_fingerprint"].to_s.strip
        next if fp.empty?

        symbols = entry["symbols"]
        next unless symbols.is_a?(Array)

        symbols.each do |raw_sym|
          sym = raw_sym.to_s.strip
          next unless SYMBOL_RE.match?(sym)

          grouped[sym] << fp unless grouped[sym].include?(fp)
        end
      end

      result = {}
      grouped.each do |sym, fps|
        m = SYMBOL_RE.match(sym)
        next unless m

        result[sym] = Target.new(
          symbol: sym,
          const_path: m[1],
          kind: m[2] == "#" ? :instance : :singleton,
          method_name: m[3].to_sym,
          fingerprints: fps.sort.freeze
        )
      end
      result
    end
  end
end
