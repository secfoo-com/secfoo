# frozen_string_literal: true

module SecfooProbe
  # Immutable configuration loaded from environment variables (#73).
  class Config
    DEFAULT_FLUSH_SECONDS = 10.0
    MIN_FLUSH_SECONDS = 0.05
    MAX_FLUSH_SECONDS = 3600.0
    DEFAULT_RECHECK_SECONDS = 30.0

    attr_reader :enabled, :sensor_addr, :events_out, :watchlist_path,
                :flush_seconds, :sensor_key, :api_key, :project, :app,
                :env, :app_root, :watchlist_recheck_seconds

    def initialize(**attrs)
      attrs.each { |k, v| instance_variable_set(:"@#{k}", v) }
    end

    def self.clamp_flush(value)
      f = Float(value)
      return DEFAULT_FLUSH_SECONDS unless f.finite? && f.positive?

      f.clamp(MIN_FLUSH_SECONDS, MAX_FLUSH_SECONDS)
    rescue ArgumentError, TypeError
      DEFAULT_FLUSH_SECONDS
    end

    def self.from_env(env_hash = ENV)
      enabled = env_hash["SECFOO_SENSOR"].to_s.strip == "1"
      flush = clamp_flush(env_hash["SECFOO_FLUSH_INTERVAL"] || DEFAULT_FLUSH_SECONDS)
      recheck = parse_recheck(env_hash["SECFOO_WATCHLIST_RECHECK_SECONDS"])
      api_key = resolve_api_key(env_hash)
      app_root = non_empty(env_hash["SECFOO_APP_ROOT"]) || Dir.pwd

      new(
        enabled: enabled,
        sensor_addr: non_empty(env_hash["SECFOO_SENSOR_ADDR"]),
        events_out: non_empty(env_hash["SECFOO_EVENTS_OUT"]),
        watchlist_path: non_empty(env_hash["SECFOO_WATCHLIST"]),
        flush_seconds: flush,
        sensor_key: non_empty(env_hash["SECFOO_SENSOR_KEY"]),
        api_key: api_key,
        project: non_empty(env_hash["SECFOO_PROJECT"]),
        app: non_empty(env_hash["SECFOO_APP"]),
        env: non_empty(env_hash["SECFOO_ENV"]),
        app_root: File.realpath(app_root),
        watchlist_recheck_seconds: recheck
      )
    rescue StandardError
      new(
        enabled: enabled,
        sensor_addr: non_empty(env_hash["SECFOO_SENSOR_ADDR"]),
        events_out: non_empty(env_hash["SECFOO_EVENTS_OUT"]),
        watchlist_path: non_empty(env_hash["SECFOO_WATCHLIST"]),
        flush_seconds: flush,
        sensor_key: non_empty(env_hash["SECFOO_SENSOR_KEY"]),
        api_key: api_key,
        project: non_empty(env_hash["SECFOO_PROJECT"]),
        app: non_empty(env_hash["SECFOO_APP"]),
        env: non_empty(env_hash["SECFOO_ENV"]),
        app_root: Dir.pwd,
        watchlist_recheck_seconds: recheck
      )
    end

    def self.parse_recheck(raw)
      return DEFAULT_RECHECK_SECONDS if raw.nil? || raw.strip.empty?

      f = Float(raw)
      return DEFAULT_RECHECK_SECONDS unless f.finite? && f.positive?

      [f, 0.05].max
    rescue ArgumentError, TypeError
      DEFAULT_RECHECK_SECONDS
    end

    def self.resolve_api_key(env_hash)
      file = non_empty(env_hash["SECFOO_API_KEY_FILE"])
      if file && File.file?(file)
        content = File.read(file, encoding: "UTF-8").strip
        return content unless content.empty?
      end
      non_empty(env_hash["SECFOO_API_KEY"])
    rescue StandardError
      non_empty(env_hash["SECFOO_API_KEY"])
    end

    def self.non_empty(val)
      return nil if val.nil?

      s = val.to_s.strip
      s.empty? ? nil : s
    end
  end
end
