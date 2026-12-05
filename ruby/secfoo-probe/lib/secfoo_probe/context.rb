# frozen_string_literal: true

module SecfooProbe
  # Per-thread/fiber request, job, and auth context (#69 / #77).
  # Strictly stores sanitized route templates and coarse auth state only —
  # never query strings, concrete URLs, header values, or user identities.
  module Context
    HTTP_METHODS = %w[GET POST PUT PATCH DELETE HEAD OPTIONS TRACE].freeze
    SESSION_COOKIES = %w[
      session sessionid session_id sid connect.sid phpsessid
      jsessionid auth auth_token access_token jwt _session
    ].freeze
    UNSAFE_ROUTE_RE = %r{://|[?#\r\n\t]}
    COLON_PARAM_RE = %r{/:([A-Za-z_]\w*)}
    RAILS_FORMAT_RE = /\(\.:format\)\z/
    JOB_UNSAFE_RE = %r{[^A-Za-z0-9._:/-]+}

    THREAD_KEY = :secfoo_request_context

    module_function

    def current
      stack = Thread.current[THREAD_KEY]
      return { route: "unknown", auth: "unknown" } if stack.nil? || stack.empty?

      stack.last
    end

    def with_route(method, template, auth: "unknown")
      route = sanitize_route_template(method, template)
      safe_auth = normalize_auth(auth)
      push(route: route, auth: safe_auth)
      SecfooProbe.current_probe&.record_route(route)
      yield
    ensure
      pop
    end

    def with_job(job_name)
      push(route: sanitize_job_name(job_name), auth: "unknown")
      yield
    ensure
      pop
    end

    def push(entry)
      stack = (Thread.current[THREAD_KEY] ||= [])
      stack << entry
    end

    def pop
      stack = Thread.current[THREAD_KEY]
      return if stack.nil? || stack.empty?

      stack.pop
      Thread.current[THREAD_KEY] = nil if stack.empty?
    end

    def sanitize_route_template(method, template)
      return "unknown" if template.nil?

      raw = template.to_s.strip
      return "unknown" if raw.empty? || raw.length > 512 || UNSAFE_ROUTE_RE.match?(raw)

      normalized = raw.sub(RAILS_FORMAT_RE, "")
      normalized = normalized.gsub(COLON_PARAM_RE, "/{\\1}")
      normalized = "/#{normalized.sub(%r{\A/+}, '')}"
      normalized = normalized[0...-1] if normalized.length > 1 && normalized.end_with?("/")
      return "unknown" if normalized.include?(" ")

      verb = normalize_method(method)
      verb.empty? ? normalized : "#{verb} #{normalized}"
    end

    def sanitize_job_name(name)
      cleaned = name.to_s.strip.gsub(JOB_UNSAFE_RE, "_").sub(/\A[_.]+/, "")
      cleaned = "unknown" if cleaned.empty?
      cleaned = cleaned[0, 200]
      cleaned.start_with?("job:") ? cleaned : "job:#{cleaned}"
    end

    def normalize_method(method)
      return "" if method.nil?

      up = method.to_s.strip.upcase
      HTTP_METHODS.include?(up) ? up : ""
    end

    def normalize_auth(auth)
      s = auth.to_s
      %w[authenticated anonymous].include?(s) ? s : "unknown"
    end

    def detect_auth(env)
      return "unknown" unless env.is_a?(Hash)

      auth_hdr = env["HTTP_AUTHORIZATION"]
      return "authenticated" if auth_hdr && !auth_hdr.to_s.strip.empty?

      warden = env["warden"]
      return "authenticated" if warden&.respond_to?(:user) && warden.user
      return "authenticated" if env["devise.user"]

      cookie_hdr = env["HTTP_COOKIE"].to_s
      unless cookie_hdr.empty?
        cookie_hdr.split(";").each do |part|
          name, val = part.split("=", 2)
          next if name.nil? || val.nil? || val.strip.empty?

          low = name.strip.downcase
          return "authenticated" if SESSION_COOKIES.include?(low) || low.include?("session")
        end
      end

      "anonymous"
    rescue StandardError
      "unknown"
    end

    def extract_rack_route(env)
      return "unknown" unless env.is_a?(Hash)

      method = env["REQUEST_METHOD"]

      # 1. Rails route pattern (ActionDispatch)
      rails_pattern = env["action_dispatch.route_uri_pattern"]
      if rails_pattern
        candidate = sanitize_route_template(method, rails_pattern)
        return candidate unless candidate == "unknown"
      end

      # 2. Sinatra route (Sinatra sets "GET /users/:id" or "/users/:id")
      sinatra_route = env["sinatra.route"]
      if sinatra_route
        s_str = sinatra_route.to_s.strip
        if s_str.include?(" ")
          s_verb, s_path = s_str.split(" ", 2)
          candidate = sanitize_route_template(s_verb, s_path)
        else
          candidate = sanitize_route_template(method, s_str)
        end
        return candidate unless candidate == "unknown"
      end

      # 3. Explicit secfoo.route env key
      explicit = env["secfoo.route"]
      if explicit
        candidate = sanitize_route_template(method, explicit)
        return candidate unless candidate == "unknown"
      end

      "unknown"
    end
  end

  # Standard Rack middleware (#69 / #77): captures Rails, Sinatra, and Rack
  # route templates and auth state around each request.
  class Middleware
    def initialize(app)
      @app = app
    end

    def call(env)
      entry = {
        route: Context.extract_rack_route(env),
        auth: Context.detect_auth(env)
      }
      Context.push(entry)
      begin
        @app.call(env)
      ensure
        # Re-read route after downstream Sinatra/Rails router populates env
        resolved_route = Context.extract_rack_route(env)
        entry[:route] = resolved_route unless resolved_route == "unknown"
        SecfooProbe.current_probe&.record_route(entry[:route])
        Context.pop
      end
    end
  end
end
