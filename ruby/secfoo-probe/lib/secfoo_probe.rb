# frozen_string_literal: true

require_relative "secfoo_probe/config"
require_relative "secfoo_probe/watchlist"
require_relative "secfoo_probe/context"
require_relative "secfoo_probe/transport"
require_relative "secfoo_probe/probe"

# In-process Ruby runtime probe (#77) using targeted TracePoint#enable(target:).
#
# Rule 0: completely inert unless SECFOO_SENSOR=1 is set in ENV.
module SecfooProbe
  VERSION = "0.1.0"

  @mutex = Mutex.new
  @probe = nil
  @fork_hooked = false

  class << self
    def current_probe
      @probe
    end

    def start_from_env
      return nil unless ENV["SECFOO_SENSOR"] == "1"

      @mutex.synchronize do
        return @probe if @probe

        config = Config.from_env
        transport = Transport.from_config(config)
        probe = Probe.new(config: config, transport: transport)
        probe.start
        install_fork_hook
        @probe = probe
      end
    rescue StandardError => e
      warn "[secfoo-ruby-probe] init failed (fail-open): #{e.class}: #{e.message}"
      nil
    end

    def stop
      probe = @mutex.synchronize do
        p = @probe
        @probe = nil
        p
      end
      probe&.stop
    end

    def after_fork
      @probe&.after_fork
    end

    private

    def install_fork_hook
      return if @fork_hooked

      @fork_hooked = true
      if Process.respond_to?(:_fork)
        fork_ext = Module.new do
          def _fork
            pid = super
            SecfooProbe.after_fork if pid.zero?
            pid
          end
        end
        Process.singleton_class.prepend(fork_ext)
      end
    end
  end
end

SecfooProbe.start_from_env
