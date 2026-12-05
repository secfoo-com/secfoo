# frozen_string_literal: true

require_relative "../lib/secfoo_probe"

# Sample vulnerable class matching #52 RubyGems notation:
#   Demo::Vulnerable.parse
#   Demo::Vulnerable.safe
module Demo
  module Vulnerable
    module_function

    def parse(text)
      text.to_s.upcase
    end

    def safe(text)
      text.to_s
    end
  end
end

# Minimal Rack app wrapped with SecfooProbe::Middleware to test route/auth attribution.
rack_app = SecfooProbe::Middleware.new(
  lambda do |env|
    [200, { "content-type" => "text/plain" }, [Demo::Vulnerable.parse("#{env['PATH_INFO']} #{env['HTTP_AUTHORIZATION']}")]]
  end
)

step = ENV.fetch("SECFOO_CONFORMANCE_STEP", "call")
sentinel = ENV.fetch("SECFOO_CONFORMANCE_SENTINEL", "")

case step
when "call"
  3.times { Demo::Vulnerable.parse("payload") }
when "nocall"
  3.times { Demo::Vulnerable.safe("payload") }
when "request"
  rack_app.call(
    "REQUEST_METHOD" => "GET",
    "PATH_INFO" => "/users/8675309",
    "QUERY_STRING" => "token=#{sentinel}",
    "HTTP_AUTHORIZATION" => "Bearer #{sentinel}",
    "sinatra.route" => "GET /users/:id"
  )
when "slow"
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 1.5
  while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
    Demo::Vulnerable.parse("payload")
    sleep(0.05)
  end
when "loop"
  n = Integer(ENV.fetch("SECFOO_CONFORMANCE_N", "100000"))
  i = 0
  while i < n
    Demo::Vulnerable.parse("payload")
    i += 1
  end
else
  warn "unknown step #{step.inspect}"
  exit(2)
end

puts "conformance step #{step} ok"
