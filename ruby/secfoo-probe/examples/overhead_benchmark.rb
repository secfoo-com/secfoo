# frozen_string_literal: true

require_relative "../lib/secfoo_probe"

module BenchTarget
  module_function

  def parse(text)
    text.length
  end
end

warmup = 10_000
small = 100_000
large = 500_000

warmup.times { BenchTarget.parse("payload") }

t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
small.times { BenchTarget.parse("payload") }
t1 = Process.clock_gettime(Process::CLOCK_MONOTONIC)

t2 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
large.times { BenchTarget.parse("payload") }
t3 = Process.clock_gettime(Process::CLOCK_MONOTONIC)

marginal_us = (((t3 - t2) - (t1 - t0)) / (large - small)) * 1_000_000.0
puts format("marginal_us=%.4f", marginal_us)
