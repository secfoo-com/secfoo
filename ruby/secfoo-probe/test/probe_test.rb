# frozen_string_literal: true

require "json"
require "minitest/autorun"
require "tmpdir"

require_relative "../lib/secfoo_probe"

class SecfooRubyProbeTest < Minitest::Test
  def test_inert_without_secfoo_sensor_env
    cfg = SecfooProbe::Config.from_env({})
    refute cfg.enabled
    assert_nil SecfooProbe.current_probe
  end

  def test_loopback_required_for_tcp_transport
    assert_raises(SecfooProbe::Transport::TransportError) do
      SecfooProbe::Transport::TcpTransport.parse("tcp://8.8.8.8:7461")
    end
    t = SecfooProbe::Transport::TcpTransport.parse("tcp://127.0.0.1:7461")
    assert_instance_of SecfooProbe::Transport::TcpTransport, t
  end

  def test_rails_and_sinatra_route_extraction_and_privacy
    rails_env = {
      "REQUEST_METHOD" => "GET",
      "PATH_INFO" => "/users/8675309",
      "QUERY_STRING" => "token=secret",
      "action_dispatch.route_uri_pattern" => "/users/:id(.:format)",
      "HTTP_AUTHORIZATION" => "Bearer s3cr3t"
    }
    assert_equal "GET /users/{id}", SecfooProbe::Context.extract_rack_route(rails_env)
    assert_equal "authenticated", SecfooProbe::Context.detect_auth(rails_env)

    sinatra_env = {
      "REQUEST_METHOD" => "POST",
      "sinatra.route" => "POST /orders/:order_id",
      "HTTP_COOKIE" => "theme=dark; _session=xyz"
    }
    assert_equal "POST /orders/{order_id}", SecfooProbe::Context.extract_rack_route(sinatra_env)
    assert_equal "authenticated", SecfooProbe::Context.detect_auth(sinatra_env)

    anon_env = { "REQUEST_METHOD" => "GET", "PATH_INFO" => "/users/8675309?token=x" }
    assert_equal "unknown", SecfooProbe::Context.extract_rack_route(anon_env)
    assert_equal "anonymous", SecfooProbe::Context.detect_auth(anon_env)
  end

  def test_watchlist_parses_rubygems_notation_and_hot_reloads
    Dir.mktmpdir do |dir|
      wl_path = File.join(dir, "watchlist.json")
      File.write(wl_path, JSON.generate({
        version: 1,
        generated_at: "2026-12-03T00:00:00Z",
        entries: [{
          finding_fingerprint: "fp-nokogiri",
          ecosystem: "RubyGems",
          package: "nokogiri",
          version: "1.13.0",
          granularity: "symbol",
          symbols: ["Nokogiri::XML::Document.parse", "ActiveRecord::Base#save!"]
        }]
      }))

      wl = SecfooProbe::Watchlist.new(wl_path, recheck_seconds: 0.05)
      added = wl.reload_if_needed(force: true)
      assert_equal 2, added.size
      t1 = wl.targets["Nokogiri::XML::Document.parse"]
      assert_equal :singleton, t1.kind
      assert_equal :parse, t1.method_name
      t2 = wl.targets["ActiveRecord::Base#save!"]
      assert_equal :instance, t2.kind
      assert_equal :save!, t2.method_name
    end
  end

  def test_middleware_captures_route_set_downstream
    downstream = lambda do |env|
      env["action_dispatch.route_uri_pattern"] = "/items/:id(.:format)"
      [200, {}, ["ok"]]
    end
    mw = SecfooProbe::Middleware.new(downstream)
    status, = mw.call("REQUEST_METHOD" => "GET", "PATH_INFO" => "/items/42")
    assert_equal 200, status
    assert_equal({ route: "unknown", auth: "unknown" }, SecfooProbe::Context.current)
  end
end
