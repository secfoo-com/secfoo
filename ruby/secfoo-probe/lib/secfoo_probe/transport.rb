# frozen_string_literal: true

require "ipaddr"
require "json"
require "net/http"
require "socket"
require "stringio"
require "uri"
require "zlib"

module SecfooProbe
  # #73 protocol transport client for the Ruby probe.
  module Transport
    PROTOCOL_VERSION = 1
    SOCKET_TIMEOUT_SECONDS = 1.0
    DIRECT_TIMEOUT_SECONDS = 0.2
    MAX_LINE_BYTES = 64 * 1024

    class TransportError < StandardError; end

    module_function

    def build_hello
      {
        type: "hello",
        protocol: PROTOCOL_VERSION,
        runtime: "ruby",
        runtime_version: RUBY_VERSION,
        probe_version: SecfooProbe::VERSION,
        pid: Process.pid,
        host: resolve_hostname
      }
    end

    def resolve_hostname
      env_host = ENV["HOSTNAME"].to_s.strip
      return env_host unless env_host.empty?

      Socket.gethostname
    rescue StandardError
      "localhost"
    end

    def encode_lines(messages)
      out = +""
      messages.each do |msg|
        line = JSON.generate(msg)
        next if line.bytesize >= MAX_LINE_BYTES

        out << line << "\n"
      end
      out
    end

    def from_config(config)
      addr = config.sensor_addr
      if addr.nil? || addr.empty?
        return FileTransport.new(config.events_out) if config.events_out && !config.events_out.empty?

        addr = Gem.win_platform? ? "npipe:////./pipe/secfoo-sensor" : "unix:///var/run/secfoo/sensor.sock"
      end

      if addr.start_with?("tcp://")
        TcpTransport.parse(addr, sensor_key: config.sensor_key)
      elsif addr.start_with?("unix://")
        UnixTransport.new(addr.delete_prefix("unix://"), sensor_key: config.sensor_key)
      elsif addr.start_with?("npipe://")
        NamedPipeTransport.new(addr.delete_prefix("npipe://"))
      elsif addr.start_with?("file://")
        FileTransport.new(addr.delete_prefix("file://"))
      elsif addr.start_with?("https://")
        DirectHttpsTransport.new(addr, config)
      else
        raise TransportError, "Unsupported SECFOO_SENSOR_ADDR scheme: #{addr}"
      end
    end

    class FileTransport
      def initialize(raw_path)
        @template = raw_path
        @path = expand_path(raw_path)
        @mutex = Mutex.new
      end

      def send_batch(events, _listener = nil)
        return true if events.empty?

        @mutex.synchronize do
          dir = File.dirname(@path)
          Dir.mkdir(dir) unless Dir.exist?(dir)
          payload = Transport.encode_lines(events)
          File.open(@path, File::WRONLY | File::APPEND | File::CREAT, 0o600) { |f| f.write(payload) }
        end
        true
      rescue StandardError
        false
      end

      def reopen
        FileTransport.new(@template)
      end

      def close; end

      private

      def expand_path(raw)
        p = raw.gsub("{pid}", Process.pid.to_s)
        p = p[1..] if Gem.win_platform? && p.start_with?("/") && p.length > 2 && p[2] == ":"
        p
      end
    end

    class BaseStreamTransport
      def initialize
        @sock = nil
        @buf = +""
        @mutex = Mutex.new
      end

      def send_batch(events, listener = nil)
        @mutex.synchronize do
          fresh = false
          if @sock.nil? || @sock.closed?
            @sock = open_socket
            fresh = true
          end
          if fresh
            hello_batch = [Transport.build_hello]
            hello_batch << { type: "auth", key: @sensor_key } if @sensor_key && !@sensor_key.empty?
            @sock.write(Transport.encode_lines(hello_batch))
          end
          @sock.write(Transport.encode_lines(events)) unless events.empty?
          @sock.flush
          drain_control(listener, fresh ? 0.1 : 0.0)
          true
        end
      rescue StandardError
        close
        false
      end

      def close
        s = @sock
        @sock = nil
        s&.close
      rescue StandardError
        nil
      end

      private

      def drain_control(listener, wait_seconds)
        return unless listener && @sock

        ready = IO.select([@sock], nil, nil, wait_seconds)
        return unless ready

        loop do
          chunk = @sock.read_nonblock(4096)
          @buf << chunk
          while (idx = @buf.index("\n"))
            line = @buf.slice!(0, idx + 1).strip
            dispatch_control(line, listener)
          end
          break unless IO.select([@sock], nil, nil, 0)
        end
      rescue IO::WaitReadable, EOFError, StandardError
        nil
      end

      def dispatch_control(line, listener)
        return if line.empty?

        msg = JSON.parse(line)
        return unless msg.is_a?(Hash)

        case msg["type"]
        when "welcome"
          listener.on_welcome(msg["flush_interval"]) if msg["flush_interval"]
        when "slow"
          listener.on_slow(msg["sample_every"]) if msg["sample_every"]
        end
      rescue StandardError
        nil
      end
    end

    class TcpTransport < BaseStreamTransport
      def self.parse(addr, sensor_key: nil)
        uri = URI.parse(addr)
        host = uri.host
        port = uri.port
        raise TransportError, "Invalid tcp:// address: #{addr}" if host.nil? || host.empty? || port.nil? || port <= 0

        ip = IPAddr.new(Socket.getaddrinfo(host, nil, Socket::AF_UNSPEC, Socket::SOCK_STREAM).first[3])
        unless ip.loopback?
          raise TransportError, "SECFOO_SENSOR_ADDR tcp:// must be loopback, got #{host}"
        end

        new(host, port, sensor_key: sensor_key)
      end

      def initialize(host, port, sensor_key: nil)
        super()
        @host = host
        @port = port
        @sensor_key = sensor_key
      end

      def reopen
        TcpTransport.new(@host, @port, sensor_key: @sensor_key)
      end

      private

      def open_socket
        Socket.tcp(@host, @port, connect_timeout: SOCKET_TIMEOUT_SECONDS)
      end
    end

    class UnixTransport < BaseStreamTransport
      def initialize(path, sensor_key: nil)
        super()
        @path = path
        @sensor_key = sensor_key
      end

      def reopen
        UnixTransport.new(@path, sensor_key: @sensor_key)
      end

      private

      def open_socket
        UNIXSocket.new(@path)
      end
    end

    class NamedPipeTransport
      def initialize(path)
        @path = path.tr("/", "\\")
        @mutex = Mutex.new
      end

      def send_batch(events, _listener = nil)
        @mutex.synchronize do
          File.open(@path, "r+b") do |pipe|
            pipe.write(Transport.encode_lines([Transport.build_hello] + events))
          end
        end
        true
      rescue StandardError
        false
      end

      def reopen
        NamedPipeTransport.new(@path)
      end

      def close; end
    end

    class DirectHttpsTransport
      def initialize(base_url, config)
        @base_url = base_url.chomp("/")
        @config = config
      end

      def send_batch(events, _listener = nil)
        return false if events.empty? || @config.api_key.nil? || @config.api_key.empty?

        query = URI.encode_www_form(
          project: @config.project.to_s,
          app: @config.app.to_s,
          env: @config.env.to_s
        )
        uri = URI.parse("#{@base_url}/api/runtime/v1/events?#{query}")
        plain = Transport.encode_lines(events)
        gz = StringIO.new
        Zlib::GzipWriter.wrap(gz) { |w| w.write(plain) }

        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = true
        http.open_timeout = DIRECT_TIMEOUT_SECONDS
        http.read_timeout = DIRECT_TIMEOUT_SECONDS

        req = Net::HTTP::Post.new(uri.request_uri)
        req["Content-Type"] = "application/x-ndjson"
        req["Content-Encoding"] = "gzip"
        req["Authorization"] = "Bearer #{@config.api_key}"
        req.body = gz.string

        res = http.request(req)
        res.code.to_i.between?(200, 299)
      rescue StandardError
        false
      end

      def reopen
        DirectHttpsTransport.new(@base_url, @config)
      end

      def close; end
    end
  end
end
