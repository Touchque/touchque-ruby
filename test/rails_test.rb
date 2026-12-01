# frozen_string_literal: true

require "test_helper"
require "hosted_login_test"
require "logger"
require "rails"
require "action_controller/railtie"
require "rack/test"
require "touchque/rack/relay"
require "touchque/rails/guard"
require "touchque/rails/hosted_login"
require "touchque/railtie"
require "touchque/testing"

TENANT = FakeTenant.new
WEBHOOK_EVENTS = []
TRANSFERS_RAN = []

class TouchqueTestApp < Rails::Application
  config.root = __dir__
  config.eager_load = false
  config.secret_key_base = "s" * 64
  config.logger = Logger.new(nil)
  config.hosts.clear
  config.action_controller.allow_forgery_protection = false
  config.touchque.api_key = "tq_test_key"
  config.touchque.api_secret = "test_secret"
  config.touchque.base_url = TestSupport::FakeApi.instance.base_url
  config.touchque.login = { domain: FakeTenant::ISSUER, client_id: FakeTenant::CLIENT, client_secret: "s3cret" }
end

class TransfersController < ActionController::Base
  include Touchque::Rails::Guard

  require_touchque "SEND_MONEY", only: :create, user: -> { request.headers["X-User"] }, details: -> { { "Amount" => params[:amount].to_s } }

  def create
    TRANSFERS_RAN << touchque_approval["requestId"]
    render json: { via: touchque_approval["confirmedVia"] }
  end
end

# require_touchque with error_body: the test sets the shape; the proc runs in the controller.
class ShapedTransfersController < ActionController::Base
  include Touchque::Rails::Guard

  class << self
    attr_accessor :shape, :refusals
  end

  require_touchque "SEND_MONEY", only: :create, user: -> { request.headers["X-User"] },
                                 error_body: lambda { |refusal|
                                   self.class.refusals << refusal
                                   self.class.shape.call(refusal)
                                 }

  def create
    render json: { ran: true }
  end
end

# Answers a guard result the test gives, the way require_touchque answers one.
class AnswersController < ActionController::Base
  include Touchque::Rails::Guard

  class << self
    attr_accessor :result, :error_body
  end

  def create
    touchque_render(self.class.result, self.class.error_body)
  end
end

# Risk-fit: the page's Device risk identification and passkeyCapable, one controller per option set.
class DeviceTransfersController < ActionController::Base
  include Touchque::Rails::Guard

  require_touchque "SEND_MONEY", only: :create, user: -> { "ada@acme.com" }

  def create
    render json: { amount: params[:amount] }
  end
end

class DeviceRequiredController < ActionController::Base
  include Touchque::Rails::Guard

  require_touchque "SEND_MONEY", only: :create, user: -> { "ada@acme.com" }, device_risk_required: true

  def create = head(:ok)
end

class DeviceOffController < ActionController::Base
  include Touchque::Rails::Guard

  require_touchque "SEND_MONEY", only: :create, user: -> { "ada@acme.com" }, device_risk: false, device_risk_required: true

  def create = head(:ok)
end

class DeviceOwnController < ActionController::Base
  include Touchque::Rails::Guard

  require_touchque "SEND_MONEY", only: :create, user: -> { "ada@acme.com" }, device_risk: -> { request.headers["X-Own-Device"] },
                                 passkey_capable: true

  def create = head(:ok)
end

class DeviceSilentController < ActionController::Base
  include Touchque::Rails::Guard

  require_touchque "SEND_MONEY", only: :create, user: -> { "ada@acme.com" }, silent_sign_in: true

  def create = head(:ok)
end

class WebhooksController < ActionController::Base
  include Touchque::Rails::Webhook

  verify_touchque_webhook

  def create
    WEBHOOK_EVENTS << touchque_webhook["event"]
    head :ok
  end
end

# A user store endpoint answers what it verified (the shared vectors carry past timestamps: no freshness check).
class UserStoreController < ActionController::Base
  include Touchque::Rails::Webhook

  verify_touchque_webhook tolerance_seconds: 0

  def create
    render json: touchque_webhook
  end
end

class AccountController < ActionController::Base
  include Touchque::Rails::HostedLogin

  before_action :require_touchque_sign_in

  def show
    render json: { email: touchque_session["user"]["email"] }
  end
end

TouchqueTestApp.initialize!
# What the Railtie left in Touchque.logger: the app set none.
LOGGER_AT_BOOT = Touchque.logger
Touchque.hosted_login = Touchque::HostedLogin.new(domain: FakeTenant::ISSUER, client_id: FakeTenant::CLIENT, client_secret: "s3cret", transport: TENANT.transport)
TouchqueTestApp.routes.draw do
  post "/transfer" => "transfers#create"
  post "/shaped" => "shaped_transfers#create"
  post "/answer" => "answers#create"
  post "/device/transfer" => "device_transfers#create"
  post "/device/required" => "device_required#create"
  post "/device/off" => "device_off#create"
  post "/device/own" => "device_own#create"
  post "/device/silent" => "device_silent#create"
  post "/webhooks/touchque" => "webhooks#create"
  post "/user-store" => "user_store#create"
  get "/account" => "account#show"
  Touchque::Rails.login_routes(self)
  mount Touchque::Rack::Relay.new(
    get_user_id: ->(req) { req.get_header("HTTP_X_USER") },
    get_login_user: ->(req) { req.get_header("HTTP_X_PASSWORD_OK") },
    on_authenticated: ->(_req, response, info) { response.add_header("Set-Cookie", "app_session=#{info["externalUsername"]}; Path=/; HttpOnly") }
  ) => "/touchque"
end

# The Rails integration (Railtie, guard, webhook and sign-in concerns) and the Rack relay
# in a small Rails app, against the fake API and an in-process fake tenant.
class RailsTest < FakeApiTest
  include Rack::Test::Methods

  def app
    TouchqueTestApp
  end

  def json
    JSON.parse(last_response.body)
  end

  def test_railtie_configures_the_client
    assert_equal "test_secret", Touchque.client.api_secret
    assert_equal FakeTenant::ISSUER, Touchque.login_options[:domain]
    assert Touchque.login_secret.length >= 32
  end

  def test_railtie_defaults_the_logger_to_rails_logger
    refute_nil LOGGER_AT_BOOT
    assert_same ::Rails.logger, LOGGER_AT_BOOT
  end

  def test_railtie_keeps_a_logger_the_app_set
    script = <<~RUBY
      require "logger"
      require "rails"
      require "action_controller/railtie"
      require "touchque"
      mine = Logger.new(nil)
      Touchque.logger = mine
      class LoggerApp < Rails::Application
        config.root = #{__dir__.dump}
        config.eager_load = false
        config.secret_key_base = "s" * 64
        config.logger = Logger.new(nil)
      end
      LoggerApp.initialize!
      print Touchque.logger.equal?(mine)
    RUBY
    out, status = Open3.capture2e(RbConfig.ruby, "-I", File.expand_path("../lib", __dir__), "-e", script)
    assert status.success?, out
    assert_equal "true", out
  end

  def test_require_touchque_runs_the_action_once_after_the_phone
    api.link("ada@acme.com")
    header "X-User", "ada@acme.com"
    post "/transfer", { amount: "250 EUR" }
    assert_equal [202, "waiting", "47"], [last_response.status, json["touchque"]["state"], json["touchque"]["number"]]
    assert_equal "no-store", last_response.headers["Cache-Control"]
    assert_equal [{ "label" => "Amount", "value" => "250 EUR" }], api.last_call["body"]["details"]
    token = json["token"]
    header Touchque::Guard::TOKEN_HEADER, token
    post "/transfer", { amount: "250 EUR" }
    assert_equal 202, last_response.status
    api.approve
    post "/transfer", { amount: "9999 EUR" }
    assert_equal 202, last_response.status
    post "/transfer", { amount: "250 EUR" }
    assert_equal [200, "DEVICE"], [last_response.status, json["via"]]
    header "X-User", nil
    header Touchque::Guard::TOKEN_HEADER, nil
    post "/transfer", { amount: "1" }
    assert_equal 401, last_response.status
    api.link("bo@acme.com")
    api.opts(frozen: true)
    header "X-User", "bo@acme.com"
    post "/transfer", { amount: "1" }
    assert_equal [423, "900"], [last_response.status, last_response.headers["Retry-After"]]
  end

  MISCONFIGURED = { "touchque" => { "state" => "blocked", "reason" => "misconfigured" },
                    "error" => { "code" => "misconfigured", "message" => "Two-factor approval is not configured correctly." } }.freeze
  UNAUTHENTICATED = { "touchque" => { "state" => "blocked", "reason" => "unauthenticated" },
                      "error" => { "code" => "unauthenticated", "message" => "Sign in first." } }.freeze

  # Runs the block like a deploy without TQ_API_KEY / TQ_API_SECRET; returns what Touchque.logger got.
  def without_keys
    saved = ENV.to_h.slice("TQ_API_KEY", "TQ_API_SECRET")
    ENV.delete("TQ_API_KEY")
    ENV.delete("TQ_API_SECRET")
    Touchque.configure(base_url: api.base_url)
    Touchque::Guard.unconfigured_logged = false
    lines = []
    Touchque.logger = Object.new.tap { |l| l.define_singleton_method(:error) { |m| lines << m } }
    yield
    lines
  ensure
    Touchque.logger = nil
    saved.each { |name, value| ENV[name] = value }
    Touchque.configure(api_key: "tq_test_key", api_secret: "test_secret", base_url: api.base_url)
  end

  def shaped(shape)
    ShapedTransfersController.shape = shape
    ShapedTransfersController.refusals = []
  end

  def test_missing_keys_answer_500_misconfigured_and_the_action_never_runs
    TRANSFERS_RAN.clear
    lines = without_keys do
      header "X-User", "ada@acme.com"
      2.times do
        post "/transfer", { amount: "250 EUR" }
        assert_equal [500, MISCONFIGURED], [last_response.status, json]
        assert_equal "no-store", last_response.headers["Cache-Control"]
        assert_match %r{\Aapplication/json}, last_response.headers["Content-Type"]
      end
      header "X-User", nil
      post "/transfer", { amount: "250 EUR" }
      assert_equal [401, UNAUTHENTICATED], [last_response.status, json]
    end
    assert_empty TRANSFERS_RAN, "the protected action must never run"
    assert_equal ["[Touchque] TQ_API_KEY and TQ_API_SECRET are not set: routes guarded by Touchque answer 500 misconfigured."], lines
  end

  def test_missing_keys_go_through_error_body
    shaped(->(r) { { error: r[:code], status: r[:status] } })
    without_keys do
      header "X-User", "ada@acme.com"
      post "/shaped"
      assert_equal [500, { "error" => "misconfigured", "status" => 500, "touchque" => MISCONFIGURED["touchque"] }], [last_response.status, json]
    end
  end

  def test_error_body_shapes_refusals_and_keeps_the_step
    shaped(->(r) { { message: r[:message], code: r[:code] } })
    api.link("shape@acme.com")
    header "X-User", "shape@acme.com"
    post "/shaped"
    assert_equal [202, "waiting"], [last_response.status, json["touchque"]["state"]]
    assert_empty ShapedTransfersController.refusals, "never called for a 202 step"
    header Touchque::Guard::TOKEN_HEADER, json["token"]
    api.reject
    post "/shaped"
    assert_equal 403, last_response.status
    assert_equal %w[message code touchque], json.keys, "no token is added"
    assert_equal ["The approval was rejected.", "rejected", "rejected"], [json["message"], json["code"], json["touchque"]["state"]]
    assert_equal "no-store", last_response.headers["Cache-Control"]
    assert_equal [403, "rejected"], ShapedTransfersController.refusals.last.values_at(:status, :code)

    # Status and headers stay: 423 with Retry-After.
    header Touchque::Guard::TOKEN_HEADER, nil
    api.opts(frozen: true)
    post "/shaped"
    assert_equal [423, "900"], [last_response.status, last_response.headers["Retry-After"]]
    assert_equal ["Too many rejected approvals. Try again later.", "frozen", 900], [json["message"], json["code"], json["touchque"]["retryAfter"]]
  end

  def test_error_body_hash_gets_the_step_and_the_sdks_key_wins
    shaped(->(_) { { error: "login_required", touchque: "mine" } })
    post "/shaped"
    assert_equal [401, { "error" => "login_required", "touchque" => UNAUTHENTICATED["touchque"] }], [last_response.status, json]
  end

  def test_error_body_non_hash_is_sent_as_it_is
    ["Sign in first", 42, %w[a b], [], nil].each do |value|
      shaped(->(_) { value })
      post "/shaped"
      assert_equal [401, JSON.generate(value)], [last_response.status, last_response.body]
      assert_match %r{\Aapplication/json}, last_response.headers["Content-Type"]
    end
  end

  def test_a_raising_error_body_is_logged_and_the_default_body_sent
    lines = []
    Touchque.logger = Object.new.tap { |l| l.define_singleton_method(:error) { |m| lines << m } }
    shaped(->(_) { raise "template missing" })
    post "/shaped"
    assert_equal [401, UNAUTHENTICATED], [last_response.status, json]
    assert_equal ["[Touchque] errorBody failed: template missing"], lines
  ensure
    Touchque.logger = nil
  end

  def test_answers_of_400_and_above_carry_the_state_headers
    # Even when error_body sends no "touchque" key, the headers carry the step.
    shaped(->(_) { "Sign in first" })
    post "/shaped"
    assert_equal [401, "blocked", "unauthenticated"], [last_response.status, last_response.headers["X-Touchque-State"], last_response.headers["X-Touchque-Reason"]]

    api.link("headers@acme.com")
    header "X-User", "headers@acme.com"
    post "/transfer", { amount: "1" }
    assert_equal 202, last_response.status
    assert_nil last_response.headers["X-Touchque-State"], "not on a 202 step"
    api.opts(frozen: true)
    post "/transfer", { amount: "1" }
    assert_equal [423, "frozen", "900"], [last_response.status, last_response.headers["X-Touchque-State"], last_response.headers["Retry-After"]]
    assert_nil last_response.headers["X-Touchque-Reason"], "no reason, no header"
  end

  def test_guard_response_is_what_require_touchque_and_the_relay_send
    api.link("answers@acme.com")
    waiting = Touchque::Guard.run(tq, "answers@acme.com", "LOGIN")
    api.reject
    rejected = Touchque::Guard.run(tq, "answers@acme.com", "LOGIN", token: waiting[:body]["token"])
    api.opts(rateLimited: true)
    limited = Touchque::Guard.run(tq, "answers@acme.com", "LOGIN")
    api.opts(rateLimited: false)
    misconfigured = Touchque::Guard.run(tq, "answers@acme.com", "NO_SUCH_ACTION")
    results = [waiting, rejected, limited, misconfigured]
    assert_equal [202, 403, 429, 500], results.map { |r| r[:status] }

    error_bodies = { "no error_body" => nil, "a hash" => ->(r) { { message: r[:message], touchque: "mine" } },
                     "a string" => ->(r) { r[:message] }, "nil" => ->(_) {} }
    handler = Touchque::RelayHandler.new(tq, get_user_id: ->(_) {}, get_login_user: ->(_) {}, rate_limit: false)
    results.each do |result|
      error_bodies.each do |name, error_body|
        status, headers, body = Touchque::Guard.response(result, error_body: error_body)
        AnswersController.result = result
        AnswersController.error_body = error_body
        post "/answer"
        assert_equal [status, body], [last_response.status, last_response.body], "#{status}, #{name}"
        headers.each { |h, value| assert_equal value, last_response.headers[h], "#{status}, #{name}: #{h}" }
        %w[retry-after x-touchque-state x-touchque-reason].each do |h|
          assert_equal headers.key?(h), last_response.headers.key?(h), "#{status}, #{name}: #{h}"
        end
      end
      status, headers, body = Touchque::Guard.response(result)
      relayed = handler.send(:guard_response, result)
      assert_equal [status, JSON.parse(body), headers.except("content-type").to_a], [relayed.status, relayed.body, relayed.headers]
    end
  end

  # FakeTouchque in a Rails request test: no network, the test plays the phone.

  def test_fake_touchque_plays_the_phone_for_require_touchque
    TRANSFERS_RAN.clear
    Touchque::Testing::FakeTouchque.new.install do |fake|
      header "X-User", "fake@acme.com"
      post "/transfer", { amount: "5 EUR" }
      assert_equal [202, "waiting"], [last_response.status, json["touchque"]["state"]]
      header Touchque::Guard::TOKEN_HEADER, json["token"]
      post "/transfer", { amount: "5 EUR" }
      assert_equal 202, last_response.status
      fake.approve
      post "/transfer", { amount: "5 EUR" }
      assert_equal [200, "DEVICE"], [last_response.status, json["via"]]
      assert_equal [fake.requests.last["id"]], TRANSFERS_RAN
      assert_equal [{ "label" => "Amount", "value" => "5 EUR" }], fake.requests.last["details"]
      assert_empty api.calls, "nothing reached the network"
    end
    assert_equal "test_secret", Touchque.client.api_secret, "the app's client is back"
  end

  def test_fake_touchque_behind_the_rack_relay
    fake = Touchque::Testing::FakeTouchque.new
    relay = Touchque::Rack::Relay.new(client: fake, get_user_id: ->(_) {}, get_login_user: ->(_) { "relay@acme.com" })
    status, _, first = relay_login(relay)
    assert_equal [202, "waiting"], [status, first["touchque"]["state"]]
    fake.approve
    status, _, done = relay_login(relay, first["token"])
    assert_equal [200, "success"], [status, done["status"]]

    # Without get_login_user a user with no phone gets no linking QR, and the reason.
    fake.unlink("nophone@acme.com")
    pre_auth = Touchque::Rack::Relay.new(client: fake, get_user_id: ->(_) {}, rate_limit: false)
    env = Rack::MockRequest.env_for("/login", method: "POST", input: JSON.generate({ externalUsername: "nophone@acme.com" }),
                                              "CONTENT_TYPE" => "application/json")
    status, headers, body = pre_auth.call(env)
    assert_equal [202, { "state" => "enroll", "reason" => "enrollment_off" }, nil],
                 [status, JSON.parse(body.join)["touchque"], headers["x-touchque-state"]]
  end

  # The relay's POST /login for +user+ (behind the password step, so it offers the linking QR).
  def login_relay(user, per_user)
    Touchque::Rack::Relay.new(client: tq, get_user_id: ->(_) { user }, get_login_user: ->(_) { user }, rate_limit: { per_user: per_user, per_ip: 100 })
  end

  def relay_login(relay, token = nil)
    env = Rack::MockRequest.env_for("/login", method: "POST", input: "{}", "CONTENT_TYPE" => "application/json")
    env["HTTP_X_TOUCHQUE_TOKEN"] = token if token
    status, headers, body = relay.call(env)
    [status, headers, JSON.parse(body.join)]
  end

  def pushes_for(user) = api.calls.count { |c| c["path"] == "/login/request" && c["body"]["externalUsername"] == user }

  def test_relay_charges_enroll_token_replays_after_linking
    relay = login_relay("replayed@acme.com", 5)
    _, _, first = relay_login(relay)
    assert_equal "enroll", first["touchque"]["state"]
    api.link("replayed@acme.com")
    before = pushes_for("replayed@acme.com")
    # While the QR is up the old token is a poll; each start it makes is charged like a new attempt.
    replies = Array.new(12) { relay_login(relay, first["token"]) }
    assert_equal [202] * 4 + [429] * 8, replies.map(&:first)
    assert_equal "RATE_LIMITED", replies.last[2]["error"]
    assert replies.last[1]["retry-after"].to_i.positive?
    assert_equal 4, pushes_for("replayed@acme.com") - before, "the first attempt and 4 replays fill the budget of 5"
  end

  def test_relay_never_charges_polls_that_keep_the_qr
    relay = login_relay("keeper@acme.com", 2)
    token = relay_login(relay)[2]["token"]
    10.times do |i|
      status, _, body = relay_login(relay, token)
      assert_equal [202, nil], [status, body["touchque"]["enroll"]], "poll #{i}"
    end
    # The budget of 2 is still 1 used: the poll that pushes once the phone is linked passes.
    api.link("keeper@acme.com")
    status, _, body = relay_login(relay, token)
    assert_equal [202, "waiting"], [status, body["touchque"]["state"]]
  end

  def test_relay_charges_an_enroll_qr_renewal_at_the_margin
    api.opts(secretTtlMs: 10_000) # inside the 15 s margin from the start
    relay = login_relay("renewer@acme.com", 2)
    first = relay_login(relay)[2]
    status, _, renewed = relay_login(relay, first["token"])
    assert_equal [202, "data:image/png;base64,QR2-renewer@acme.com"], [status, renewed["touchque"]["enroll"]["qrCodeDataUrl"]]
    status, _, again = relay_login(relay, renewed["token"])
    assert_equal [429, "RATE_LIMITED"], [status, again["error"]]
  end

  # Where the first-time QR was asked for: it names the browser the push names, from the same
  # address (Rack::Request#ip in the relay, request.remote_ip in Rails), trusted proxies and all.
  # [REMOTE_ADDR, X-Forwarded-For, the address Rack::Request#ip gives, the one request.remote_ip gives]
  PROXIES = [
    # Straight from the browser.
    ["203.0.113.7", nil, "203.0.113.7", "203.0.113.7"],
    # Behind a trusted proxy (a private address).
    ["10.0.0.2", "198.51.100.23", "198.51.100.23", "198.51.100.23"],
    # Rack reads X-Forwarded-For only from a trusted proxy; Rails takes its rightmost untrusted entry.
    ["203.0.113.7", "198.51.100.99", "203.0.113.7", "198.51.100.99"],
    # Never the leftmost entry: the address the trusted proxy saw.
    ["10.0.0.2", "192.0.2.66, 198.51.100.23", "198.51.100.23", "198.51.100.23"]
  ].freeze
  BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"

  def bodies(path) = api.calls.select { |c| c["path"] == path }.map { |c| c["body"] }

  def test_relay_enroll_start_and_login_name_the_browser_the_push_names
    PROXIES.each_with_index do |(remote, forwarded, expected, _), i|
      user = "relay-proxy#{i}@acme.com"
      relay = Touchque::Rack::Relay.new(client: tq, get_user_id: ->(_) { user }, get_login_user: ->(_) { user }, rate_limit: false)
      request = lambda do |path|
        env = Rack::MockRequest.env_for(path, method: "POST", input: "{}", "CONTENT_TYPE" => "application/json",
                                              "REMOTE_ADDR" => remote, "HTTP_USER_AGENT" => BROWSER_UA)
        env["HTTP_X_FORWARDED_FOR"] = forwarded if forwarded
        relay.call(env)[0]
      end
      assert_equal 200, request.call("/enroll/start")
      assert_equal({ "externalUsername" => user, "clientIp" => expected, "userAgent" => BROWSER_UA }, bodies("/auth/generate-secret").last, remote)
      # POST /login with that QR up: the push (refused, no phone yet) and the new QR (reset) in one request.
      assert_equal 202, request.call("/login")
      login = bodies("/login/request").last
      assert_equal [user, expected, BROWSER_UA], login.values_at("externalUsername", "clientIp", "userAgent"), remote
      assert_equal login.slice("clientIp", "userAgent"), bodies("/auth/secret/reset").last.slice("clientIp", "userAgent"), remote
    end

    # No address at all: neither request names one.
    nobody = ->(_) { "relay-none@acme.com" }
    relay = Touchque::Rack::Relay.new(client: tq, get_user_id: nobody, get_login_user: nobody, rate_limit: false)
    %w[/enroll/start /login].each do |path|
      env = Rack::MockRequest.env_for(path, method: "POST", input: "{}", "CONTENT_TYPE" => "application/json")
      env.delete("REMOTE_ADDR")
      relay.call(env)
    end
    assert_equal [{ "externalUsername" => "relay-none@acme.com" }], bodies("/auth/generate-secret").last(1)
    assert_equal({ "externalUsername" => "relay-none@acme.com" }, bodies("/auth/secret/reset").last)
    refute bodies("/login/request").last.key?("clientIp")
  end

  def test_require_touchque_names_the_browser_the_push_names_with_the_first_time_qr
    PROXIES.each_with_index do |(remote, forwarded, _, expected), i|
      header "X-User", "rails-proxy#{i}@acme.com"
      header "User-Agent", BROWSER_UA
      header "X-Forwarded-For", forwarded # nil: none
      post "/transfer", { amount: "1" }, { "REMOTE_ADDR" => remote }
      assert_equal [202, "enroll"], [last_response.status, json["touchque"]["state"]], remote
      login = bodies("/login/request").last
      assert_equal [expected, BROWSER_UA], login.values_at("clientIp", "userAgent"), remote
      assert_equal({ "externalUsername" => "rails-proxy#{i}@acme.com", "clientIp" => expected, "userAgent" => BROWSER_UA },
                   bodies("/auth/generate-secret").last, remote)
    end
    # What the phone shows for the last of them.
    ctx = tq.auth.validate_secret("S")["setupContext"]
    assert_equal ["198.51.100.23", "New York", "Firefox", "Windows"], [ctx.ip, ctx.location.city, ctx.device.browser, ctx.device.os]
  end

  def test_relay_guard_answers_carry_the_state_headers
    api.link("refused@acme.com")
    api.opts(blocked: "geo_policy")
    status, headers, = relay_login(login_relay("refused@acme.com", 5))
    assert_equal [403, "blocked", "geo_policy", "no-store"], [status, headers["x-touchque-state"], headers["x-touchque-reason"], headers["cache-control"]]
  end

  def test_relay_login_with_a_first_factor
    api.link("cy@acme.com")
    post "/touchque/login", JSON.generate({ externalUsername: "attacker@evil.com" }), "CONTENT_TYPE" => "application/json"
    assert_equal 401, last_response.status
    header "X-Password-Ok", "cy@acme.com"
    post "/touchque/login", JSON.generate({ externalUsername: "attacker@evil.com" }), "CONTENT_TYPE" => "application/json"
    assert_equal 202, last_response.status
    assert_equal "cy@acme.com", api.last_call["body"]["externalUsername"]
    token = json["token"]
    api.approve
    header Touchque::Guard::TOKEN_HEADER, token
    post "/touchque/login", "{}", "CONTENT_TYPE" => "application/json"
    assert_equal [200, "success"], [last_response.status, json["status"]]
    assert_includes Array(last_response.headers["set-cookie"]).join("\n"), "app_session=cy@acme.com"
    header Touchque::Guard::TOKEN_HEADER, nil
    header "X-User", "cy@acme.com"
    get "/touchque/enroll/status"
    assert_equal({ "linked" => true, "used" => true, "deviceId" => "dev-1" }, json)
    post "/touchque/passkey/register/options", "{}", "CONTENT_TYPE" => "application/json"
    assert_equal 202, last_response.status
    assert_equal "PASSKEY_ENROLL", api.last_call["body"]["type"]
    post "/touchque/nope"
    assert_equal 404, last_response.status
  end

  def test_relay_rate_limits_and_keeps_offline_off_without_a_first_factor
    api.link("dee@acme.com")
    relay = Touchque::Rack::Relay.new(client: tq, get_user_id: ->(_) {}, rate_limit: { per_user: 2, per_ip: 100 })
    env = ->(path, body) { Rack::MockRequest.env_for(path, method: "POST", input: JSON.generate(body), "CONTENT_TYPE" => "application/json") }
    assert_equal 403, relay.call(env.call("/offline/challenge", { externalUsername: "dee@acme.com" }))[0]
    assert_equal 202, relay.call(env.call("/login", { externalUsername: "dee@acme.com" }))[0]
    assert_equal 202, relay.call(env.call("/login", { externalUsername: "dee@acme.com" }))[0]
    status, headers, = relay.call(env.call("/login", { externalUsername: "dee@acme.com" }))
    assert_equal 429, status
    assert headers["retry-after"].to_i.positive?
    assert_equal 401, relay.call(env.call("/enroll/start", {}))[0]
  end

  def test_relay_refuses_a_malformed_credential_id
    relay = Touchque::Rack::Relay.new(client: tq, get_user_id: ->(_) { "dee@acme.com" }, get_login_user: ->(_) {})
    env = Rack::MockRequest.env_for("/passkey/credentials/x", method: "DELETE")
    env["PATH_INFO"] = "/passkey/credentials/%zz"
    status, _, body = relay.call(env)
    assert_equal [400, { "error" => "invalid_credential_id" }], [status, JSON.parse(body.join)]
  end

  def test_rack_relay_loads_without_rails
    script = 'require "touchque"; abort "Rails is loaded" if defined?(Rails); print Touchque::Rack::Relay.name'
    out, status = Open3.capture2e(RbConfig.ruby, "-I", File.expand_path("../lib", __dir__), "-e", script)
    assert status.success?, out
    assert_equal "Touchque::Rack::Relay", out
  end

  def test_webhook_controller_verifies_and_skips_replays
    WEBHOOK_EVENTS.clear
    payload = { "event" => "APPROVAL_REVOKED", "requestId" => "r1", "timestamp" => Time.now.utc.iso8601(3), "jti" => "jti-77-#{SecureRandom.hex(4)}" }
    sig = Touchque::Util.hmac_hex("test_secret", Touchque::Resources::Webhook.canonicalize(JSON.generate(payload)))
    deliver = ->(signature) { post "/webhooks/touchque", JSON.generate(payload), "CONTENT_TYPE" => "application/json", "HTTP_X_SIGNATURE" => signature }
    deliver.call(sig)
    assert_equal 200, last_response.status
    deliver.call(sig)
    assert_equal [200, true], [last_response.status, json["duplicate"]]
    deliver.call("0" * 64)
    assert_equal 401, last_response.status
    assert_equal ["APPROVAL_REVOKED"], WEBHOOK_EVENTS
  end

  # The user store requests Touchque sends (fixtures/user-store-vectors.json), through Rails: raw_post is binary, a
  # lone surrogate in a password comes back as U+FFFD (so the payload renders as JSON), a tampered body answers 401.
  def test_user_store_endpoint_verifies_the_shared_vectors
    vectors = TestSupport.fixture("user-store-vectors.json")["vectors"].select { |v| v["secret"] == "test_secret" }
    refute_empty vectors
    vectors.each do |v|
      post "/user-store", v["body"], "CONTENT_TYPE" => "application/json", "HTTP_X_SIGNATURE" => v["x_signature"]
      assert_equal (v["valid"] ? [200, v["expected_payload"]] : [401, { "error" => "invalid_signature" }]), [last_response.status, json], v["name"]
    end
  end

  def test_hosted_login_signs_in_with_encrypted_cookies
    get "/account"
    assert_equal 302, last_response.status
    assert_equal "/login?returnTo=%2Faccount", URI.parse(last_response.location).request_uri
    get "/login", { returnTo: "/account" }
    assert_equal 302, last_response.status
    authorize = last_response.location
    assert_equal "http://example.org/callback", Touchque::HostedLogin.params_of(authorize)["redirect_uri"]
    code, state = TENANT.authorize(authorize)
    get "/callback", { code: code, state: state }
    assert_equal [302, "/account"], [last_response.status, URI.parse(last_response.location).path]
    get "/account"
    assert_equal [200, "a@acme.test"], [last_response.status, json["email"]]
    get "/logout"
    assert last_response.location.start_with?("#{FakeTenant::ISSUER}/oidc/logout?client_id=client-123&id_token_hint=")
    get "/account"
    assert_equal 302, last_response.status
    get "/callback", { code: "x", state: "y" }
    assert_equal 400, last_response.status
  end

  def test_hosted_login_callback_checks_iss
    # RFC 9207: the callback passes iss on; a foreign or empty one is refused, the tenant's own is taken.
    ["https://evil", ""].each do |iss|
      get "/login"
      code, state = TENANT.authorize(last_response.location)
      get "/callback", { code: code, state: state, iss: iss }
      assert_equal [400, "issuer_mismatch"], [last_response.status, json["error"]], iss
    end
    get "/login"
    code, state = TENANT.authorize(last_response.location)
    get "/callback", { code: code, state: state, iss: FakeTenant::ISSUER }
    assert_equal 302, last_response.status
    get "/account"
    assert_equal [200, "a@acme.test"], [last_response.status, json["email"]]
  end

  # ── risk-fit: the page's Device risk identification, the silent-check link, passkeyCapable ──

  def device_pushes = api.calls.select { |c| c["path"] == "/login/request" }.map { |c| c["body"] }

  def test_require_touchque_forwards_the_param_over_the_header_and_polls_send_nothing
    api.link("ada@acme.com")
    header Touchque::Guard::DEVICE_HEADER, "dre_header"
    post "/device/transfer", { amount: "5", touchque_request_id: "dre_form" }
    assert_equal 202, last_response.status
    assert_equal "dre_form", device_pushes[0]["deviceRiskRequestId"]
    refute device_pushes[0].key?("passkeyCapable")
    token = json["token"]
    header Touchque::Guard::TOKEN_HEADER, token
    post "/device/transfer", { amount: "5", touchque_request_id: "dre_form" }
    assert_equal 1, device_pushes.size
    header Touchque::Guard::TOKEN_HEADER, nil
    post "/device/transfer", JSON.generate({ touchque_request_id: "dre_json" }), "CONTENT_TYPE" => "application/json"
    post "/device/transfer", { amount: "5" }
    header Touchque::Guard::DEVICE_HEADER, nil
    post "/device/transfer", { touchque_request_id: "dre_#{"x" * 80}" }
    post "/device/transfer", { amount: "5" }
    assert_equal ["dre_json", "dre_header", "dre_#{"x" * 60}"], device_pushes[1..3].map { |b| b["deviceRiskRequestId"] }
    refute device_pushes[4].key?("deviceRiskRequestId")

    # The action still reads its params.
    api.approve(api.requests[0]["id"])
    header Touchque::Guard::TOKEN_HEADER, token
    post "/device/transfer", { amount: "5", touchque_request_id: "dre_form" }
    assert_equal [200, "5"], [last_response.status, json["amount"]]
  end

  def test_require_touchque_device_risk_required_false_own_source_and_passkey_capable
    api.link("ada@acme.com")
    post "/device/required", { amount: "5" }
    header Touchque::Guard::DEVICE_HEADER, "dre_header"
    post "/device/off", { touchque_request_id: "dre_form" }
    header "X-Own-Device", "dre_own"
    post "/device/own", { touchque_request_id: "dre_form" }
    assert_equal "", device_pushes[0]["deviceRiskRequestId"]
    refute device_pushes[1].key?("deviceRiskRequestId")
    assert_equal ["dre_own", true], device_pushes[2].values_at("deviceRiskRequestId", "passkeyCapable")
  end

  def test_require_touchque_silent_check_carries_it_and_the_push_names_the_check_as_its_parent
    api.link("ada@acme.com")
    header Touchque::Guard::BROWSER_HEADER, "proof-1"
    post "/device/silent", { touchque_request_id: "dre_form" }
    assert_equal 202, last_response.status
    assert_equal ["dre_form", "proof-1"], api.last_check.values_at("deviceRiskRequestId", "browserProof")
    push = device_pushes[0]
    assert_equal "dre_form", push["deviceRiskRequestId"]
    assert push["parentCorrelationId"].is_a?(String)
    assert_equal push["parentCorrelationId"], api.requests[0]["parentCorrelationId"], "the API took it: parked for the same user"
  end

  def device_relay_call(relay, path, body, headers = {})
    env = Rack::MockRequest.env_for(path, method: "POST", input: JSON.generate(body), "CONTENT_TYPE" => "application/json")
    headers.each { |name, value| env["HTTP_#{name.upcase.tr("-", "_")}"] = value }
    env["REMOTE_ADDR"] = "203.0.113.9"
    status, _, out = relay.call(env)
    [status, JSON.parse(out.join)]
  end

  def test_relay_login_forwards_the_json_field_over_the_header_says_passkey_capable_and_polls_send_nothing
    api.link("eve@acme.com")
    relay = Touchque::Rack::Relay.new(client: tq, get_user_id: ->(_) {}, get_login_user: ->(_) { "eve@acme.com" }, rate_limit: false)
    status, first = device_relay_call(relay, "/login", { touchque_request_id: "dre_body" }, "X-Touchque-Device" => "dre_header")
    assert_equal 202, status
    assert_equal ["dre_body", true], device_pushes[0].values_at("deviceRiskRequestId", "passkeyCapable")
    device_relay_call(relay, "/login", { touchque_request_id: "dre_body" }, "X-Touchque-Token" => first["token"])
    assert_equal 1, device_pushes.size
    device_relay_call(relay, "/login", {}, "X-Touchque-Device" => "dre_header")
    device_relay_call(relay, "/login", {})
    assert_equal "dre_header", device_pushes[1]["deviceRiskRequestId"]
    refute device_pushes[2].key?("deviceRiskRequestId")
  end

  def test_relay_device_risk_required_false_own_source_cut_and_silent_link
    api.link("eve@acme.com")
    make = ->(**o) { Touchque::Rack::Relay.new(client: tq, get_user_id: ->(_) {}, get_login_user: ->(_) { "eve@acme.com" }, rate_limit: false, **o) }
    device_relay_call(make.call(device_risk_required: true), "/login", {})
    device_relay_call(make.call(device_risk: false, device_risk_required: true), "/login", { touchque_request_id: "dre_body" })
    device_relay_call(make.call, "/login", { touchque_request_id: "dre_#{"z" * 90}" })
    device_relay_call(make.call(device_risk: ->(req) { req.get_header("HTTP_X_OWN_DEVICE") }), "/login", { touchque_request_id: "dre_body" },
                      "X-Own-Device" => "dre_own")
    device_relay_call(make.call(silent_sign_in: true), "/login", { touchque_request_id: "dre_body" }, "X-Touchque-Browser" => "proof-1")
    assert_equal "", device_pushes[0]["deviceRiskRequestId"]
    refute device_pushes[1].key?("deviceRiskRequestId")
    assert_equal "dre_#{"z" * 60}", api.requests[2]["deviceRiskRequestId"]
    assert_equal "dre_own", device_pushes[3]["deviceRiskRequestId"]
    assert_equal "dre_body", api.last_check["deviceRiskRequestId"]
    assert device_pushes[4]["parentCorrelationId"].is_a?(String)
    assert_equal device_pushes[4]["parentCorrelationId"], api.requests[4]["parentCorrelationId"]
  end

  def test_relay_risk_unavailable_is_503_unavailable_with_retry_after_and_case_code
    api.link("eve@acme.com")
    api.opts(riskUnavailable: true)
    relay = Touchque::Rack::Relay.new(client: tq, get_user_id: ->(_) {}, get_login_user: ->(_) { "eve@acme.com" }, rate_limit: false)
    env = Rack::MockRequest.env_for("/login", method: "POST", input: "{}", "CONTENT_TYPE" => "application/json")
    status, headers, out = relay.call(env)
    assert_equal 503, status
    assert_equal "30", headers["retry-after"]
    assert_equal({ "state" => "blocked", "reason" => "unavailable", "retryAfter" => 30, "caseCode" => "REF-USE" }, JSON.parse(out.join)["touchque"])
  end

  def test_relay_passkey_sign_in_forwards_it_with_address_and_browser_and_the_offline_qr_forwards_nothing
    api.link("eve@acme.com")
    credential = api.passkey("eve@acme.com")
    relay = Touchque::Rack::Relay.new(client: tq, get_user_id: ->(_) {}, get_login_user: ->(_) { "eve@acme.com" }, rate_limit: false)
    attempt = device_relay_call(relay, "/passkey/authenticate/options", {})[1]["attemptId"]
    status, = device_relay_call(relay, "/passkey/authenticate/verify",
                                { attemptId: attempt, response: { id: credential }, touchque_request_id: "dre_body" }, "User-Agent" => "UA/1")
    assert_equal 200, status
    verify = api.last_body("/webauthn/authenticate/primary/verify")
    assert_equal ["dre_body", "203.0.113.9", "UA/1"], verify.values_at("deviceRiskRequestId", "clientIp", "userAgent")
    device_relay_call(relay, "/offline/challenge", { touchque_request_id: "dre_body" })
    refute api.last_body("/offline/challenge").key?("deviceRiskRequestId")
  end

  def test_offline_challenge_and_verify_totp_send_passkey_capable_only_when_true
    api.link("eve@acme.com")
    tq.offline.challenge("eve@acme.com", passkey_capable: true)
    assert_equal true, api.last_body("/offline/challenge")["passkeyCapable"]
    tq.offline.challenge("eve@acme.com")
    refute api.last_body("/offline/challenge").key?("passkeyCapable")
    tq.offline.verify_totp("eve@acme.com", "ABCDEFG", passkey_capable: true)
    assert_equal true, api.last_body("/offline/totp/verify")["passkeyCapable"]
    tq.offline.verify_totp("eve@acme.com", "ABCDEFG")
    refute api.last_body("/offline/totp/verify").key?("passkeyCapable")
  end

  def test_client_start_passes_the_risk_fit_fields_on
    api.link("eve@acme.com")
    tq.start("LOGIN", "eve@acme.com", device_risk_request_id: "", passkey_capable: true, parent_correlation_id: "chk_not_parked_123")
    assert_equal ["", true, "chk_not_parked_123"], device_pushes[0].values_at("deviceRiskRequestId", "passkeyCapable", "parentCorrelationId")
    assert_nil api.requests[0]["parentCorrelationId"], "not one of the user's checks: ignored"
  end
end
