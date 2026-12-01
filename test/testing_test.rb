# frozen_string_literal: true

require "test_helper"
require "touchque/testing"

# Touchque::Testing::FakeTouchque: the real guard against an API answered in memory (no
# network, no keys, no Node.js).
class TestingTest < Minitest::Test
  FakeTouchque = Touchque::Testing::FakeTouchque

  def run_guard(tq, user, token: nil, action: "SEND_MONEY", **options)
    Touchque::Guard.run(tq, user, action, token: token, **options)
  end

  def step(res) = res[:body]["touchque"]
  def token(res) = res[:body]["token"]

  def test_a_push_runs_once_after_the_phone_approves
    tq = FakeTouchque.new
    assert_kind_of Touchque::Client, tq
    first = run_guard(tq, "jane@acme.com", details: { "Amount" => "5 EUR" })
    assert_equal [202, "waiting", "K7P-2QX"], [first[:status], step(first)["state"], step(first)["caseCode"]]
    poll = run_guard(tq, "jane@acme.com", token: token(first), details: { "Amount" => "5 EUR" })
    assert_equal 202, poll[:status]
    # The request keeps its expiry and answers it on each status check: polls carry it.
    assert_equal tq.requests.last["expiresAt"], step(first)["expiresAt"]
    assert_equal tq.requests.last["expiresAt"], tq.login.status(step(first)["requestId"])["expiresAt"]
    assert_equal step(first)["expiresAt"], step(poll)["expiresAt"]

    assert_equal step(first)["requestId"], tq.approve
    done = run_guard(tq, "jane@acme.com", token: token(first), details: { "Amount" => "5 EUR" })
    assert_equal [200, "jane@acme.com", "push"], [done[:status], done[:approved]["user"], done[:approved]["assurance"]["method"]]
    replay = run_guard(tq, "jane@acme.com", token: token(first), details: { "Amount" => "5 EUR" })
    assert_equal [408, "already_used"], [replay[:status], step(replay)["reason"]]

    request = tq.requests.last
    assert_equal ["jane@acme.com", "SEND_MONEY", [{ "label" => "Amount", "value" => "5 EUR" }], "CONFIRMED"],
                 request.values_at("user", "type", "details", "status")
    assert_equal ["POST /login/request", "GET /login/status/#{request["id"]}"], tq.calls.first(2).map { |c| "#{c["method"]} #{c["path"]}" }
  end

  def test_reject_expire_number_match_and_passkey
    tq = FakeTouchque.new(number_match: true)
    first = run_guard(tq, "bo@acme.com")
    assert_equal "47", step(first)["number"]
    tq.reject
    assert_equal [403, "rejected"], run_guard(tq, "bo@acme.com", token: token(first)).then { |r| [r[:status], step(r)["state"]] }

    second = run_guard(tq, "bo@acme.com")
    tq.expire(step(second)["requestId"])
    assert_equal 408, run_guard(tq, "bo@acme.com", token: token(second))[:status]

    third = run_guard(tq, "bo@acme.com")
    tq.approve(via: "WEBAUTHN")
    passkey = run_guard(tq, "bo@acme.com", token: token(third))
    assert_equal ["passkey", true], passkey[:approved]["assurance"].values_at("method", "phishingResistant")
    assert_raises(ArgumentError) { tq.approve("no-such-request") }
    assert_raises(ArgumentError) { FakeTouchque.new.approve }
  end

  def test_auto_approve
    tq = FakeTouchque.new(auto_approve: true)
    first = run_guard(tq, "auto@acme.com")
    assert_equal 202, first[:status], "the first request still answers the step"
    assert_equal 200, run_guard(tq, "auto@acme.com", token: token(first))[:status]
  end

  def test_the_first_time_qr_until_the_phone_links
    tq = FakeTouchque.new.unlink("new@acme.com")
    refute tq.linked?("new@acme.com")
    first = run_guard(tq, "new@acme.com")
    assert_equal ["data:image/png;base64,QR1-new@acme.com", ["r1"]], step(first)["enroll"].values_at("qrCodeDataUrl", "recoveryCodes")
    from = tq.calls.size
    keep = run_guard(tq, "new@acme.com", token: token(first))
    assert_equal ["enroll", nil], [step(keep)["state"], step(keep)["enroll"]]
    assert_equal ["GET /users/new%40acme.com"], tq.calls.drop(from).map { |c| "#{c["method"]} #{c["path"]}" }

    tq.link("new@acme.com") # the phone scanned the QR
    assert_equal "waiting", step(run_guard(tq, "new@acme.com", token: token(keep)))["state"]

    # Nobody has a phone; a QR about to expire is renewed with new recovery codes.
    nobody = FakeTouchque.new(linked: false)
    nobody.secret_ttl_ms = 10_000
    qr = run_guard(nobody, "late@acme.com")
    renewed = run_guard(nobody, "late@acme.com", token: token(qr))
    assert_equal ["data:image/png;base64,QR2-late@acme.com", ["r2"]], step(renewed)["enroll"].values_at("qrCodeDataUrl", "recoveryCodes")
    off = run_guard(nobody, "late@acme.com", enroll: false)
    assert_equal({ "state" => "enroll", "reason" => "enrollment_off" }, step(off))
  end

  SAFARI_IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) " \
                  "Version/18.1 Mobile/15E148 Safari/604.1"

  def test_first_time_qrs_keep_where_they_were_asked_for
    tq = FakeTouchque.new.unlink("qr@acme.com")
    first = run_guard(tq, "qr@acme.com", ip: "203.0.113.7", user_agent: SAFARI_IPHONE)
    assert_equal "data:image/png;base64,QR1-qr@acme.com", step(first)["enroll"]["qrCodeDataUrl"], "the answer is unchanged"
    generate = tq.calls.find { |c| c["path"] == "/auth/generate-secret" }["body"]
    assert_equal({ "externalUsername" => "qr@acme.com", "clientIp" => "203.0.113.7", "userAgent" => SAFARI_IPHONE }, generate)
    setup = tq.setups.last
    assert_equal ["qr@acme.com", "S1", "203.0.113.7", SAFARI_IPHONE, step(first)["enroll"]["expiresAt"]],
                 setup.values_at("user", "secret", "clientIp", "userAgent", "expiresAt")

    res = tq.auth.validate_secret("S1")
    assert_equal [true, "qr@acme.com", "int-1", "Fake workspace"],
                 [res["valid"], res["externalUsername"], res["integrationId"], res["integration"]["companyName"]]
    ctx = res["setupContext"]
    assert_instance_of Touchque::SetupContext, ctx
    assert_equal({ "ip" => "203.0.113.7", "location" => { "city" => "Berlin", "country" => "Germany", "countryCode" => "DE" },
                   "device" => { "browser" => "Safari", "os" => "iOS", "model" => "iPhone" },
                   "requestedAt" => setup["requestedAt"], "farFromPhone" => nil }, ctx)
    assert_match(/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z\z/, ctx.requested_at)

    # A reset adds a QR that replaces it: the old secret is unknown (still listed), the new one
    # keeps its own browser as sent.
    tq.auth.reset_secret("qr@acme.com", client_ip: " 10.0.0.8:443 ", user_agent: "curl/8.4.0")
    assert_equal [["S1", "203.0.113.7", SAFARI_IPHONE], ["S2", " 10.0.0.8:443 ", "curl/8.4.0"]],
                 tq.setups.map { |s| s.values_at("secret", "clientIp", "userAgent") }
    gone = assert_raises(Touchque::APIError) { tq.auth.validate_secret("S1") }
    assert_equal [404, "not_found"], [gone.status, gone.reason]
    # A private address (trimmed, the port dropped) and something that is not a browser: nothing
    # the phone could show, though both were kept.
    ctx = tq.auth.validate_secret("S2")["setupContext"]
    assert_equal [nil, nil, nil, nil], [ctx.ip, ctx.location, ctx.device, ctx.far_from_phone]

    # No browser named: no setup context.
    tq.auth.reset_secret("qr@acme.com")
    assert_equal ["S3", nil, nil], tq.setups.last.values_at("secret", "clientIp", "userAgent")
    assert_nil tq.auth.validate_secret("S3")["setupContext"]
    gone = assert_raises(Touchque::APIError) { tq.auth.validate_secret("S2") }
    assert_equal [404, "not_found"], [gone.status, gone.reason]

    # The phone linked: used (a replaced QR stays unknown). Expired. No secret.
    tq.link("qr@acme.com")
    used = assert_raises(Touchque::APIError) { tq.auth.validate_secret("S3") }
    assert_equal [409, "already_used", tq.setups.last["usedAt"]], [used.status, used.reason, used.data["usedAt"]]
    assert_match(/\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z\z/, used.data["usedAt"])
    assert_equal 404, assert_raises(Touchque::APIError) { tq.auth.validate_secret("S1") }.status
    tq.secret_ttl_ms = -1000
    late = tq.auth.reset_secret("late@acme.com", client_ip: "198.51.100.23")
    expired = assert_raises(Touchque::APIError) { tq.auth.validate_secret(late["secret"]) }
    assert_equal [410, "expired", late["expiresAt"]], [expired.status, expired.reason, expired.data["expiredAt"]]
    assert_equal 400, assert_raises(Touchque::APIError) { tq.auth.validate_secret("") }.status

    # Every QR, oldest first; "usedAt" only on the one validate saw linked.
    assert_equal [%w[S1 qr@acme.com], %w[S2 qr@acme.com], %w[S3 qr@acme.com], %w[S4 late@acme.com]],
                 tq.setups.map { |s| s.values_at("secret", "user") }
    keys = %w[user secret clientIp userAgent requestedAt expiresAt]
    assert_equal [keys, keys, keys + ["usedAt"], keys], tq.setups.map(&:keys)
  end

  def test_the_guards_renewed_qr_is_listed_with_its_own_browser
    tq = FakeTouchque.new(linked: false)
    tq.secret_ttl_ms = 10_000 # inside the 15 s margin: the next poll renews the QR (a reset)
    first = run_guard(tq, "renew@acme.com", ip: "203.0.113.7", user_agent: SAFARI_IPHONE)
    renewed = run_guard(tq, "renew@acme.com", token: token(first), ip: "198.51.100.23", user_agent: "curl/8.4.0")
    assert_equal "data:image/png;base64,QR2-renew@acme.com", step(renewed)["enroll"]["qrCodeDataUrl"]
    assert_equal [["S1", "203.0.113.7", SAFARI_IPHONE], ["S2", "198.51.100.23", "curl/8.4.0"]],
                 tq.setups.map { |s| s.values_at("secret", "clientIp", "userAgent") }
    assert_equal 404, assert_raises(Touchque::APIError) { tq.auth.validate_secret("S1") }.status
    ctx = tq.auth.validate_secret("S2")["setupContext"]
    assert_equal ["198.51.100.23", "New York", nil], [ctx.ip, ctx.location.city, ctx.device]
  end

  def test_offline_and_time_based_codes
    tq = FakeTouchque.new
    first = run_guard(tq, "off@acme.com")
    off = run_guard(tq, "off@acme.com", token: token(first), offline: true)
    assert_equal ["offline", "data:image/png;base64,OFFLINE"], [step(off)["state"], step(off)["offline"]["qrDataUrl"]]
    wrong = run_guard(tq, "off@acme.com", token: token(off), code: "ZZZZ999")
    assert_equal 4, step(wrong)["offline"]["attemptsLeft"]
    ok = run_guard(tq, "off@acme.com", token: token(wrong), code: FakeTouchque::OFFLINE_CODE)
    assert_equal [200, "OFFLINE_CODE"], [ok[:status], ok[:approved]["confirmedVia"]]

    again = run_guard(tq, "off@acme.com")
    totp = run_guard(tq, "off@acme.com", token: token(again), code: tq.totp_code, code_type: "totp")
    assert_equal [200, "OFFLINE_TOTP"], [totp[:status], totp[:approved]["confirmedVia"]]
  end

  def test_the_api_calls_it_answers_and_the_rest
    tq = FakeTouchque.new
    defined = tq.action_types.define("EXPORT", name: "Export data", critical: true)
    assert_equal ["EXPORT", true], defined.values_at("type", "critical")
    assert_equal ["EXPORT"], tq.action_types.list.map { |t| t["type"] }
    assert_equal true, tq.risk.check("risk@acme.com")["prompt"]
    error = assert_raises(Touchque::APIError) { tq.agents.list }
    assert_equal 404, error.status
    assert_same FakeTouchque, Touchque::Testing::FakeClient
  end

  def test_action_type_category
    tq = FakeTouchque.new
    assert_equal %w[sign_in payment transfer account security data_access admin other], Touchque::Resources::ActionTypes::CATEGORIES
    assert_nil tq.action_types.define("EXPORT")["category"]
    assert_equal "data_access", tq.action_types.define("EXPORT", category: " Data_Access ")["category"]
    assert_equal "data_access", tq.action_types.define("EXPORT", name: "Export data")["category"], "left out keeps it"
    assert_equal ["data_access"], tq.action_types.list.map { |t| t["category"] }
    assert_equal "payment", tq.action_types.define("EXPORT", category: :payment)["category"]
    assert_nil tq.action_types.define("EXPORT", category: nil)["category"], "nil clears it"
    assert_equal [nil], tq.action_types.list.map { |t| t["category"] }

    ["shopping", 7, %w[payment]].each do |value|
      error = assert_raises(Touchque::APIError) { tq.action_types.define("EXPORT", category: value) }
      assert_equal [400, "invalid_request", "category"], [error.status, error.code, error.field]
      assert_match(/category must be one of sign_in, payment/, error.message)
    end
    assert_nil tq.action_types.list.first["category"], "a refused define changes nothing"
  end

  # The client Touchque.client holds now, without building one.
  def current_client = Touchque.instance_variable_get(:@client)

  def assert_client_is(expected)
    expected.nil? ? assert_nil(current_client) : assert_same(expected, current_client)
  end

  def test_install_makes_it_the_default_client
    previous = current_client
    tq = FakeTouchque.new
    tq.install do
      assert_same tq, Touchque.client
      assert_same tq, Touchque::Guard.default_client # install is Touchque::Guard.default_client = tq
      first = Touchque::Guard.run(nil, "default@acme.com", "LOGIN")
      assert_equal "waiting", step(first)["state"]
      assert Touchque::Guard.status_poll?(nil, "default@acme.com", "LOGIN", token: token(first))
    end
    assert_client_is previous

    assert_same tq, tq.install
    assert_same tq, Touchque.client
    tq.uninstall
    tq.uninstall # twice is harmless
    assert_client_is previous
  end

  def test_answers_carry_the_risk_level_and_each_silent_check_its_own_correlation_id
    tq = FakeTouchque.new
    sent = tq.login.request("jane@acme.com")
    assert_equal %w[low low low], [sent["riskLevel"], tq.requests.last["riskLevel"], tq.login.status(sent["requestId"])["riskLevel"]]
    tq.number_match = true
    assert_equal "medium", tq.login.request("jane@acme.com")["riskLevel"]
    tq.risk_level = "high"
    assert_equal "high", tq.login.request("jane@acme.com")["riskLevel"]

    first = tq.risk.check("jane@acme.com")
    second = tq.risk.check("jane@acme.com")
    refute_equal first["correlationId"], second["correlationId"]
    tq.login.request("jane@acme.com", parent_correlation_id: first["correlationId"], device_risk_request_id: "")
    assert_equal [first["correlationId"], ""], tq.calls.last["body"].values_at("parentCorrelationId", "deviceRiskRequestId")
    assert_equal "00000000-0000-4000-8000-000000000004", tq.requests.last["id"] # checks do not move request ids

    ch = tq.offline.challenge("jane@acme.com")
    assert_equal %w[QRC-2QX high], ch.values_at("caseCode", "riskLevel")
    ok = tq.offline.verify_totp("jane@acme.com", tq.totp_code)
    assert_equal [true, "TTP-2QX", "high"], ok.values_at("approved", "caseCode", "riskLevel")
  end
end
