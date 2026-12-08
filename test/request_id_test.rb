# frozen_string_literal: true

require "test_helper"

# X-Request-Id out and back, and the case code of a 5xx, against the shared fake Touchque API.
class RequestIdTest < FakeApiTest
  def client(request_id = nil)
    Touchque::Client.new(api_key: "tq_test_key", api_secret: "test_secret", base_url: api.base_url, request_id: request_id)
  end

  def sent_ids
    api.get("/__test/request-ids").map { |row| row["requestId"] }
  end

  def test_every_request_sends_a_generated_id
    api.link("jane@acme.com")
    2.times { tq.login.request("jane@acme.com") }
    ids = sent_ids
    assert_equal 2, ids.size
    ids.each { |id| assert_match(/\Arq_[a-z2-7]{16}\z/, id) }
    refute_equal ids[0], ids[1]
  end

  def test_the_callers_own_id_is_sent_when_valid
    api.link("jane@acme.com")
    client(-> { "req-abc.123_X" }).login.request("jane@acme.com")
    client(-> { "has space" }).login.request("jane@acme.com")
    client(-> { raise "no request in scope" }).login.request("jane@acme.com")
    ids = sent_ids
    assert_equal "req-abc.123_X", ids[0]
    assert ids[1].start_with?("rq_")
    assert ids[2].start_with?("rq_")
  end

  def test_a_5xx_carries_the_case_code_and_the_answered_request_id
    api.link("jane@acme.com")
    api.opts({ serverError: true })
    err = assert_raises(Touchque::APIError) { client(-> { "mine-1" }).login.request("jane@acme.com") }
    assert_equal [500, "OR-7K2P-9QXM", "mine-1"], [err.status, err.case_code, err.request_id]
  end

  def test_a_4xx_carries_the_request_id_too
    err = assert_raises(Touchque::APIError) { tq.login.request("nobody@acme.com") }
    assert_equal sent_ids.first, err.request_id
    refute_nil err.request_id
  end

  def test_the_answered_id_prefers_the_header_then_the_body
    assert_equal "h1", Touchque::RequestId.answered("h1", { "requestId" => "b1" }, "s1")
    assert_equal "b1", Touchque::RequestId.answered(nil, { "requestId" => "b1" }, "s1")
    assert_equal "s1", Touchque::RequestId.answered("", {}, "s1")
    # A 4xx body's requestId is an approval request's id, never the X-Request-Id.
    assert_equal "s1", Touchque::RequestId.answered(nil, { "requestId" => "login-1" }, "s1", 403)
  end

  def test_a_network_error_carries_the_id_sent
    tq = Touchque::Client.new(api_key: "tq_test_key", api_secret: "test_secret", base_url: "http://127.0.0.1:1", timeout: 2,
                              request_id: -> { "mine-2" })
    err = assert_raises(Touchque::NetworkError) { tq.login.request("jane@acme.com") }
    assert_equal "mine-2", err.request_id
  end
end
