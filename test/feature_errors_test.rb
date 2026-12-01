# frozen_string_literal: true

require "test_helper"

# A feature the workspace's organization cannot use comes back as a typed error
# with the feature's id, still an APIError. Same scenarios as the Node SDK,
# against the shared fake Touchque API.
class FeatureErrorsTest < FakeApiTest
  def test_each_feature_refusal_has_its_own_error
    api.link("jane@acme.com")
    { "feature_not_in_plan" => [Touchque::FeatureNotInPlanError, :not_in_plan],
      "feature_read_only" => [Touchque::FeatureReadOnlyError, :read_only],
      "feature_off" => [Touchque::FeatureOffError, :off] }.each do |code, (klass, reason)|
      api.opts({ featureRefused: code, feature: "device_risk" })
      err = assert_raises(klass) { tq.login.request("jane@acme.com") }
      assert_kind_of Touchque::FeatureError, err
      assert_kind_of Touchque::APIError, err
      assert_equal [403, "device_risk", reason], [err.status, err.feature, err.feature_reason]
    end
  end

  def test_other_refusals_stay_plain_api_errors
    api.link("jane@acme.com")
    api.opts({ blocked: "access_policy" })
    err = assert_raises(Touchque::APIError) { tq.login.request("jane@acme.com") }
    refute_kind_of Touchque::FeatureError, err
  end

  def test_risk_unavailable_is_a_retryable_typed_error_and_the_other_refusals_stay_plain
    err = Touchque::APIError.for(503, { "code" => "risk_unavailable", "error" => "risk_unavailable", "retryAfter" => 45, "caseCode" => "REF-USE" })
    assert_kind_of Touchque::RiskUnavailableError, err
    assert_kind_of Touchque::APIError, err
    assert_equal [503, "risk_unavailable", 45, true, "REF-USE"], [err.status, err.code, err.retry_after, err.retryable?, err.case_code]
    assert_equal 30, Touchque::APIError.for(503, { "code" => "risk_unavailable" }).retry_after
    assert_equal 30, Touchque::APIError.for(503, { "error" => "risk_unavailable", "retryAfter" => -1 }).retry_after
    refute_kind_of Touchque::RiskUnavailableError, Touchque::APIError.for(503, { "error" => "unavailable" })
    refute Touchque::APIError.new(500, {}).retryable?

    codes = Touchque::ErrorCodes.constants.to_h { |c| [c, Touchque::ErrorCodes.const_get(c)] }
    assert_equal({ RISK_UNAVAILABLE: "risk_unavailable", PHONE_NOT_ATTESTED: "phone_not_attested", PASSKEY_REQUIRED: "passkey_required",
                   BLOCKED: "blocked", REQUESTED_BY_NOT_ALLOWED: "requested_by_not_allowed" }, codes)
    [[403, { "code" => "phone_not_attested" }], [403, { "code" => "passkey_required", "reason" => "action" }],
     [403, { "code" => "blocked", "reason" => "action" }], [400, { "code" => "requested_by_not_allowed" }]].each do |status, data|
      refused = Touchque::APIError.for(status, data)
      assert_instance_of Touchque::APIError, refused
      assert_equal [data["code"], data["reason"]], [refused.code, refused.reason]
    end
  end
end
