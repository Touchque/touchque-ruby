# frozen_string_literal: true

module Touchque
  module Resources
    # @api private: the end user's evidence that every assessing call sends the same way:
    # login.request, risk.check, the offline QR and code, passkey sign-in and recovery.
    module RiskEvidence
      # The longest Device risk identification Touchque reads (a dre_ id is 26 characters).
      DEVICE_RISK_REQUEST_ID_MAX = 64

      module_function

      # The page's Device risk identification as it goes to the API: whenever it is a String,
      # "" included (the page should have carried one: device_identification_missing), cut to
      # 64 characters. Anything else is nil (left out): the page has no Device risk tag.
      def request_id_of(value)
        value.is_a?(String) ? value[0, DEVICE_RISK_REQUEST_ID_MAX] : nil
      end

      # The evidence fields of a request body, each only when given.
      def body(device_risk_request_id: nil, device_risk: nil, client_signals: nil, security_changes: nil, context: nil)
        out = {}
        out["clientSignals"] = client_signals if client_signals && !client_signals.empty?
        out["deviceRisk"] = device_risk unless device_risk.to_s.empty?
        request_id = request_id_of(device_risk_request_id)
        out["deviceRiskRequestId"] = request_id unless request_id.nil?
        out["context"] = Util.stringify(context) if context && !context.empty?
        out["securityChanges"] = Login.security_changes_body(security_changes) if security_changes && !security_changes.empty?
        out
      end
    end
  end
end
