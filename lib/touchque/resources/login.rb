# frozen_string_literal: true

module Touchque
  module Resources
    # Setup secrets (the QR code the Touchque app scans) and a user's link status.
    class Auth
      def initialize(http)
        @http = http
      end

      # A new setup secret: show +qrCodeDataUrl+ so the Touchque app links the phone.
      # 409 when an unscanned or used secret exists (reset_secret issues a new one).
      # client_ip:, user_agent: the browser asking for the QR, from its request as for
      # login.request (and sent the same way). Touchque keeps where a QR was asked for on its
      # servers, never in the QR, and the phone shows it before it links (validate_secret's
      # "setupContext"); with neither, the QR has none.
      def generate_secret(external_username, client_ip: nil, user_agent: nil)
        @http.post("/auth/generate-secret", secret_body(external_username, client_ip, user_agent))
      end

      # A new setup secret in place of the user's current one. Takes client_ip: and
      # user_agent: as generate_secret does, and Touchque records where the new QR was asked for
      # the same way: with neither, it has none (the last QR's is not carried over).
      def reset_secret(external_username, client_ip: nil, user_agent: nil)
        @http.post("/auth/secret/reset", secret_body(external_username, client_ip, user_agent))
      end

      # The phone's call: what the Touchque app asks after scanning a first-time QR. "valid",
      # "externalUsername", the workspace's brand ("integration") and "setupContext", where the
      # QR was asked for: a Touchque::SetupContext, or nil when none was recorded (a QR asked for
      # without a browser, an older QR or Touchque). Its "farFromPhone" is measured from whoever
      # calls this: called from your server, from your server's address, not the phone's.
      # APIError 404 for an unknown or replaced secret, 409 when it was used, 410 when it expired.
      def validate_secret(secret)
        res = @http.post("/auth/secret/validate", { "secret" => secret })
        res.is_a?(Hash) ? res.merge("setupContext" => SetupContext.parse(res["setupContext"])) : res
      end

      # A user's link status without sending a push: +used+ flips true and +deviceId+ is
      # set once the app scans the secret. +device+ is the linked phone's self-reported
      # posture (device trust), nil before a phone is linked. APIError 404 for an unknown user.
      def get_user(external_username)
        @http.get("/users/#{Util.seg(external_username)}")
      end

      private

      # The browser fields go out as Login#request sends them: each unless nil, as given.
      def secret_body(external_username, client_ip, user_agent)
        body = { "externalUsername" => external_username }
        body["clientIp"] = client_ip unless client_ip.nil?
        body["userAgent"] = user_agent unless user_agent.nil?
        body
      end
    end

    # Push approvals on the user's phone: request, status, wait, use once, report fraud.
    class Login
      FRAUD_REASONS = %w[chargeback account_takeover social_engineering other].freeze

      def initialize(http)
        @http = http
      end

      # A push to the user's phone (returns at once).
      #
      # details: transaction context for the approval screen, {"Amount" => "250 EUR"} or
      # [{label:, value:}], at most 8 lines (labels <= 40, values <= 120 characters). Build
      # it from server-side state. browser_proof: the X-Touchque-Browser header (silent
      # sign-ins), passed through untouched. context: for your Touchque Actions only.
      # security_changes: {password:, mfa:, device:, email:, phone:} => Time / ISO 8601 /
      # epoch ms, when each last changed in your system. destination: {kind:, value:, known:}
      # where the action sends money (shown in full on the phone). locale: "tr" or "en".
      #
      # device_risk_request_id: the page's Device risk identification as it came (the tag's
      # touchque_request_id field, the X-Touchque-Device header, deviceRisk.identify): sent
      # whenever it is a String, cut to 64 characters; "" says the page should have carried one
      # and did not (device_identification_missing, measured only). Leave it out (nil) on pages
      # without the tag. parent_correlation_id: the sign-in this request belongs to, the
      # "correlationId" of the risk.check (or the passkey sign-in step-up) that came before it for
      # the same user, within 10 minutes; Touchque's risk engine then reads them as one sign-in
      # (any other value is ignored). passkey_capable: true when your page can run a passkey
      # ceremony for this request: when the risk check asks for a phishing-resistant approval and
      # the user has a passkey, the request waits for the passkey ("requiresPasskey") instead of
      # a push. The answer has "caseCode", "reasons" and "riskLevel" (low, medium, high,
      # critical, unknown or unavailable). A 503 risk_unavailable raises RiskUnavailableError.
      def request(external_username, type: "LOGIN", reference_id: nil, client_ip: nil, user_agent: nil,
                  require_biometric: false, require_number_match: false, details: nil, browser_proof: nil,
                  context: nil, challenge_digits: nil, expires_in: nil, client_signals: nil,
                  security_changes: nil, destination: nil, locale: nil, qr_pairing: nil, device_risk: nil, device_risk_request_id: nil, reply: nil,
                  parent_correlation_id: nil, passkey_capable: false)
        body = { "externalUsername" => external_username, "type" => type || "LOGIN" }
        # An empty reference is no reference (the API answers null for it).
        body["referenceId"] = reference_id unless reference_id.to_s.empty?
        body["clientIp"] = client_ip unless client_ip.nil?
        body["userAgent"] = user_agent unless user_agent.nil?
        body["requireBiometric"] = true if require_biometric
        body["requireNumberMatch"] = true if require_number_match
        body["challengeDigits"] = challenge_digits if [2, 3].include?(challenge_digits)
        # How long the push waits for the person: 30 (default) to 300 seconds.
        body["expiresIn"] = expires_in unless expires_in.nil?
        # A browser pairing by QR code (qr_pairings), confirmed on the phone: only that phone is asked, once.
        body["qrPairing"] = qr_pairing unless qr_pairing.to_s.empty?
        # Ask the person to type back on the phone a sign-in code another service sent them:
        # { kind: "code", key: Touchque::CodeReply.new_key["publicKey"], channel: "sms", target: "+**********26" }.
        # status(id)["reply"]["ct"] holds only the ciphertext: Touchque::CodeReply.open opens it. Not with qr_pairing.
        body["reply"] = Util.stringify(reply) if reply
        body["clientSignals"] = client_signals if client_signals && !client_signals.empty?
        # device_risk: / device_risk_request_id: the Touchque Device Risk identification (from the
        # Device Risk SDK's tag or identify call); optional. Its signals only ever ask for more.
        body["deviceRisk"] = device_risk unless device_risk.to_s.empty?
        request_id = RiskEvidence.request_id_of(device_risk_request_id)
        body["deviceRiskRequestId"] = request_id unless request_id.nil?
        body["parentCorrelationId"] = parent_correlation_id if parent_correlation_id.is_a?(String) && !parent_correlation_id.empty?
        body["passkeyCapable"] = true if passkey_capable == true
        body["details"] = Util.stringify(details) if details && !details.empty?
        body["browserProof"] = browser_proof if browser_proof && !browser_proof.empty?
        body["context"] = Util.stringify(context) if context && !context.empty?
        body["securityChanges"] = self.class.security_changes_body(security_changes) if security_changes && !security_changes.empty?
        body["destination"] = Util.stringify(destination) if destination && !destination.empty?
        body["locale"] = locale if locale && !locale.empty?
        @http.post("/login/request", body)
      end

      # Times go out as ISO 8601 UTC; strings and epoch milliseconds as given.
      def self.security_changes_body(changes)
        changes.each_with_object({}) do |(kind, at), out|
          next if at.nil?

          out[kind.to_s] = at.respond_to?(:utc) ? at.utc.strftime("%Y-%m-%dT%H:%M:%S.%LZ") : at
        end
      end

      # Where a request is now: PENDING, CONFIRMED, REJECTED or EXPIRED. The answer repeats the
      # request's "riskLevel" (absent from older servers).
      def status(request_id)
        @http.get("/login/status/#{Util.seg(request_id)}")
      end

      # Asks the phone and polls until the user approves or rejects (every 0.4 s, up to
      # +timeout+ seconds). With number matching the user picks a number on the phone:
      # +on_challenge+ (or the block) gets {"requestId", "challengeCode", "expiresAt",
      # "reasons", "caseCode"} right after the request exists and before any waiting.
      # Show +challengeCode+ to the user now; the phone asks for it. An error it raises
      # is logged and ignored.
      #
      # Raises PasskeyRequiredError (policy: no push was sent; step_up: tapped during a
      # call), RejectedError, or TimeoutError.
      def verify(external_username, type: "LOGIN", timeout: 30, poll_interval: 0.4, on_challenge: nil, **options, &block)
        on_challenge ||= block
        sent = request(external_username, type: type, **options)
        request_id = sent["requestId"]
        raise PasskeyRequiredError.new(request_id) if sent["requiresPasskey"]

        if on_challenge
          challenge = { "requestId" => request_id, "expiresAt" => sent["expiresAt"] }
          %w[challengeCode reasons caseCode].each { |k| challenge[k] = sent[k] if sent[k] && !(sent[k].respond_to?(:empty?) && sent[k].empty?) }
          begin
            on_challenge.call(challenge)
          rescue StandardError => e
            # The caller's callback must not stop the wait.
            Touchque.log :warn, "[Touchque] on_challenge failed: #{e.class}: #{e.message}"
          end
        end
        wait(request_id, sent["challengeCode"], timeout, poll_interval)
      end

      # Waits for a request you already sent.
      def wait_for_approval(request_id, timeout: 30, poll_interval: 0.4)
        wait(request_id, nil, timeout, poll_interval)
      end

      # Approves a pending request with one of the user's recovery codes (no phone).
      def approve_with_recovery_code(request_id, code)
        @http.post("/login/recovery", { "requestId" => request_id, "code" => code })
      end

      # Uses an approved request exactly once. The first call on a CONFIRMED request wins
      # atomically; every later call raises APIError with code +already_used+ (409).
      def consume(request_id)
        @http.post("/login/#{Util.seg(request_id)}/consume", {})
      end

      # Reports a request you later learned was fraud (a chargeback, a confirmed account
      # takeover, a scam the user was talked into). The risk engine learns from it; the
      # request's status does not change. A repeat answers "alreadyReported" => true.
      def report_fraud(request_id, reason: nil, note: nil)
        raise ConfigError, "report_fraud() needs the request id" if request_id.to_s.empty?

        @http.post("/login/#{Util.seg(request_id)}/report-fraud", Util.compact({ "reason" => reason, "note" => note }))
      end

      private

      def wait(request_id, challenge_code, timeout, interval)
        deadline = Time.now + timeout
        loop do
          s = status(request_id)
          case s["status"]
          when "CONFIRMED"
            return {
              "approved" => true, "status" => "CONFIRMED", "requestId" => request_id,
              "challengeCode" => challenge_code, "assurance" => s["assurance"], "confirmedVia" => s["confirmedVia"],
              # Vishing Shield: approved during a call; critical actions wait for the phone to re-confirm.
              "provisional" => s["provisional"] ? true : false
            }
          when "REJECTED" then raise RejectedError.new(request_id)
          when "EXPIRED" then raise TimeoutError.new("Touchque: request '#{request_id}' expired before it was approved.", request_id)
          end
          # Vishing Shield: tapped during a call, the request now waits for a passkey in the browser.
          raise PasskeyRequiredError.new(request_id, "step_up") if s["status"] == "PENDING" && s["requiresPasskey"]
          if Time.now + interval > deadline
            raise TimeoutError.new("Touchque: request '#{request_id}' was not approved within #{timeout}s. The user did not respond in time.", request_id)
          end

          sleep interval
        end
      end
    end

    # WebAuthn / FIDO2 (passkeys), the backend half: the ceremony runs in the browser
    # (@touchque/web); your backend relays its JSON through these methods.
    class WebAuthn
      def initialize(http)
        @http = http
      end

      # Registration step 1. +approval_request_id+: a PASSKEY_ENROLL request the user approved
      # on their linked phone (403 enrollment_approval_required otherwise).
      def register_options(external_username, discoverable: false, approval_request_id: nil)
        body = { "externalUsername" => external_username }
        body["discoverable"] = true if discoverable
        body["approvalRequestId"] = approval_request_id if approval_request_id && !approval_request_id.empty?
        @http.post("/webauthn/register/options", body)
      end

      def register_verify(external_username, response, label: nil)
        body = { "externalUsername" => external_username, "response" => response }
        body["label"] = label unless label.nil?
        @http.post("/webauthn/register/verify", body)
      end

      # Second factor: options scoped to a pending request.
      def authenticate_options(request_id)
        @http.post("/webauthn/login/options", { "requestId" => request_id })
      end

      def authenticate_verify(request_id, response)
        @http.post("/webauthn/login/verify", { "requestId" => request_id, "response" => response })
      end

      # Whether passkey sign-in (passwordlessLoginEnabled) is on for your workspace.
      # Ask before your sign-in page shows its passkey button and passkey autofill:
      # when it is off, primary_options answers 403 passwordless_login_disabled.
      # { "enabled" => bool, "userVerification" => "required" | "preferred" | nil }.
      def primary_availability
        raw = @http.get("/webauthn/authenticate/primary/availability") || {}
        enabled = raw["enabled"] == true
        uv = raw["userVerification"]
        { "enabled" => enabled, "userVerification" => enabled && %w[required preferred].include?(uv) ? uv : nil }
      end

      # Passwordless sign-in step 1; without a user, any passkey of your site (autofill).
      def primary_options(external_username = nil)
        @http.post("/webauthn/authenticate/primary/options", Util.compact({ "externalUsername" => external_username }))
      end

      # Passwordless sign-in step 2. "success" => true: "requestId" is a CONFIRMED request.
      # "requiresStepUp" => true: start the usual login.request flow instead, with the answer's
      # "correlationId" as its parent_correlation_id. Pass the end user's client_ip and
      # user_agent, and what the page sent (device_risk_request_id, client_signals...), as you
      # would to login.request. Both answers carry "riskLevel", "caseCode" and, for a step-up,
      # "reasons"; "riskScore" is a capped sum of the risk flags' weights, not a probability. A
      # 503 risk_unavailable raises RiskUnavailableError.
      #
      #   r = tq.webauthn.primary_verify(attempt_id, response, client_ip: request.remote_ip, user_agent: request.user_agent)
      #   tq.login.request(r["externalUsername"], parent_correlation_id: r["correlationId"]) if r["requiresStepUp"]
      def primary_verify(attempt_id, response, client_ip: nil, user_agent: nil, device_risk_request_id: nil, device_risk: nil,
                         client_signals: nil, security_changes: nil, context: nil)
        body = { "attemptId" => attempt_id, "response" => response }
        body["clientIp"] = client_ip unless client_ip.to_s.empty?
        body["userAgent"] = user_agent unless user_agent.to_s.empty?
        body.merge!(RiskEvidence.body(device_risk_request_id: device_risk_request_id, device_risk: device_risk,
                                      client_signals: client_signals, security_changes: security_changes, context: context))
        @http.post("/webauthn/authenticate/primary/verify", body)
      end

      def list_credentials(external_username)
        @http.get("/webauthn/credentials", { "externalUsername" => external_username })
      end

      # Scope the deletion to +external_username+ (recommended).
      def delete_credential(credential_record_id, external_username: nil)
        path = "/webauthn/credentials/#{Util.seg(credential_record_id)}"
        path += "?externalUsername=#{Util.seg(external_username)}" if external_username
        @http.delete(path)
      end
    end

    # Offline Sign: QR challenge and typed-code approvals that work with the phone offline.
    class Offline
      ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
      DEVICE_CODE_LENGTH = 10
      # Refusals in the API's error shape ({ code, reason }): the code is the result's "reason",
      # and the API's reason ("action", "risk") its "detail".
      REFUSAL_CODES = [ErrorCodes::PASSKEY_REQUIRED, ErrorCodes::PHONE_NOT_ATTESTED, ErrorCodes::BLOCKED].freeze

      def initialize(http)
        @http = http
      end

      # An offline QR challenge. Always pass +request_id+ when the QR follows a push: a
      # phone-side rejection then kills the QR, and number matching carries over.
      #
      # +qr_format: "compact"+ asks for a smaller QR ("qr" starts with "TQ3:") for terminals and
      # small screens: the same challenge and the same 7-character code, without the location
      # block, so put what the phone should show in +details+ (default "standard", "TQ2.").
      # The answer's "qrFormat" says which format "qr" is. +include_qr_terminal: true+ adds
      # "qrTerminal": the QR drawn with Unicode half blocks (lines separated by "\n"), ready to
      # print in a terminal (nil when it could not be drawn).
      #
      # The QR is a sign-in like a push: pass what the page sent (device_risk_request_id,
      # client_signals, device_risk) and your security_changes and context as you would to
      # login.request; the answer has "caseCode", "reasons" and "riskLevel". Refusals raise
      # APIError: 403 passkey_required (reason "action" or "risk"), phone_not_attested or blocked
      # (reason "action"), and 503 risk_unavailable (RiskUnavailableError).
      # passkey_capable: true when your page can run a passkey ceremony for this sign-in: when the
      # risk check asks for a phishing-resistant approval and the user has a passkey, Touchque then
      # refuses the QR with 403 passkey_required (reason "risk") so the page runs the passkey;
      # without it the QR keeps a number to match. Sent only when true.
      def challenge(external_username, type: "LOGIN", details: nil, client_ip: nil, user_agent: nil,
                    ttl_seconds: nil, include_qr_image: true, request_id: nil, require_number_match: false,
                    qr_format: nil, include_qr_terminal: false, device_risk_request_id: nil, device_risk: nil,
                    client_signals: nil, security_changes: nil, context: nil, passkey_capable: false)
        body = { "externalUsername" => external_username, "type" => type }
        body["details"] = Util.stringify(details) unless details.nil?
        body["clientIp"] = client_ip unless client_ip.nil?
        body["userAgent"] = user_agent unless user_agent.nil?
        body["ttlSeconds"] = ttl_seconds unless ttl_seconds.nil?
        body["includeQrImage"] = false unless include_qr_image
        body["requestId"] = request_id unless request_id.nil?
        body["requireNumberMatch"] = true if require_number_match
        body["qrFormat"] = qr_format unless qr_format.nil?
        body["includeQrTerminal"] = true if include_qr_terminal
        body["passkeyCapable"] = true if passkey_capable == true
        body.merge!(RiskEvidence.body(device_risk_request_id: device_risk_request_id, device_risk: device_risk,
                                      client_signals: client_signals, security_changes: security_changes, context: context))
        @http.post("/offline/challenge", body)
      end

      # The 7-character code from the phone. Never raises for a wrong, expired or used code:
      # check "approved"; "reason" is invalid_code, locked, expired, used, unknown_challenge,
      # request_rejected, too_many_failures, device_not_enrolled, passkey_required,
      # phone_not_attested or blocked. For the last three, "detail" says what lay behind it when
      # the API names it ("action": one of your Touchque Actions, "risk": the risk check) and
      # "caseCode" is the refusal's case code. A 503 risk_unavailable raises RiskUnavailableError.
      def verify(challenge_id, code)
        not_approved_as_result { @http.post("/offline/verify", { "challengeId" => challenge_id, "code" => code }) }
      end

      # The rolling time-based code. Refused for critical action types. Like challenge, it takes
      # the end user's user_agent and the page's evidence (device_risk_request_id,
      # client_signals...) and answers "caseCode", "reasons" and "riskLevel"; a refusal is
      # { "approved" => false, "reason", "detail"? } as for verify. passkey_capable: true when your
      # page can run a passkey ceremony: only then does a passkey the risk check asks for refuse the
      # code (passkey_required, "detail" "risk"). Sent only when true.
      def verify_totp(external_username, code, type: "LOGIN", client_ip: nil, request_id: nil, user_agent: nil,
                      device_risk_request_id: nil, device_risk: nil, client_signals: nil, security_changes: nil, context: nil,
                      passkey_capable: false)
        body = { "externalUsername" => external_username, "code" => code, "type" => type }
        body["clientIp"] = client_ip unless client_ip.nil?
        body["userAgent"] = user_agent unless user_agent.to_s.empty?
        body["requestId"] = request_id unless request_id.nil?
        body["passkeyCapable"] = true if passkey_capable == true
        body.merge!(RiskEvidence.body(device_risk_request_id: device_risk_request_id, device_risk: device_risk,
                                      client_signals: client_signals, security_changes: security_changes, context: context))
        not_approved_as_result { @http.post("/offline/totp/verify", body) }
      end

      # Salted, slow digests of each user's next OUTAGE codes for one scope, for checking typed
      # codes while your server cannot reach Touchque. Outage codes are not the normal time-based
      # code: each scope (an organization, or your own outage server) has its own, the user's phone
      # shows them under the normal code ("<name>: code for when Touchque can't be reached") once a
      # call has named the scope for the user, and verify_totp never accepts them.
      #
      # +scope+ is required: { "id" => ..., "name" => ... } (or symbol keys), id 1-64 characters of
      # a-z, 0-9, ".", "_", "-" (compared in lower case), name 1-80 characters shown on the phone.
      # The answer carries "scope", "digestsPerStep" (1: one digest a step) and "kdf". Check a code
      # with Offline.match_totp_verifier. Fetch again every few minutes from the step you have.
      # A call without a scope is refused with 400 scope_required; quotas are per scope
      # (429 scope_quota_exceeded) and per workspace.
      def totp_verifiers(external_usernames, scope:, from_step: nil, steps: nil)
        scope_id = scope["id"] || scope[:id]
        scope_name = scope["name"] || scope[:name]
        body = { "externalUsernames" => external_usernames.to_a, "scope" => { "id" => scope_id, "name" => scope_name } }
        body["fromStep"] = from_step unless from_step.nil?
        body["steps"] = steps unless steps.nil?
        @http.post("/offline/totp/verifiers", body)
      end

      # The step a typed code belongs to (the current one or one either side), or nil,
      # without calling Touchque. Accept each step once.
      def self.match_totp_verifier(verifiers, user, code, at: nil)
        given = code.to_s.upcase.delete(" \t-")
        return nil unless given.length == 7 && given.chars.all? { |c| ALPHABET.include?(c) }

        step_seconds = verifiers["stepSeconds"].to_i
        length = verifiers.dig("kdf", "length").to_i
        per = verifiers["digestsPerStep"].to_i
        per = 2 if per <= 0
        return nil if step_seconds <= 0 || length <= 0

        salt = Util.b64_decode(user["salt"])
        digests = Util.b64_decode(user["digests"])
        now = (at || Time.now).to_i / step_seconds
        [now, now - 1, now + 1].each do |step|
          next if step < user["fromStep"].to_i || step > verifiers["notAfterStep"].to_i

          i = (step - user["fromStep"].to_i) * per * length
          next if i + per * length > digests.bytesize

          got = OpenSSL::KDF.pbkdf2_hmac(given, salt: salt + ":#{step}", iterations: verifiers.dig("kdf", "iterations").to_i, length: length, hash: "sha256")
          per.times { |k| return step if Util.secure_compare(digests.byteslice(i + k * length, length), got) }
        end
        nil
      end

      # The next offline sign-ins of a person on one device (a laptop, a kiosk, a field tablet) that
      # must sign them in with no network. Ask only right after a sign-in the person approved on the
      # phone at that device itself, never for a remote session.
      #
      # +scope+ is the device: { "id" => ..., "name" => ... } (or symbol keys), id 1-64 characters of
      # a-z, 0-9, ".", "_", "-" starting with a letter or a digit (compared in lower case; one id per
      # device install), name 1-80 characters shown on the phone. +account+ (1-255 characters, shown
      # on the phone) is the account the person signs in to there. +count+ 1-20 slots (default 10),
      # valid +valid_days+ 1-30 days (default 14). The answer has "scope" (id, name, epoch),
      # "account", "validUntil", "codeLength", "kdf" (name, iterations, length) and "slots" (index,
      # salt, digest, qr, qrTerminal): per slot the slow digest of a 10-character code and a QR
      # ("TQ4:") only the person's phone opens; nothing in it can produce a code. Offline, the device
      # shows the lowest unused slot's QR, the person scans it with the Touchque app, approves and
      # types the code (XXXXX-XXXXX); check it with Offline.verify_device_code. Indexes continue
      # from the device's last pack and are never issued twice.
      #
      # Requires the workspace policies offlineSignEnabled and offlineDevicePacksEnabled (403
      # offline_device_packs_disabled); refused under a passkey-only policy (403
      # phishing_resistant_required), for a phone not enrolled for offline sign (409
      # device_not_enrolled_for_offline), for a revoked device (409 scope_revoked) and after 12
      # packs an hour per person and device (429 too_many_packs).
      def issue_device_pack(external_username, scope:, account:, count: nil, valid_days: nil)
        scope_id = scope["id"] || scope[:id]
        scope_name = scope["name"] || scope[:name]
        body = { "externalUsername" => external_username, "scope" => { "id" => scope_id, "name" => scope_name }, "account" => account }
        body["count"] = count unless count.nil?
        body["validDays"] = valid_days unless valid_days.nil?
        @http.post("/offline/device-packs", body)
      end

      # A device's offline sign-ins stop (lost, stolen, reinstalled): it gets no more packs, and the
      # person's phone refuses its codes once it has the list. Without +external_username+, every
      # person's packs on that device. +reason+: up to 64 characters (default "revoked"). The answer
      # is { "revoked" => n }. A reinstalled device needs a new scope id.
      def revoke_device_scope(scope_id, external_username: nil, reason: nil)
        body = { "scopeId" => scope_id }
        body["externalUsername"] = external_username unless external_username.nil?
        body["reason"] = reason unless reason.nil?
        @http.post("/offline/device-packs/revoke", body)
      end

      # The slots a device accepted while it had no network, sent once it is back online: +used+ is
      # 1-100 { "index" => ..., "at" => ... } (or symbol keys; "at" a Time, sent in UTC, or an ISO
      # 8601 string, within the last 60 days). Touchque writes one log row per slot with the time it
      # happened. The answer is { "recorded", "ignored" } (an index never issued or repeated, or a
      # time out of range, is ignored); 404 unknown_scope when the device has no pack for that person.
      def report_device_pack_use(scope_id, external_username, used)
        entries = used.map do |u|
          at = u.key?("at") ? u["at"] : u[:at]
          at = at.getutc.strftime("%Y-%m-%dT%H:%M:%S.%LZ") if at.is_a?(Time)
          { "index" => u["index"] || u[:index], "at" => at }
        end
        @http.post("/offline/device-packs/report", { "scopeId" => scope_id, "externalUsername" => external_username, "used" => entries })
      end

      # A typed offline sign-in code in its canonical form: upper case, without spaces or dashes;
      # nil unless it is exactly 10 characters of the codes' alphabet (A-Z and 2-9 without I and O).
      def self.normalize_device_code(code)
        return nil unless code.is_a?(String)

        given = code.b.delete(" \t\n\r\f\v-").tr("a-z", "A-Z")
        return nil unless given.bytesize == DEVICE_CODE_LENGTH && given.each_char.all? { |c| ALPHABET.include?(c) }

        given.force_encoding(Encoding::UTF_8)
      end

      # An offline sign-in code the way the phone shows it, "XXXXX-XXXXX"; nil unless
      # normalize_device_code accepts it.
      def self.format_device_code(code)
        given = normalize_device_code(code)
        given && "#{given[0, 5]}-#{given[5..]}"
      end

      # Checks the code a person typed against one slot of an offline sign-in pack (the pack's "kdf"
      # and one of its "slots"), on the device and with no network: PBKDF2-SHA256(code, salt || ":"
      # || index, kdf iterations, kdf length) compared in constant time with the slot's digest.
      # Case, spaces and dashes are ignored; anything that is not 10 characters of the codes'
      # alphabet is false without computing the digest, and so is a KDF other than pbkdf2-sha256.
      # Check the lowest unused slot only. The digest takes a moment by design (600,000 iterations).
      def self.verify_device_code(kdf, slot, code)
        given = normalize_device_code(code)
        return false if given.nil? || !kdf.is_a?(Hash) || !slot.is_a?(Hash)

        name = kdf.key?("name") ? kdf["name"] : kdf[:name]
        return false unless name.to_s.empty? || name == "pbkdf2-sha256"

        iterations = kdf["iterations"] || kdf[:iterations]
        length = kdf["length"] || kdf[:length]
        index = slot["index"] || slot[:index]
        return false unless [iterations, length, index].all? { |v| v.is_a?(Integer) && v >= 1 } && iterations <= 0x7fffffff

        salt = (slot["salt"] || slot[:salt]).to_s.unpack1("m0")
        digest = (slot["digest"] || slot[:digest]).to_s.unpack1("m0")
        return false unless digest.bytesize == length

        got = OpenSSL::KDF.pbkdf2_hmac(given, salt: salt + ":#{index}", iterations: iterations, length: length, hash: "sha256")
        Util.secure_compare(got, digest)
      rescue ArgumentError
        false
      end

      private

      def not_approved_as_result
        yield
      rescue APIError => e
        raise if e.status >= 500

        # A refusal in the API's { code, reason } shape: the code is the reason, and the API's
        # reason ("action", "risk") says what lay behind it.
        code = REFUSAL_CODES.include?(e.code) ? e.code : nil
        reason = e.reason.to_s.empty? ? nil : e.reason
        out = { "approved" => false, "reason" => code || reason || e.code || e.error, "attemptsLeft" => e.attempts_left }
        # POST /offline/totp/verify names what refused the code in "blockedBy".
        blocked_by = e.data.is_a?(Hash) ? e.data["blockedBy"] : nil
        if blocked_by.is_a?(String) && !blocked_by.empty?
          out["detail"] = blocked_by
        elsif code && reason && reason != code
          out["detail"] = reason
        end
        out["caseCode"] = e.case_code if e.case_code
        out
      end
    end
  end
end
