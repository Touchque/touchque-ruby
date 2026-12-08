# frozen_string_literal: true

require "securerandom"

module Touchque
  # The X-Request-Id every API call carries: the caller's own, or a generated "rq_" id.
  module RequestId
    # The header Touchque reads and answers with.
    HEADER = "X-Request-Id"
    VALID = /\A[A-Za-z0-9._-]{1,64}\z/.freeze
    ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"

    module_function

    # True when Touchque keeps +id+ as sent: 1-64 of A-Z a-z 0-9 . _ -.
    def valid?(id)
      id.is_a?(String) && VALID.match?(id)
    end

    # A new id: "rq_" and 16 random lowercase base32 characters.
    def generate
      "rq_" + SecureRandom.random_bytes(16).bytes.map { |b| ALPHABET[b & 31] }.join
    end

    # The id to send: the provider's when it gives a valid one, else a new one. A provider
    # that raises is ignored.
    def outgoing(provider = nil)
      if provider
        own = begin
          provider.call
        rescue StandardError
          nil
        end
        return own if valid?(own)
      end
      generate
    end

    # The id Touchque answered with: the response header, else (on a 5xx only) the body's
    # requestId, else the one sent. A 4xx body's requestId is an approval request's id.
    def answered(header, data, sent, status = 500)
      return header if header.is_a?(String) && !header.empty?
      return data["requestId"] if status >= 500 && data.is_a?(Hash) && data["requestId"].is_a?(String) && !data["requestId"].empty?

      sent
    end
  end
end
