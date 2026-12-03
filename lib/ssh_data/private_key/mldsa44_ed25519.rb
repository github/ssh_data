# frozen_string_literal: true

require "securerandom"

module SSHData
  module PrivateKey
    class MLDSA44ED25519 < Base
      SEED_SIZE = 32
      COMPOSITE_PREFIX = "CompositeAlgorithmSignatures2025"
      COMPOSITE_LABEL = "COMPSIG-MLDSA44-Ed25519-SHA512"

      attr_reader :sk

      def self.generate
        new(algo: PublicKey::ALGO_MLDSA44_ED25519, sk: SecureRandom.random_bytes(SEED_SIZE * 2), comment: "")
      end

      def initialize(algo:, sk:, comment:, pk: nil)
        unless algo == PublicKey::ALGO_MLDSA44_ED25519
          raise DecodeError, "bad algorithm: #{algo.inspect}"
        end

        unless sk.bytesize == SEED_SIZE * 2
          raise DecodeError, "bad private key length"
        end

        # The OpenSSH private blob stores the ML-DSA seed first, then the Ed25519 seed.
        # https://datatracker.ietf.org/doc/html/draft-miller-sshm-composite-sigs-01#section-4.1.1.2
        @sk = sk.b.freeze
        @mldsa44_key = OpenSSL::PKey.generate_key("ML-DSA-44", "hexseed" => @sk.byteslice(0, SEED_SIZE).unpack1("H*"))
        @ed25519_key = read_ed25519_seed(@sk.byteslice(SEED_SIZE, SEED_SIZE))
        derived_pk = public_key_bytes(@mldsa44_key) + public_key_bytes(@ed25519_key)
        raise DecodeError, "public key mismatch" if pk && pk != derived_pk

        @public_key = PublicKey::MLDSA44ED25519.new(algo: algo, pk: derived_pk)
        super(algo: algo, comment: comment)
      rescue OpenSSL::PKey::PKeyError
        # Errors applying hexseed can include private material.
        raise AlgorithmError, "OpenSSL could not load an #{algo} private key", cause: nil
      end

      def pk
        public_key.pk
      end

      def sign(signed_data, algo: nil)
        algo ||= self.algo
        raise AlgorithmError unless algo == self.algo

        # SSH uses an empty composite context (the NUL byte is its length).
        # https://datatracker.ietf.org/doc/html/draft-miller-sshm-composite-sigs-01#section-4.2.1
        message = COMPOSITE_PREFIX + COMPOSITE_LABEL + "\0" + OpenSSL::Digest::SHA512.digest(signed_data)
        mldsa44_sig = @mldsa44_key.sign(nil, message, "context-string" => COMPOSITE_LABEL)
        ed25519_sig = @ed25519_key.sign(nil, message)
        Encoding.encode_signature(algo, mldsa44_sig + ed25519_sig)
      end

      private

      def read_ed25519_seed(seed)
        # PKCS#8 carries the seed inside a nested octet string.
        # https://www.rfc-editor.org/rfc/rfc8410.html#section-7
        algorithm = OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::ObjectId.new(PublicKey::MLDSA44ED25519::ED25519_OID)])
        key = OpenSSL::ASN1::OctetString.new(OpenSSL::ASN1::OctetString.new(seed).to_der)
        pkcs8 = OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::Integer.new(0), algorithm, key])
        OpenSSL::PKey.read(pkcs8.to_der)
      end

      def public_key_bytes(key)
        OpenSSL::ASN1.decode(key.public_to_der).value.last.value
      end
    end
  end
end
