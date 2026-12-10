# frozen_string_literal: true

module SSHData
  module PublicKey
    # A composite SSH public key for ssh-mldsa44-ed25519.
    class MLDSA44ED25519 < Base
      MLDSA44_PUBLIC_KEY_SIZE = 1312
      ED25519_PUBLIC_KEY_SIZE = 32
      MLDSA44_SIGNATURE_SIZE = 2420
      ED25519_SIGNATURE_SIZE = 64

      MLDSA44_OID = "2.16.840.1.101.3.4.3.17"
      ED25519_OID = "1.3.101.112"
      COMPOSITE_PREFIX = "CompositeAlgorithmSignatures2025"
      COMPOSITE_LABEL = "COMPSIG-MLDSA44-Ed25519-SHA512"

      # The raw public key bytes: ML-DSA-44 followed by Ed25519.
      attr_reader :pk

      # Initialize a composite SSH public key.
      #
      # algo: - The String SSH algorithm identifier, ssh-mldsa44-ed25519.
      # pk:   - The binary String containing the concatenated public keys.
      #
      # Raises DecodeError if the algorithm or public key length is incorrect.
      def initialize(algo:, pk:)
        unless algo == ALGO_MLDSA44_ED25519
          raise DecodeError, "bad algorithm: #{algo.inspect}"
        end

        unless pk.bytesize == MLDSA44_PUBLIC_KEY_SIZE + ED25519_PUBLIC_KEY_SIZE
          raise DecodeError, "bad public key length"
        end

        @pk = pk.b.freeze
        super(algo: algo)
      end

      # Verify an SSH signature.
      #
      # signed_data - The String message that the signature was calculated over.
      # signature   - The binary String signature with SSH encoding.
      #
      # Returns true if both signature components are valid, otherwise false.
      # Raises DecodeError for malformed SSH signatures and AlgorithmError if
      # OpenSSL cannot load either public key component.
      def verify(signed_data, signature)
        sig_algo, raw_sig, read = Encoding.decode_signature(signature)
        raise DecodeError, "unexpected trailing data" if read != signature.bytesize

        unless sig_algo == ALGO_MLDSA44_ED25519
          raise DecodeError, "bad signature algorithm: #{sig_algo.inspect}"
        end

        unless raw_sig.bytesize == MLDSA44_SIGNATURE_SIZE + ED25519_SIGNATURE_SIZE
          raise DecodeError, "bad signature length"
        end

        mldsa44_key, ed25519_key = openssl_keys
        mldsa44_sig = raw_sig.byteslice(0, MLDSA44_SIGNATURE_SIZE)
        ed25519_sig = raw_sig.byteslice(MLDSA44_SIGNATURE_SIZE, ED25519_SIGNATURE_SIZE)

        # SSH uses an empty composite context (the NUL byte is its length).
        # https://datatracker.ietf.org/doc/html/draft-miller-sshm-composite-sigs-01#section-4.2.1
        message = COMPOSITE_PREFIX + COMPOSITE_LABEL + "\0" + OpenSSL::Digest::SHA512.digest(signed_data)

        # ML-DSA receives the composite label as its own context.
        # https://datatracker.ietf.org/doc/html/draft-miller-sshm-composite-sigs-01#section-4.2.2.4.1
        # https://www.rfc-editor.org/rfc/rfc10073.html#section-3.3
        mldsa44_key.verify(nil, mldsa44_sig, message, "context-string" => COMPOSITE_LABEL) &&
          ed25519_key.verify(nil, ed25519_sig, message)
      end

      # RFC4253 binary encoding of the public key.
      #
      # Returns a binary String.
      def rfc4253
        Encoding.encode_fields(
          [:string, algo],
          [:string, pk],
        )
      end

      # Check support for the component algorithms.
      #
      # Returns true if both algorithms are available, otherwise false.
      def self.verify_supported?
        return @verify_supported if defined?(@verify_supported)
        @verify_supported = begin
          # Use key generation as a proxy for whether or not the system has ML-DSA-44 and Ed25519 available.
          OpenSSL::PKey.generate_key("ML-DSA-44") != nil && OpenSSL::PKey.generate_key("Ed25519") != nil
        rescue OpenSSL::PKey::PKeyError
          false
        end
      end

      # Is this public key equal to another public key?
      #
      # other - Another SSHData::PublicKey::Base instance to compare with.
      #
      # Returns boolean.
      def ==(other)
        super && other.pk == pk
      end

      private

      def openssl_keys
        @openssl_keys ||= [
          read_public_key(MLDSA44_OID, pk.byteslice(0, MLDSA44_PUBLIC_KEY_SIZE)),
          read_public_key(ED25519_OID, pk.byteslice(MLDSA44_PUBLIC_KEY_SIZE, ED25519_PUBLIC_KEY_SIZE)),
        ]
      rescue OpenSSL::PKey::PKeyError => e
        raise AlgorithmError, "OpenSSL could not load an #{ALGO_MLDSA44_ED25519} public key: #{e.message}"
      end

      def read_public_key(oid, bytes)
        algorithm = OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::ObjectId.new(oid)])
        key = OpenSSL::ASN1::Sequence.new([algorithm, OpenSSL::ASN1::BitString.new(bytes)])
        OpenSSL::PKey.read(key.to_der)
      end
    end
  end
end
