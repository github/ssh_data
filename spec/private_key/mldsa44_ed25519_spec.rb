require_relative "../spec_helper"

describe SSHData::PrivateKey::MLDSA44ED25519 do
  let(:algo) { SSHData::PublicKey::ALGO_MLDSA44_ED25519 }
  let(:key) do
    test_seeds = ("\x00\xff".b * 16) + ("\x80\x00".b * 16)
    described_class.new(algo: algo, sk: test_seeds, comment: "test key")
  end

  def openssh_private_key(public_blob: key.public_key.rfc4253, pk: key.pk, sk: key.sk)
    body = SSHData::Encoding.encode_fields(
      [:uint32, 1], [:uint32, 1], [:string, algo], [:string, pk], [:string, sk], [:string, key.comment]
    )
    body += (1..(-body.bytesize % 8)).to_a.pack("C*")
    blob = SSHData::Encoding::OPENSSH_PRIVATE_KEY_MAGIC + SSHData::Encoding.encode_fields(
      [:string, "none"], [:string, "none"], [:string, ""], [:uint32, 1], [:string, public_blob], [:string, body]
    )
    "-----BEGIN OPENSSH PRIVATE KEY-----\n#{Base64.strict_encode64(blob)}\n-----END OPENSSH PRIVATE KEY-----\n"
  end

  it "reports an unavailable backend without exposing the seed in the error or its cause" do
    allow(OpenSSL::PKey).to receive(:generate_key).and_raise(OpenSSL::PKey::PKeyError, "seed material")

    expect { described_class.generate }.to raise_error(SSHData::AlgorithmError, /could not load/) do |error|
      expect(error.message).not_to include("seed material")
      expect(error.cause).to be_nil
    end
  end

  context "with ML-DSA-44 support" do
    before { require_mldsa44 }

    it "generates a key and signs without the legacy Ed25519 gem" do
      hide_const("Ed25519")
      key = described_class.generate

      expect(key.public_key.verify("message", key.sign("message"))).to be(true)
    end

    it "parses an ssh-keygen private key and signs for its matching public key" do
      parsed, = SSHData::PrivateKey.parse(fixture("mldsa44_ed25519_test_key"))
      public_key = SSHData::PublicKey.parse_openssh(fixture("mldsa44_ed25519_test_key.pub"))

      expect(parsed.public_key).to eq(public_key)
      expect(parsed.comment).to eq("ssh_data test-only key")
      expect(public_key.verify("message", parsed.sign("message"))).to be(true)
    end

    it "rejects truncated seeds and mismatches with either copy of the public key" do
      other_key = described_class.generate

      expect { SSHData::PrivateKey.parse(openssh_private_key(sk: key.sk.byteslice(0, 63))) }
        .to raise_error(SSHData::DecodeError, "bad private key length")
      expect { SSHData::PrivateKey.parse(openssh_private_key(pk: other_key.pk)) }
        .to raise_error(SSHData::DecodeError, "public key mismatch")
      expect { SSHData::PrivateKey.parse(openssh_private_key(public_blob: other_key.public_key.rfc4253)) }
        .to raise_error(SSHData::DecodeError, "public key mismatch")
    end
  end
end
