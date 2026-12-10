require_relative "../spec_helper"

describe SSHData::PublicKey::MLDSA44ED25519 do
  let(:key_path) { "signatures/mldsa44-ed25519.pub" }
  let(:algo) { SSHData::PublicKey::ALGO_MLDSA44_ED25519 }
  let(:signature) { SSHData::Signature.parse_pem(fixture("signatures/message.mldsa44-ed25519.sig")) }
  let(:message) { fixture("signatures/message") }
  let(:raw_sig) { SSHData::Encoding.decode_signature(signature.signature)[1] }

  subject { SSHData::PublicKey.parse_openssh(fixture(key_path)) }

  it "round-trips an OpenSSH public key and matches its ssh-keygen fingerprint" do
    expect(subject.openssh).to eq(fixture(key_path).strip)
    expect(subject.fingerprint).to eq("2yzBfzASXVTkxLR07CEsC97ReDF8nDtJsLlkghouJUA")
  end

  it "rejects a public key without both complete components" do
    truncated_key = SSHData::Encoding.encode_fields(
      [:string, algo], [:string, subject.pk.byteslice(0, 1312)]
    )
    expect { SSHData::PublicKey.parse_rfc4253(truncated_key) }.to raise_error(SSHData::DecodeError, "bad public key length")
  end

  it "rejects malformed signatures before invoking OpenSSL" do
    wrong_algo = SSHData::Encoding.encode_signature("ssh-ed25519", raw_sig)
    truncated = SSHData::Encoding.encode_signature(algo, raw_sig.byteslice(0, 2420))

    expect { subject.verify("", wrong_algo) }.to raise_error(SSHData::DecodeError, /bad signature algorithm/)
    expect { subject.verify("", truncated) }.to raise_error(SSHData::DecodeError, "bad signature length")
    expect { subject.verify("", signature.signature + "\0") }.to raise_error(SSHData::DecodeError, "unexpected trailing data")
  end

  it "reports unavailable OpenSSL support when verifying, not when parsing" do
    allow(OpenSSL::PKey).to receive(:read).and_raise(OpenSSL::PKey::PKeyError)

    expect { subject.verify("", signature.signature) }.to raise_error(SSHData::AlgorithmError, /OpenSSL could not load/)
  end

  it "reports unavailable if cannot create Ed25519" do
    allow(OpenSSL::PKey).to receive(:generate_key).with("ML-DSA-44").and_return(Object.new)
    allow(OpenSSL::PKey).to receive(:generate_key).with("Ed25519").and_raise(OpenSSL::PKey::PKeyError)
    expect(Class.new(described_class).verify_supported?).to be(false)
  end

  it "reports unavailable if cannot create ML-DSA-44" do
    allow(OpenSSL::PKey).to receive(:generate_key).with("ML-DSA-44").and_raise(OpenSSL::PKey::PKeyError)
    expect(Class.new(described_class).verify_supported?).to be(false)
  end

  it "reports available if both are created" do
    expect(OpenSSL::PKey).to receive(:generate_key).with("ML-DSA-44").and_return(Object.new).once
    expect(OpenSSL::PKey).to receive(:generate_key).with("Ed25519").and_return(Object.new).once
    key_class = Class.new(described_class)
    expect(key_class.verify_supported?).to be(true)

    # Call a second time to verify it's memoized. The mock expect only permits one call.
    expect(key_class.verify_supported?).to be(true)
  end

  describe "OpenSSH signature verification" do
    before { require_mldsa44 }

    it "verifies without the legacy Ed25519 gem" do
      hide_const("Ed25519")

      expect(signature.public_key).to eq(subject)
      expect(signature.verify(message)).to be(true)
      expect(signature.verify(message + "tampered")).to be(false)
    end

    { "ML-DSA-44" => 0, "Ed25519" => 2420 }.each do |component, offset|
      it "rejects a signature with a modified #{component} component" do
        raw_sig.setbyte(offset, raw_sig.getbyte(offset) ^ 1)
        signature.signature.replace(SSHData::Encoding.encode_signature(algo, raw_sig))

        expect(signature.verify(message)).to be(false)
      end
    end
  end
end
