// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "sshsign: sign, PEM roundtrip, namespace isolation and allowed_signers" {
  let seed = Bytes::make(32, b'\x42')
  let msg = b"commit tree abc123"
  let sig = @sshsign.sign(seed, msg, ns="file")
  let decoded = @sshsign.SshSig::decode(sig.encode())
  assert_eq(decoded.ns(), "file")
  assert_eq(decoded.hash_alg(), "sha512")
  assert_true(@sshsign.verify(decoded, msg, ns="file"))
  // Cross-namespace replay MUST fail.
  assert_false(@sshsign.verify(decoded, msg, ns="git"))
  assert_false(@sshsign.verify(decoded, b"other message", ns="file"))

  let signers : Array[@sshsign.AllowedSigner] = [
    {
      principal: "alice@example.com",
      namespaces: ["file", "git*"],
      public_blob: decoded.public_blob().to_owned(),
    },
  ]
  assert_true(
    @sshsign.verify_allowed_signers(
      decoded,
      msg,
      signers,
      principal="alice@example.com",
      ns="file",
    ),
  )
  assert_false(
    @sshsign.verify_allowed_signers(
      decoded,
      msg,
      signers,
      principal="bob@example.com",
      ns="file",
    ),
  )
}

///|
test "sshsign: sha256 streaming sign/verify and empty namespace refusal" {
  let seed = Bytes::make(32, b'\x77')
  let data = Bytes::from_array(
    Array::makei(100000, fn(i) { ((i * 5 + 1) % 256).to_byte() }),
  )
  let sig = @sshsign.sign_stream(
    seed,
    @moonseal.BytesSource::new(data),
    ns="release",
    hash_alg="sha256",
  )
  assert_true(
    @sshsign.verify_stream(sig, @moonseal.BytesSource::new(data), ns="release"),
  )
  let refused = try {
    ignore(@sshsign.sign(seed, b"msg", ns=""))
    false
  } catch {
    @spec.Refused::Stanza(..) => true
    _ => false
  }
  assert_true(refused)
}
