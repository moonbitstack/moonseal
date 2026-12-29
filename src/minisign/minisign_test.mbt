// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn pool_mini() -> @moonseed.Replay {
  @moonseed.Replay::new(
    Bytes::from_array(
      Array::makei(512, fn(i) { ((i * 29 + 3) % 256).to_byte() }),
    ),
  )
}

///|
test "minisign: prehashed and legacy sign/verify + trusted comment tamper rejection" {
  let rng = pool_mini()
  let sk = @minisign.SecretKey::generate(random=rng)
  let pk_text = sk.public(comment="release key").code()
  let pk = @minisign.PublicKey::of(pk_text)
  let msg = b"moonseal v0.4.0 artifact bytes"

  let sig = @minisign.sign(
    sk,
    msg,
    prehashed=true,
    trusted_comment="timestamp:1700000000 file:moonseal.tar",
  )
  let parsed = @minisign.Signature::of(sig.code())
  assert_true(@minisign.verify(pk, parsed, msg))
  assert_false(@minisign.verify(pk, parsed, b"tampered artifact"))

  let tampered_text = sig
    .code()
    .replace(old="timestamp:1700000000", new="timestamp:1700000001")
  let tampered = @minisign.Signature::of(tampered_text)
  assert_false(@minisign.verify(pk, tampered, msg))

  let legacy = @minisign.sign(sk, msg, prehashed=false, trusted_comment="leg")
  assert_true(@minisign.verify(pk, legacy, msg))
  assert_false(@minisign.verify(pk, legacy, b"wrong"))
}

///|
test "minisign: streaming sign_stream and verify_stream match whole-message sign" {
  let rng = pool_mini()
  let sk = @minisign.SecretKey::generate(random=rng)
  let pk = sk.public()
  let data = Bytes::from_array(
    Array::makei(150000, fn(i) { ((i * 7 + 19) % 256).to_byte() }),
  )
  let sig = @minisign.sign_stream(
    sk,
    @moonseal.BytesSource::new(data),
    trusted_comment="streamed",
  )
  assert_true(@minisign.verify(pk, sig, data))
  assert_true(
    @minisign.verify_stream(pk, sig, @moonseal.BytesSource::new(data)),
  )
}

///|
test "minisign: scrypt key box encrypt/decrypt and wipe" {
  let rng = pool_mini()
  let sk = @minisign.SecretKey::generate(random=rng)
  let pk = sk.public()
  let box = sk.encrypt("correct-horse", random=rng, log_n=4)
  let restored = @minisign.SecretKey::decrypt(box, "correct-horse")
  assert_eq(restored.public().key_id(), pk.key_id())
  let bad = try {
    ignore(@minisign.SecretKey::decrypt(box, "wrong-password"))
    false
  } catch {
    @spec.Refused::Stanza(..) => true
    _ => false
  }
  assert_true(bad)
  let sig = @minisign.with_secret(restored, fn(k) {
    @minisign.sign(k, b"hello", trusted_comment="ok")
  })
  assert_true(@minisign.verify(pk, sig, b"hello"))
}
