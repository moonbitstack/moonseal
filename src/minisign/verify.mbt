// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn sign_digest(
  secret : SecretKey,
  payload : BytesView,
  prehashed : Bool,
  untrusted_comment : String,
  trusted_comment : String,
) -> Signature {
  let sk = @ed25519.PrivateKey::of_secret(@crypt.bytes_of(secret.seed))
  let sig = sk.sign(payload)
  let gmsg = @buffer.Buffer(capacity=sig.length() + trusted_comment.length())
  gmsg.write_bytesview(sig[:])
  gmsg.write_bytesview(@utf8.encode(trusted_comment))
  let global_sig = sk.sign(gmsg.to_bytes()[:])
  {
    prehashed,
    key_id: secret.key_id,
    sig,
    untrusted_comment,
    trusted_comment,
    global_sig,
  }
}

///|
/// Sign `message` in memory (prehashed `ED` by default, or legacy `Ed`).
pub fn sign(
  secret : SecretKey,
  message : BytesView,
  prehashed~ : Bool = true,
  untrusted_comment~ : String = "signature from moonseal",
  trusted_comment~ : String = "",
) -> Signature {
  let payload = if prehashed {
    @blake2.hash(message, kind=@blake2.Blake2b, len=64)
  } else {
    message.to_owned()
  }
  sign_digest(secret, payload[:], prehashed, untrusted_comment, trusted_comment)
}

///|
/// Stream-hash `source` with BLAKE2b-512 in constant memory and sign (`ED`).
pub fn sign_stream(
  secret : SecretKey,
  source : &@moonseal.Source,
  untrusted_comment~ : String = "signature from moonseal",
  trusted_comment~ : String = "",
) -> Signature raise @spec.Refused {
  let hasher = @blake2.Hasher::new(kind=@blake2.Blake2b, len=64)
  while true {
    let chunk = source.read(limit=65536)
    if chunk.length() == 0 {
      break
    }
    hasher.write(chunk[:])
  }
  let digest = hasher.finish()
  sign_digest(secret, digest[:], true, untrusted_comment, trusted_comment)
}

///|
fn verify_digest(pk : PublicKey, sig : Signature, payload : BytesView) -> Bool {
  if !@crypt.eq(pk.key_id[:], sig.key_id[:]) {
    return false
  }
  if !pk.key.verify(payload, sig.sig[:]) {
    return false
  }
  let gmsg = @buffer.Buffer(
    capacity=sig.sig.length() + sig.trusted_comment.length(),
  )
  gmsg.write_bytesview(sig.sig[:])
  gmsg.write_bytesview(@utf8.encode(sig.trusted_comment))
  pk.key.verify(gmsg.to_bytes()[:], sig.global_sig[:])
}

///|
/// Verify a Minisign signature over an in-memory `message`.
pub fn verify(pk : PublicKey, sig : Signature, message : BytesView) -> Bool {
  let payload = if sig.prehashed {
    @blake2.hash(message, kind=@blake2.Blake2b, len=64)
  } else {
    message.to_owned()
  }
  verify_digest(pk, sig, payload[:])
}

///|
/// Stream-hash `source` with BLAKE2b-512 in constant memory and verify (`ED`).
pub fn verify_stream(
  pk : PublicKey,
  sig : Signature,
  source : &@moonseal.Source,
) -> Bool raise @spec.Refused {
  if !sig.prehashed {
    let full = @moonseal.drain(source)
    return verify(pk, sig, full[:])
  }
  let hasher = @blake2.Hasher::new(kind=@blake2.Blake2b, len=64)
  while true {
    let chunk = source.read(limit=65536)
    if chunk.length() == 0 {
      break
    }
    hasher.write(chunk[:])
  }
  let digest = hasher.finish()
  verify_digest(pk, sig, digest[:])
}
