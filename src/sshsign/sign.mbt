// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn hash_kind_of(alg : String) -> @sha2.Kind raise @spec.Refused {
  if alg == "sha512" {
    @sha2.Sha512
  } else if alg == "sha256" {
    @sha2.Sha256
  } else {
    raise @spec.Refused::Stanza(want="sha512 or sha256 hash algorithm")
  }
}

///|
fn ed25519_public_blob(pk : @ed25519.PublicKey) -> Bytes {
  let out = @buffer.Buffer(capacity=64)
  put_str(out, @utf8.encode(ed25519_type)[:])
  put_str(out, pk.bytes()[:])
  out.to_bytes()
}

///|
fn ed25519_sig_blob(sig : BytesView) -> Bytes {
  let out = @buffer.Buffer(capacity=96)
  put_str(out, @utf8.encode(ed25519_type)[:])
  put_str(out, sig)
  out.to_bytes()
}

///|
fn sign_with_digest(
  seed : BytesView,
  ns : String,
  hash_alg : String,
  digest : BytesView,
) -> SshSig raise @spec.Refused {
  guard ns.length() > 0 else {
    raise @spec.Refused::Stanza(want="non-empty SSHSIG namespace")
  }
  guard seed.length() == 32 else {
    raise @spec.Refused::Key(want=32, got=seed.length())
  }
  let sk = @ed25519.PrivateKey::of_secret(seed)
  let signed = sig_data(ns, b""[:], hash_alg, digest)
  let raw_sig = sk.sign(signed[:])
  {
    public_blob: ed25519_public_blob(sk.public()),
    ns,
    reserved: b"",
    hash_alg,
    sig_blob: ed25519_sig_blob(raw_sig[:]),
  }
}

///|
/// Sign `message` with a 32-byte Ed25519 seed under a mandatory namespace `ns`.
pub fn sign(
  seed : BytesView,
  message : BytesView,
  ns~ : String,
  hash_alg~ : String = "sha512",
) -> SshSig raise @spec.Refused {
  let kind = hash_kind_of(hash_alg)
  let digest = @sha2.hash(message, kind~)
  sign_with_digest(seed, ns, hash_alg, digest[:])
}

///|
/// Stream-hash `source` in constant memory and sign under a mandatory namespace `ns`.
pub fn sign_stream(
  seed : BytesView,
  source : &@moonseal.Source,
  ns~ : String,
  hash_alg~ : String = "sha512",
) -> SshSig raise @spec.Refused {
  let kind = hash_kind_of(hash_alg)
  let hasher = @sha2.Hasher::new(kind~)
  while true {
    let chunk = source.read(limit=65536)
    if chunk.length() == 0 {
      break
    }
    hasher.write(chunk[:])
  }
  let digest = hasher.finish()
  sign_with_digest(seed, ns, hash_alg, digest[:])
}
