// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// One entry from an OpenSSH `allowed_signers` file.
pub(all) struct AllowedSigner {
  principal : String
  namespaces : Array[String]
  public_blob : Bytes
}

///|
fn parse_ed25519_pubkey(blob : BytesView) -> @ed25519.PublicKey? {
  let cur : Cursor = { data: blob, at: 0, }
  let kind = cur.text() catch { _ => return None }
  if kind != ed25519_type {
    return None
  }
  let raw = cur.str() catch { _ => return None }
  if raw.length() != 32 || cur.at != blob.length() {
    return None
  }
  Some(@ed25519.PublicKey::new(raw) catch { _ => return None })
}

///|
fn parse_ed25519_sig(blob : BytesView) -> Bytes? {
  let cur : Cursor = { data: blob, at: 0, }
  let kind = cur.text() catch { _ => return None }
  if kind != ed25519_type {
    return None
  }
  let raw = cur.str() catch { _ => return None }
  if raw.length() != 64 || cur.at != blob.length() {
    return None
  }
  Some(raw.to_owned())
}

///|
fn verify_with_digest(
  sig : SshSig,
  ns : String,
  digest : BytesView,
  expected_blob : BytesView?,
) -> Bool {
  if ns.length() == 0 || sig.ns != ns {
    return false
  }
  match expected_blob {
    Some(blob) => if !@crypt.eq(blob, sig.public_blob[:]) { return false }
    None => ()
  }
  let pk = match parse_ed25519_pubkey(sig.public_blob[:]) {
    Some(k) => k
    None => return false
  }
  let raw_sig = match parse_ed25519_sig(sig.sig_blob[:]) {
    Some(s) => s
    None => return false
  }
  let signed = sig_data(sig.ns, sig.reserved[:], sig.hash_alg, digest)
  pk.verify(signed[:], raw_sig[:])
}

///|
/// Verify an `SshSig` over an in-memory `message` within namespace `ns`.
pub fn verify(
  sig : SshSig,
  message : BytesView,
  ns~ : String,
  public_blob? : BytesView,
) -> Bool {
  let kind = hash_kind_of(sig.hash_alg) catch { _ => return false }
  let digest = @sha2.hash(message, kind~)
  verify_with_digest(sig, ns, digest[:], public_blob)
}

///|
/// Stream-hash `source` in constant memory and verify `sig` within namespace `ns`.
pub fn verify_stream(
  sig : SshSig,
  source : &@moonseal.Source,
  ns~ : String,
  public_blob? : BytesView,
) -> Bool raise @spec.Refused {
  let kind = hash_kind_of(sig.hash_alg)
  let hasher = @sha2.Hasher::new(kind~)
  while true {
    let chunk = source.read(limit=65536)
    if chunk.length() == 0 {
      break
    }
    hasher.write(chunk[:])
  }
  let digest = hasher.finish()
  verify_with_digest(sig, ns, digest[:], public_blob)
}

///|
/// Check whether `principal` and `ns` are authorized by `entry`.
fn allows_ns(entry : AllowedSigner, ns : String) -> Bool {
  if entry.namespaces.length() == 0 {
    return true
  }
  for pat in entry.namespaces {
    if pat == ns || pat == "*" {
      return true
    }
    if pat.has_suffix("*") &&
      ns.has_prefix(pat.exact_view(end=pat.length() - 1)) {
      return true
    }
  }
  false
}

///|
/// Verify `sig` against an `allowed_signers` list for `principal` and `ns`.
pub fn verify_allowed_signers(
  sig : SshSig,
  message : BytesView,
  signers : Array[AllowedSigner],
  principal~ : String,
  ns~ : String,
) -> Bool {
  for entry in signers {
    if entry.principal != principal {
      continue
    }
    if !allows_ns(entry, ns) {
      continue
    }
    if verify(sig, message, ns~, public_blob=entry.public_blob[:]) {
      return true
    }
  }
  false
}
