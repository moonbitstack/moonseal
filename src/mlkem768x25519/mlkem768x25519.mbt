// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// How long a seed is. One thirty-two-byte seed is the whole of a secret: the
/// ML-KEM key and the X25519 scalar are both expanded from it.
pub let size : Int32 = 32

///|
/// What this recipient type calls itself in the header.
let kind : String = "mlkem768x25519"

///|
/// HPKE KEM identifier for MLKEM768-X25519 (X-Wing).
let kem_id : Int32 = 0x647a

///|
/// The context string HPKE is keyed with, which keeps a ciphertext made here
/// from being read under some other use of the same KEM.
let info : Bytes = b"age-encryption.org/mlkem768x25519"

///|
/// The prefixes a public key and a secret key are written with.
let recipient_hrp : String = "age1pq"

///|
let identity_hrp : String = "age-secret-key-pq-"

///|
/// A public key: an ML-KEM-768 encapsulation key and an X25519 public key, as
/// the one 1216-byte string the hybrid KEM takes.
struct Recipient {
  key : Bytes
}

///|
/// From the 1216 bytes of a public key.
pub fn Recipient::new(key : BytesView) -> Self raise @spec.Refused {
  if key.length() != @hybrid.xwing_public_size {
    raise @spec.Refused::Key(want=@hybrid.xwing_public_size, got=key.length())
  }
  { key: key.to_owned(), }
}

///|
/// From its written form, `age1pq1…`.
pub fn Recipient::of(text : StringView) -> Self raise @spec.Refused {
  Recipient::new(
    @spec.text_key(
      text,
      hrp=recipient_hrp,
      what="a key that starts with age1pq1",
    ),
  )
}

///|
/// The written form, `age1pq1…`.
pub fn Recipient::code(self : Recipient) -> String {
  @keytext.encode(recipient_hrp, self.key, kind=Bech32)
}

///|
pub fn Recipient::to_string(self : Recipient) -> String {
  self.code()
}

///|
pub impl Show for Recipient with fn output(self, logger) {
  logger.write_string(self.code())
}

///|
/// The raw key, for comparing one recipient with another.
pub fn Recipient::key(self : Recipient) -> BytesView {
  self.key
}

///|
/// The encrypting side: one encapsulation, and the file key sealed under the
/// secret it produced.
pub impl @spec.Recipient for Recipient with fn wrap(self, file_key~, random~) {
  let pk = @hybrid.XWingPublic::new(self.key[:]) catch {
    _ => raise @spec.Refused::Stanza(want="an ML-KEM-768+X25519 public key")
  }
  // Preserve age's draw order: ML-KEM message first, then X25519 scalar.
  let message = @spec.draw(random, 32)
  let scalar = @spec.draw(random, 32)
  let (enc, shared) = pk.encapsulate_with(scalar, message) catch {
    _ => raise @spec.Refused::Stanza(want="a valid ML-KEM-768+X25519 exchange")
  }
  @spec.Stanza::new(
    kind~,
    args=[@base64.encode(enc, padding=false)],
    body=@crypt.hpke_seal(kem_id, shared, info, file_key),
  )
}

///|
pub extend Recipient with @spec.Recipient::{wrap}

///|
/// A secret key: the seed both halves are expanded from.
struct Identity {
  seed : FixedArray[Byte]
}

///|
/// A new seed, drawn from `random`.
pub fn Identity::generate(
  random~ : &@moonseed.Source,
) -> Self raise @spec.Refused {
  { seed: @crypt.mut_bytes(@spec.draw(random, size)), }
}

///|
/// From thirty-two bytes of seed.
pub fn Identity::new(seed : BytesView) -> Self raise @spec.Refused {
  if seed.length() != size {
    raise @spec.Refused::Key(want=size, got=seed.length())
  }
  { seed: @crypt.mut_bytes(seed), }
}

///|
/// From its written form, `AGE-SECRET-KEY-PQ-1…`.
pub fn Identity::of(text : StringView) -> Self raise @spec.Refused {
  Identity::new(
    @spec.text_key(
      text,
      hrp=identity_hrp,
      what="a key that starts with AGE-SECRET-KEY-PQ-1",
    ),
  )
}

///|
/// The written form, uppercase so that it is hard to mistake for a public key.
pub fn Identity::code(self : Identity) -> String {
  @keytext.encode(identity_hrp, @crypt.bytes_of(self.seed), kind=Bech32).to_upper()
}

///|
pub fn Identity::to_string(self : Identity) -> String {
  self.code()
}

///|
pub impl Show for Identity with fn output(self, logger) {
  logger.write_string(self.code())
}

///|
/// Overwrite this identity's secret seed bytes with zeroes.
pub fn Identity::wipe(self : Identity) -> Unit {
  @crypt.wipe_bytes(self.seed)
}

///|
/// Run `f` with `identity`, wiping its secret seed before returning or raising.
pub fn[T] with_identity(
  identity : Identity,
  f : (Identity) -> T raise @spec.Refused,
) -> T raise @spec.Refused {
  defer identity.wipe()
  f(identity)
}

///|
/// The public half, which is what a sender needs.
pub fn Identity::public(self : Identity) -> Recipient {
  let seed = @crypt.bytes_of(self.seed)
  let sk = @hybrid.XWingPrivate::from_seed(seed[:]) catch {
    _ => abort("mlkem768x25519: a 32-byte seed always has a public key")
  }
  { key: sk.public_key().bytes(), }
}

///|
/// The decrypting side.
///
/// The checks come before the KEM does: a stanza that is the wrong size is
/// refused without a decapsulation, because the time an answer takes is itself
/// an answer to whoever asked.
pub impl @spec.Identity for Identity with fn unwrap(self, stanza~) {
  if stanza.kind != kind {
    return None
  }
  guard stanza.args.length() == 1 else {
    raise @spec.Refused::Stanza(want="one argument: the encapsulation")
  }
  let enc = @base64.decode(stanza.args[0], padding=false, strict=true) catch {
    _ => raise @spec.Refused::Stanza(want="a base64 encapsulation")
  }
  guard enc.length() == @hybrid.xwing_ciphertext_size else {
    raise @spec.Refused::Stanza(want="a 1120-byte encapsulation")
  }
  guard stanza.body.length() == 32 else {
    raise @spec.Refused::Stanza(want="a 32-byte body")
  }
  let seed = @crypt.bytes_of(self.seed)
  let sk = @hybrid.XWingPrivate::from_seed(seed[:]) catch {
    _ => raise @spec.Refused::Stanza(want="a valid ML-KEM-768+X25519 seed")
  }
  let shared = sk.decapsulate(enc) catch {
    _ => raise @spec.Refused::Stanza(want="a valid ML-KEM-768+X25519 exchange")
  }
  return @crypt.hpke_open(kem_id, shared, info, stanza.body[:])
}

///|
pub extend Identity with @spec.Identity::{unwrap}
