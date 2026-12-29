// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// How long a public key is: an ML-KEM-768 encapsulation key with an
/// uncompressed P-256 point behind it.
pub let public_size : Int32 = 1184 + 65

///|
/// How long a secret key is: one thirty-two-byte seed.
pub let size : Int32 = 32

///|
let kind : String = "mlkem768p256tag"

///|
let kem_id : Int32 = 0x0050

///|
let label : Bytes = b"age-encryption.org/mlkem768p256tag"

///|
let hybrid_label : Bytes = b"MLKEM768-P256"

///|
let hrp : String = "age1tagpq"

///|
let point_at : Int32 = 1184

///|
let enc_size : Int32 = 1088 + 65

///|
let p256_order : Bytes = b"\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xbc\xe6\xfa\xad\xa7\x17\x9e\x84\xf3\xb9\xca\xc2\xfc\x63\x25\x51"

///|
let p256_modulus : Bytes = b"\xff\xff\xff\xff\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"

///|
fn below(value : BytesView, limit : BytesView) -> Bool {
  for i in 0..<size {
    let mine = value[i].to_int()
    let bound = limit[i].to_int()
    if mine < bound {
      return true
    }
    if mine > bound {
      return false
    }
  }
  false
}

///|
fn is_scalar(candidate : BytesView) -> Bool {
  candidate.length() == size &&
  !candidate.iter().all(fn(byte) { byte == b'\x00' }) &&
  below(candidate, p256_order)
}

///|
fn is_coord(value : BytesView) -> Bool {
  value.length() == size && below(value, p256_modulus)
}

///|
fn p256_uncompressed(point : BytesView) -> Bytes raise @spec.Refused {
  let ok = if point.length() == 33 {
    (point[0] == b'\x02' || point[0] == b'\x03') &&
    is_coord(point.clamped_view(start=1))
  } else if point.length() == 65 {
    point[0] == b'\x04' &&
    is_coord(point.clamped_view(start=1, end=33)) &&
    is_coord(point.clamped_view(start=33, end=65))
  } else {
    false
  }
  guard ok else {
    raise @spec.Refused::Stanza(want="a P-256 point on the curve")
  }
  let key = @ecdsa.PublicKey::new(point) catch {
    _ => raise @spec.Refused::Stanza(want="a P-256 point on the curve")
  }
  key.bytes()
}

///|
fn hybrid_material(seed : BytesView) -> Bytes {
  let mut len = 64 + size
  while true {
    let material = @sha3.shake256(seed, len)
    if is_scalar(material.clamped_view(start=64)) {
      return material
    }
    len = len + size
  }
  abort("unreachable")
}

///|
fn hybrid_combine(
  pq : BytesView,
  dh : BytesView,
  share : BytesView,
  public : BytesView,
) -> Bytes {
  let parts = @buffer.Buffer(capacity=64 + 64 + hybrid_label.length())
  parts.write_bytesview(pq)
  parts.write_bytesview(dh)
  parts.write_bytesview(share)
  parts.write_bytesview(public)
  parts.write_bytesview(hybrid_label)
  @sha3.hash(parts.to_bytes(), kind=@sha3.Sha3_256)
}

///|
fn hybrid_from_seed(seed : BytesView) -> Bytes {
  let material = @buffer.Buffer(capacity=seed.length() + 48)
  material.write_bytesview(seed)
  material.write_bytesview(b"HPKE-v1KEM\x00\x50")
  material.write_bytesview(b"\x00\x0dDeriveKeyPair")
  material.write_bytesview(b"\x00\x20")
  @sha3.shake256(material.to_bytes(), size)
}

///|
/// A public key: an ML-KEM-768 encapsulation key and a P-256 point, as one
/// 1249-byte string.
struct Recipient {
  key : Bytes
}

///|
/// From the 1249 bytes of a public key.
pub fn Recipient::new(key : BytesView) -> Self raise @spec.Refused {
  if key.length() != public_size {
    raise @spec.Refused::Key(want=public_size, got=key.length())
  }
  ignore(
    @mlkem.PublicKey::new(kind=@mlkem.K768, key.clamped_view(end=point_at)) catch {
      _ => raise @spec.Refused::Stanza(want="an ML-KEM-768 encapsulation key")
    },
  )
  ignore(p256_uncompressed(key.clamped_view(start=point_at)))
  { key: key.to_owned(), }
}

///|
/// From its written form, `age1tagpq1…`.
pub fn Recipient::of(text : StringView) -> Self raise @spec.Refused {
  Recipient::new(
    @spec.text_key(text, hrp~, what="a key that starts with age1tagpq1"),
  )
}

///|
/// The written form, `age1tagpq1…`.
pub fn Recipient::code(self : Recipient) -> String {
  @keytext.encode(hrp, self.key, kind=Bech32)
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
pub fn Recipient::key(self : Recipient) -> BytesView {
  self.key
}

///|
pub fn Recipient::tag(self : Recipient, enc : BytesView) -> Bytes {
  @tag.compute(self.key.clamped_view(start=point_at), enc, label~)
}

///|
pub impl @spec.Recipient for Recipient with fn wrap(self, file_key~, random~) {
  let pq = @mlkem.PublicKey::new(
    kind=@mlkem.K768,
    self.key.clamped_view(end=point_at),
  ) catch {
    _ => raise @spec.Refused::Stanza(want="an ML-KEM-768 encapsulation key")
  }
  let message = @spec.draw(random, 32)
  let sent = pq.encapsulate_with(message) catch {
    _ => raise @spec.Refused::Stanza(want="an ML-KEM-768 encapsulation key")
  }
  let scalar = @ecdh.generate(random) catch {
    why => raise @spec.Refused::Random(why)
  }
  let share = @ecdh.public(scalar) catch {
    _ => raise @spec.Refused::Stanza(want="a valid P-256 scalar")
  }
  let theirs = self.key.clamped_view(start=point_at)
  let dh = @ecdh.shared(scalar, theirs) catch {
    _ => raise @spec.Refused::Stanza(want="a P-256 point on the curve")
  }
  let enc = sent.ciphertext.add(share)
  let shared = hybrid_combine(sent.secret, dh, share, theirs)
  @spec.Stanza::new(
    kind~,
    args=[
      @base64.encode(self.tag(enc), padding=false),
      @base64.encode(enc, padding=false),
    ],
    body=@crypt.hpke_seal(kem_id, shared, label, file_key),
  )
}

///|
pub extend Recipient with @spec.Recipient::{wrap}

///|
/// A secret key: one seed, from which both halves are expanded.
struct Identity {
  seed : FixedArray[Byte]
}

///|
pub fn Identity::new(seed : BytesView) -> Self raise @spec.Refused {
  if seed.length() != size {
    raise @spec.Refused::Key(want=size, got=seed.length())
  }
  { seed: @crypt.mut_bytes(seed), }
}

///|
pub fn Identity::generate(
  random~ : &@moonseed.Source,
) -> Self raise @spec.Refused {
  { seed: @crypt.mut_bytes(@spec.draw(random, size)), }
}

///|
pub fn Identity::from_seed(seed : BytesView) -> Self {
  { seed: @crypt.mut_bytes(hybrid_from_seed(seed)), }
}

///|
pub fn Identity::key(self : Identity) -> BytesView {
  @crypt.bytes_of(self.seed)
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
pub fn Identity::public(self : Identity) -> Recipient {
  let seed = @crypt.bytes_of(self.seed)
  let material = hybrid_material(seed[:])
  let pq = @mlkem.PrivateKey::from_seed(
    kind=@mlkem.K768,
    material.clamped_view(end=64),
  ) catch {
    _ => abort("mlkem768p256tag: invalid ML-KEM-768 seed")
  }
  let point = @ecdh.public(material.clamped_view(start=64)) catch {
    _ => abort("mlkem768p256tag: invalid P-256 scalar")
  }
  { key: pq.encapsulation_key().bytes().add(point), }
}

///|
pub impl @spec.Identity for Identity with fn unwrap(self, stanza~) {
  if stanza.kind != kind {
    return None
  }
  guard stanza.args.length() == 2 else {
    raise @spec.Refused::Stanza(want="two arguments: the tag and the point")
  }
  let tag = @base64.decode(stanza.args[0], padding=false, strict=true) catch {
    _ => raise @spec.Refused::Stanza(want="a base64 tag")
  }
  guard tag.length() == 4 else {
    raise @spec.Refused::Stanza(want="a four-byte tag")
  }
  let enc = @base64.decode(stanza.args[1], padding=false, strict=true) catch {
    _ => raise @spec.Refused::Stanza(want="a base64 encapsulation")
  }
  guard enc.length() == enc_size else {
    raise @spec.Refused::Stanza(want="a 1153-byte encapsulation")
  }
  guard stanza.body.length() == 32 else {
    raise @spec.Refused::Stanza(want="a 32-byte body")
  }
  if !@crypt.eq(tag, self.public().tag(enc)) {
    return None
  }
  let seed = @crypt.bytes_of(self.seed)
  let material = hybrid_material(seed[:])
  let pq = @mlkem.PrivateKey::from_seed(
    kind=@mlkem.K768,
    material.clamped_view(end=64),
  ) catch {
    _ => raise @spec.Refused::Stanza(want="invalid ML-KEM-768 seed")
  }
  let ss_pq = pq.decapsulate(enc.clamped_view(end=1088)) catch {
    _ => raise @spec.Refused::Stanza(want="an ML-KEM-768 ciphertext")
  }
  let share = enc.clamped_view(start=1088)
  let ec_sk = material.clamped_view(start=64)
  let dh = @ecdh.shared(ec_sk, share) catch {
    _ => raise @spec.Refused::Stanza(want="a P-256 point on the curve")
  }
  let theirs = @ecdh.public(ec_sk) catch {
    _ => raise @spec.Refused::Stanza(want="a P-256 scalar in [1, n)")
  }
  let shared = hybrid_combine(ss_pq, dh, share, theirs)
  return @crypt.hpke_open(kem_id, shared, label, stanza.body[:])
}

///|
pub extend Identity with @spec.Identity::{unwrap}
