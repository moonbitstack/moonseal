// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// How long a public key is as it travels: a P-256 point in the compressed SEC 1
/// form, one byte of parity and thirty-two bytes of coordinate.
pub let point_size : Int32 = 33

///|
/// How long a secret key is: a P-256 scalar, in [1, n).
pub let size : Int32 = 32

///|
/// What this recipient type calls itself in the header.
let kind : String = "p256tag"

///|
/// The string the format uses twice: as the HPKE `info`, and as the salt of the
/// tag.
let label : Bytes = b"age-encryption.org/p256tag"

///|
/// The prefix a public key is written with.
let hrp : String = "age1tag"

///|
/// HPKE suite for DHKEM(P-256, HKDF-SHA256) + HKDF-SHA256 + ChaCha20-Poly1305.
let suite : @hpke.Suite = {
  kem: @hpke.KemId::DhkemP256HkdfSha256,
  kdf: @hpke.KdfId::HkdfSha256,
  aead: @hpke.AeadId::ChaCha20Poly1305,
}

///|
/// The order of the P-256 group, big-endian.
let p256_order : Bytes = b"\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xbc\xe6\xfa\xad\xa7\x17\x9e\x84\xf3\xb9\xca\xc2\xfc\x63\x25\x51"

///|
/// The field's modulus, big-endian.
let p256_modulus : Bytes = b"\xff\xff\xff\xff\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"

///|
let sha256 : () -> &@cspec.Hash = fn() -> &@cspec.Hash { @sha2.Hasher::new() }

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
fn is_coordinate(value : BytesView) -> Bool {
  value.length() == size && below(value, p256_modulus)
}

///|
fn is_scalar(candidate : BytesView) -> Bool {
  candidate.length() == size &&
  !candidate.iter().all(fn(byte) { byte == b'\x00' }) &&
  below(candidate, p256_order)
}

///|
fn canonical(point : BytesView) -> Bool {
  if point.length() == 33 {
    (point[0] == b'\x02' || point[0] == b'\x03') &&
    is_coordinate(point.clamped_view(start=1))
  } else if point.length() == 65 {
    point[0] == b'\x04' &&
    is_coordinate(point.clamped_view(start=1, end=33)) &&
    is_coordinate(point.clamped_view(start=33, end=65))
  } else {
    false
  }
}

///|
fn p256_uncompressed(point : BytesView) -> Bytes raise @spec.Refused {
  guard canonical(point) else {
    raise @spec.Refused::Stanza(want="a P-256 point on the curve")
  }
  let key = @ecdsa.PublicKey::new(point) catch {
    _ => raise @spec.Refused::Stanza(want="a P-256 point on the curve")
  }
  key.bytes()
}

///|
/// Derive a P-256 scalar from a seed via RFC 9180 §7.1.3 `DeriveKeyPair`.
fn p256_from_seed(seed : BytesView) -> Bytes raise @spec.Refused {
  let id = b"KEM\x00\x10"
  let material = @buffer.Buffer(capacity=seed.length() + 32)
  material.write_bytesview(b"HPKE-v1")
  material.write_bytesview(id)
  material.write_bytesview(b"dkp_prk")
  material.write_bytesview(seed)
  let prk = @hkdf.extract(material.to_bytes(), sha256, salt=b""[:]).bytes()
  for counter in 0..<4 {
    let ctx = @buffer.Buffer(capacity=32)
    ctx.write_bytesview(b"\x00\x20HPKE-v1")
    ctx.write_bytesview(id)
    ctx.write_bytesview(b"candidate")
    ctx.write_byte(counter.to_byte())
    let candidate = @hkdf.expand(
      @hkdf.Prk::new(prk, sha256),
      info=ctx.to_bytes(),
      len=size,
    )
    if is_scalar(candidate) {
      return candidate
    }
  }
  raise @spec.Refused::Stanza(want="a P-256 scalar derived from a seed")
}

///|
/// A public key: a P-256 point, and the ability to seal a file key to it.
struct Recipient {
  key : Bytes
  point : Bytes
}

///|
/// From the thirty-three bytes of a compressed point.
pub fn Recipient::new(point : BytesView) -> Self raise @spec.Refused {
  if point.length() != point_size {
    raise @spec.Refused::Key(want=point_size, got=point.length())
  }
  { key: point.to_owned(), point: p256_uncompressed(point), }
}

///|
/// From its written form, `age1tag1…`.
pub fn Recipient::of(text : StringView) -> Self raise @spec.Refused {
  Recipient::new(
    @spec.text_key(text, hrp~, what="a key that starts with age1tag1"),
  )
}

///|
/// The written form, `age1tag1…`.
pub fn Recipient::code(self : Recipient) -> String {
  @keytext.encode(hrp, self.key(), kind=Bech32)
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
/// The raw key, compressed SEC 1 form.
pub fn Recipient::key(self : Recipient) -> BytesView {
  self.key
}

///|
/// The four-byte tag that names this key in a stanza.
pub fn Recipient::tag(self : Recipient, enc : BytesView) -> Bytes {
  @tag.compute(self.key(), enc, label~)
}

///|
fn compress(point : BytesView) -> Bytes {
  let out = @buffer.Buffer(capacity=point_size)
  let odd = (point[64].to_int() & 1) == 1
  out.write_byte(if odd { b'\x03' } else { b'\x02' })
  out.write_bytesview(point.clamped_view(start=1, end=33))
  out.to_bytes()
}

///|
/// The encrypting side via `@mooncrypt/hpke`.
pub impl @spec.Recipient for Recipient with fn wrap(self, file_key~, random~) {
  let (enc, body) = @hpke.seal_base(
    suite,
    self.point[:],
    label[:],
    b""[:],
    file_key,
    random,
  ) catch {
    _ => raise @spec.Refused::Stanza(want="a valid P-256 HPKE exchange")
  }
  @spec.Stanza::new(
    kind~,
    args=[
      @base64.encode(self.tag(enc), padding=false),
      @base64.encode(enc, padding=false),
    ],
    body~,
  )
}

///|
pub extend Recipient with @spec.Recipient::{wrap}

///|
/// A secret key: the scalar a device would hold, and nothing else.
struct Identity {
  scalar : FixedArray[Byte]
}

///|
/// From thirty-two bytes of scalar.
pub fn Identity::new(scalar : BytesView) -> Self raise @spec.Refused {
  if scalar.length() != size {
    raise @spec.Refused::Key(want=size, got=scalar.length())
  }
  { scalar: @crypt.mut_bytes(scalar), }
}

///|
/// A new scalar, drawn from `random`.
pub fn Identity::generate(
  random~ : &@moonseed.Source,
) -> Self raise @spec.Refused {
  let raw = @ecdh.generate(random) catch {
    why => raise @spec.Refused::Random(why)
  }
  { scalar: @crypt.mut_bytes(raw), }
}

///|
/// A scalar derived from a seed, by HPKE's `DeriveKeyPair`.
pub fn Identity::from_seed(seed : BytesView) -> Self raise @spec.Refused {
  { scalar: @crypt.mut_bytes(p256_from_seed(seed)), }
}

///|
/// The raw scalar, for handing to whatever does keep it.
pub fn Identity::key(self : Identity) -> BytesView {
  @crypt.bytes_of(self.scalar)
}

///|
/// Overwrite this identity's secret scalar bytes with zeroes.
pub fn Identity::wipe(self : Identity) -> Unit {
  @crypt.wipe_bytes(self.scalar)
}

///|
/// Run `f` with `identity`, wiping its secret scalar before returning or raising.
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
  let scalar = @crypt.bytes_of(self.scalar)
  let point = @ecdh.public(scalar[:]) catch {
    _ => abort("p256tag: a scalar in [1, n) always has a point")
  }
  { key: compress(point), point, }
}

///|
/// The decrypting side via `@mooncrypt/hpke`.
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
  guard enc.length() == 65 else {
    raise @spec.Refused::Stanza(want="a 65-byte encapsulation")
  }
  guard stanza.body.length() == 32 else {
    raise @spec.Refused::Stanza(want="a 32-byte body")
  }
  if !@crypt.eq(tag, self.public().tag(enc)) {
    return None
  }
  let scalar = @crypt.bytes_of(self.scalar)
  let plain = @hpke.open_base(
    suite,
    enc,
    scalar[:],
    label[:],
    b""[:],
    stanza.body[:],
  ) catch {
    _ => return None
  }
  Some(plain)
}

///|
pub extend Identity with @spec.Identity::{unwrap}
