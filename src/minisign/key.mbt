// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
let alg_legacy : Bytes = b"Ed"

///|
let alg_prehash : Bytes = b"ED"

///|
let kdf_scrypt : Bytes = b"Sc"

///|
let cksum_blake2 : Bytes = b"B2"

///|
let pub_raw_len : Int32 = 2 + 8 + 32

///|
let sec_raw_len : Int32 = 2 + 2 + 2 + 32 + 8 + 8 + 104

///|
let keybox_len : Int32 = 104

///|
/// A Minisign public key (`2B alg || 8B key_id || 32B Ed25519 public key`).
struct PublicKey {
  key_id : Bytes
  key : @ed25519.PublicKey
  comment : String
}

///|
/// Parse a `.pub` file text.
pub fn PublicKey::of(text : StringView) -> Self raise @spec.Refused {
  let lines = split_lines(text)
  guard lines.length() >= 2 else {
    raise @spec.Refused::Stanza(want="two-line minisign public key")
  }
  let comment = strip_prefix(lines[0], "untrusted comment: ")
  let raw = @base64.decode(lines[1], padding=true, strict=true) catch {
    _ => raise @spec.Refused::Stanza(want="base64 minisign public key")
  }
  guard raw.length() == pub_raw_len else {
    raise @spec.Refused::Key(want=pub_raw_len, got=raw.length())
  }
  guard raw.clamped_view(end=2).equal(alg_legacy[:]) else {
    raise @spec.Refused::Stanza(want="minisign Ed algorithm header")
  }
  let key_id = raw.clamped_view(start=2, end=10).to_owned()
  let key = @ed25519.PublicKey::new(raw.clamped_view(start=10, end=42)) catch {
    _ => raise @spec.Refused::Stanza(want="valid Ed25519 public key")
  }
  { key_id, key, comment, }
}

///|
/// Encode as a `.pub` file text.
pub fn PublicKey::code(self : PublicKey) -> String {
  let out = @buffer.Buffer(capacity=pub_raw_len)
  out.write_bytesview(alg_legacy[:])
  out.write_bytesview(self.key_id[:])
  out.write_bytesview(self.key.bytes()[:])
  let label = if self.comment.length() > 0 {
    self.comment
  } else {
    "minisign public key"
  }
  "untrusted comment: " +
  label +
  "\n" +
  @base64.encode(out.to_bytes(), padding=true) +
  "\n"
}

///|
pub fn PublicKey::key_id(self : PublicKey) -> BytesView {
  self.key_id
}

///|
pub fn PublicKey::comment(self : PublicKey) -> String {
  self.comment
}

///|
pub impl Show for PublicKey with fn output(self, logger) {
  logger.write_string(self.code())
}

///|
/// A Minisign secret key (`8B key_id || 32B Ed25519 seed`).
struct SecretKey {
  key_id : Bytes
  seed : FixedArray[Byte]
}

///|
/// Generate a fresh Minisign keypair from `random`.
pub fn SecretKey::generate(
  random~ : &@moonseed.Source,
) -> Self raise @spec.Refused {
  let key_id = @spec.draw(random, 8)
  let seed = @crypt.mut_bytes(@spec.draw(random, 32))
  { key_id, seed, }
}

///|
/// Derive the matching public key.
pub fn SecretKey::public(
  self : SecretKey,
  comment~ : String = "minisign public key",
) -> PublicKey {
  let sk = @ed25519.PrivateKey::of_secret(@crypt.bytes_of(self.seed))
  { key_id: self.key_id, key: sk.public(), comment, }
}

///|
/// Return the 8-byte key identifier.
pub fn SecretKey::key_id(self : SecretKey) -> BytesView {
  self.key_id
}

///|
/// Overwrite this secret key's seed bytes with zeroes.
pub fn SecretKey::wipe(self : SecretKey) -> Unit {
  @crypt.wipe_bytes(self.seed)
}

///|
/// Run `f` with `secret`, wiping its seed before returning or raising.
pub fn[T] with_secret(
  secret : SecretKey,
  f : (SecretKey) -> T raise @spec.Refused,
) -> T raise @spec.Refused {
  defer secret.wipe()
  f(secret)
}

///|
fn keybox_checksum(key_id : BytesView, sk64 : BytesView) -> Bytes {
  let hasher = @blake2.Hasher::new(kind=@blake2.Blake2b, len=32)
  hasher.write(alg_legacy[:])
  hasher.write(key_id)
  hasher.write(sk64)
  hasher.finish()
}

///|
fn xor_bytes(a : BytesView, b : BytesView) -> Bytes {
  let out = FixedArray::makei(a.length(), fn(i) {
    (a[i].to_int() ^ b[i].to_int()).to_byte()
  })
  @crypt.bytes_of(out)
}

///|
fn put_u64_le(buf : @buffer.Buffer, v : Int64) -> Unit {
  for i in 0..<8 {
    buf.write_byte(((v >> (i * 8)) & 0xFFL).to_byte())
  }
}

///|
fn get_u64_le(bytes : BytesView, at : Int32) -> Int64 {
  let mut v = 0L
  for i in 0..<8 {
    v = v | (bytes[at + i].to_int().to_int64() << (i * 8))
  }
  v
}

///|
/// Encrypt this secret key into a Minisign `scrypt`-protected key box string.
pub fn SecretKey::encrypt(
  self : SecretKey,
  passphrase : StringView,
  random~ : &@moonseed.Source,
  log_n~ : Int32 = 14,
  comment~ : String = "minisign encrypted secret key",
) -> String raise @spec.Refused {
  guard log_n >= 1 && log_n <= 20 else {
    raise @spec.Refused::Limit(want=20, got=log_n)
  }
  let salt = @spec.draw(random, 32)
  let sk = @ed25519.PrivateKey::of_secret(@crypt.bytes_of(self.seed))
  let sk64 = sk.bytes().add(sk.public().bytes())
  let cksum = keybox_checksum(self.key_id[:], sk64[:])
  let plain_box = @buffer.Buffer(capacity=keybox_len)
  plain_box.write_bytesview(self.key_id[:])
  plain_box.write_bytesview(sk64[:])
  plain_box.write_bytesview(cksum[:])
  let n_val = 1 << log_n
  let params = @scrypt.Params::new(n=n_val, r=8, p=1)
  let stream = @scrypt.key(
    @utf8.encode(passphrase),
    salt[:],
    params~,
    len=keybox_len,
  )
  let cipher_box = xor_bytes(plain_box.to_bytes()[:], stream[:])
  let out = @buffer.Buffer(capacity=sec_raw_len)
  out.write_bytesview(alg_legacy[:])
  out.write_bytesview(kdf_scrypt[:])
  out.write_bytesview(cksum_blake2[:])
  out.write_bytesview(salt[:])
  put_u64_le(out, log_n.to_int64())
  put_u64_le(out, (n_val * 1024).to_int64())
  out.write_bytesview(cipher_box[:])
  "untrusted comment: " +
  comment +
  "\n" +
  @base64.encode(out.to_bytes(), padding=true) +
  "\n"
}

///|
/// Decrypt a Minisign `scrypt`-protected secret key box string.
pub fn SecretKey::decrypt(
  text : StringView,
  passphrase : StringView,
) -> Self raise @spec.Refused {
  let lines = split_lines(text)
  guard lines.length() >= 2 else {
    raise @spec.Refused::Stanza(want="two-line minisign secret key")
  }
  let raw = @base64.decode(lines[1], padding=true, strict=true) catch {
    _ => raise @spec.Refused::Stanza(want="base64 minisign secret key")
  }
  guard raw.length() == sec_raw_len else {
    raise @spec.Refused::Key(want=sec_raw_len, got=raw.length())
  }
  guard raw.clamped_view(end=2).equal(alg_legacy[:]) &&
    raw.clamped_view(start=2, end=4).equal(kdf_scrypt[:]) &&
    raw.clamped_view(start=4, end=6).equal(cksum_blake2[:]) else {
    raise @spec.Refused::Stanza(want="minisign Ed/Sc/B2 key header")
  }
  let salt = raw.clamped_view(start=6, end=38)
  let log_n = get_u64_le(raw[:], 38).to_int()
  guard log_n >= 1 && log_n <= 20 else {
    raise @spec.Refused::Limit(want=20, got=log_n)
  }
  let params = @scrypt.Params::new(n=1 << log_n, r=8, p=1)
  let stream = @scrypt.key(
    @utf8.encode(passphrase),
    salt,
    params~,
    len=keybox_len,
  )
  let plain_box = xor_bytes(raw.clamped_view(start=54, end=158), stream[:])
  let key_id = plain_box.clamped_view(end=8).to_owned()
  let sk64 = plain_box.clamped_view(start=8, end=72)
  let stored = plain_box.clamped_view(start=72, end=104)
  let computed = keybox_checksum(key_id[:], sk64)
  if !@crypt.eq(stored, computed[:]) {
    raise @spec.Refused::Stanza(want="valid passphrase for minisign key")
  }
  { key_id, seed: @crypt.mut_bytes(sk64.clamped_view(end=32)), }
}

///|
fn split_lines(text : StringView) -> Array[String] {
  let out : Array[String] = []
  let cur = StringBuilder()
  for ch in text {
    if ch == '\n' {
      let line = cur.to_string()
      if line.length() > 0 {
        out.push(line)
      }
      cur.reset()
    } else if ch != '\r' {
      cur.write_char(ch)
    }
  }
  let tail = cur.to_string()
  if tail.length() > 0 {
    out.push(tail)
  }
  out
}

///|
fn strip_prefix(line : String, prefix : String) -> String {
  if line.has_prefix(prefix) {
    line.exact_view(start=prefix.length()).to_owned()
  } else {
    line
  }
}
