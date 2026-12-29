// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Overwrite every byte in `secret` with zero.
pub fn wipe_bytes(secret : FixedArray[Byte]) -> Unit {
  for i in 0..<secret.length() {
    secret[i] = b'\x00'
  }
}

///|
/// Read-only bytes view copied from a mutable secret buffer.
pub fn bytes_of(secret : FixedArray[Byte]) -> Bytes {
  Bytes::from_array(Array::makei(secret.length(), fn(i) { secret[i] }))
}

///|
/// Copy a byte view into a mutable secret buffer that can be wiped later.
pub fn mut_bytes(view : BytesView) -> FixedArray[Byte] {
  FixedArray::makei(view.length(), fn(i) { view[i] })
}

///|
/// Two bytes, big-endian, which HPKE puts in front of every length it hashes.
fn u16_be(value : Int32) -> Bytes {
  Bytes::from_array([(value >> 8).to_byte(), value.to_byte()])
}

///|
/// The suite identifier of RFC 9180 §5.1 for HKDF-SHA256 (0x0001) and
/// ChaCha20-Poly1305 (0x0003).
fn hpke_suite(kem_id : Int32) -> Bytes {
  let out = @buffer.Buffer(capacity=10)
  out.write_bytesview(b"HPKE")
  out.write_bytesview(u16_be(kem_id))
  out.write_bytesview(b"\x00\x01\x00\x03")
  out.to_bytes()
}

///|
/// HKDF-Extract with RFC 9180's `HPKE-v1` label prefix.
fn hpke_extract(
  id : BytesView,
  salt : BytesView,
  label : String,
  ikm : BytesView,
) -> Bytes {
  let material = @buffer.Buffer(capacity=id.length() + label.length() + 32)
  material.write_bytesview(b"HPKE-v1")
  material.write_bytesview(id)
  material.write_bytesview(@utf8.encode(label))
  material.write_bytesview(ikm)
  @hkdf.extract(material.to_bytes(), sha256, salt~).bytes()
}

///|
/// HKDF-Expand with RFC 9180's `HPKE-v1` label prefix.
fn hpke_expand(
  id : BytesView,
  prk : BytesView,
  label : String,
  info : BytesView,
  len : Int32,
) -> Bytes {
  let context = @buffer.Buffer(capacity=id.length() + label.length() + 40)
  context.write_bytesview(u16_be(len))
  context.write_bytesview(b"HPKE-v1")
  context.write_bytesview(id)
  context.write_bytesview(@utf8.encode(label))
  context.write_bytesview(info)
  @hkdf.expand(@hkdf.Prk::new(prk, sha256), info=context.to_bytes(), len~)
}

///|
/// Base-mode key and nonce for a hybrid KEM suite not yet in `@mooncrypt/hpke`.
fn hpke_schedule(
  kem_id : Int32,
  shared : BytesView,
  info : BytesView,
) -> (Bytes, Bytes) {
  let id = hpke_suite(kem_id)
  let psk_id_hash = hpke_extract(id, b""[:], "psk_id_hash", b""[:])
  let info_hash = hpke_extract(id, b""[:], "info_hash", info)
  let schedule = @buffer.Buffer(capacity=1 + psk_id_hash.length() * 2)
  schedule.write_byte(b'\x00')
  schedule.write_bytesview(psk_id_hash)
  schedule.write_bytesview(info_hash)
  let secret = hpke_extract(id, shared, "secret", b""[:])
  let sched_bytes = schedule.to_bytes()
  (
    hpke_expand(id, secret, "key", sched_bytes, 32),
    hpke_expand(id, secret, "base_nonce", sched_bytes, 12),
  )
}

///|
/// Seal one message under RFC 9180 base mode (ChaCha20-Poly1305, seq=0).
pub fn hpke_seal(
  kem_id : Int32,
  shared : BytesView,
  info : BytesView,
  plain : BytesView,
) -> Bytes {
  let (key, nonce) = hpke_schedule(kem_id, shared, info)
  seal(key, nonce, plain)
}

///|
/// Open one message under RFC 9180 base mode (ChaCha20-Poly1305, seq=0).
pub fn hpke_open(
  kem_id : Int32,
  shared : BytesView,
  info : BytesView,
  cipher : BytesView,
) -> Bytes? {
  let (key, nonce) = hpke_schedule(kem_id, shared, info)
  open(key, nonce, cipher)
}
