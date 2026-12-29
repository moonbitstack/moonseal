// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// OpenSSH `bcrypt_pbkdf` key derivation function.
//
// https://flak.tedunangst.com/post/bcrypt-pbkdf
// https://github.com/openssh/openssh-portable/blob/master/openbsd-compat/bcrypt_pbkdf.c

///|
let bcrypt_words : Int32 = 8

///|
let bcrypt_hash_size : Int32 = bcrypt_words * 4

///|
let bcrypt_ciphertext : Bytes = b"OxychromaticBlowfishSwatDynamite"

///|
priv struct BfState {
  p : FixedArray[UInt32]
  s : FixedArray[UInt32]
}

///|
fn bf_fresh() -> BfState {
  let p = FixedArray::makei(18, fn(i) { p_initial[i] })
  let s = FixedArray::makei(1024, fn(i) { s_initial[i] })
  { p, s, }
}

///|
fn bf_stream_word(data : BytesView, at : Int32) -> UInt32 {
  let n = data.length()
  let mut w = 0U
  for i in 0..<4 {
    w = (w << 8) | data[(at + i) % n].to_int().reinterpret_as_uint()
  }
  w
}

///|
fn bf_f(st : BfState, x : UInt32) -> UInt32 {
  let s = st.s
  let a = s[(x >> 24).reinterpret_as_int()]
  let b = s[256 + ((x >> 16) & 0xFFU).reinterpret_as_int()]
  let c = s[512 + ((x >> 8) & 0xFFU).reinterpret_as_int()]
  let d = s[768 + (x & 0xFFU).reinterpret_as_int()]
  ((a + b) ^ c) + d
}

///|
fn bf_encipher(st : BfState, xl : UInt32, xr : UInt32) -> (UInt32, UInt32) {
  let p = st.p
  let mut l = xl
  let mut r = xr
  for i in 0..<16 {
    l = l ^ p[i]
    r = r ^ bf_f(st, l)
    let t = l
    l = r
    r = t
  }
  let t = l
  l = r
  r = t
  (l ^ p[17], r ^ p[16])
}

///|
fn bf_expand_key(st : BfState, key : BytesView) -> Unit {
  let mut at = 0
  for i in 0..<18 {
    st.p[i] = st.p[i] ^ bf_stream_word(key, at)
    at = at + 4
  }
  let mut l = 0U
  let mut r = 0U
  for i in 0..<9 {
    let (a, b) = bf_encipher(st, l, r)
    st.p[2 * i] = a
    st.p[2 * i + 1] = b
    l = a
    r = b
  }
  for box in 0..<4 {
    for i in 0..<128 {
      let (a, b) = bf_encipher(st, l, r)
      st.s[box * 256 + 2 * i] = a
      st.s[box * 256 + 2 * i + 1] = b
      l = a
      r = b
    }
  }
}

///|
fn bf_expand_state(st : BfState, salt : BytesView, key : BytesView) -> Unit {
  let mut at = 0
  for i in 0..<18 {
    st.p[i] = st.p[i] ^ bf_stream_word(key, at)
    at = at + 4
  }
  let mut l = 0U
  let mut r = 0U
  let mut sat = 0
  for i in 0..<9 {
    l = l ^ bf_stream_word(salt, sat)
    r = r ^ bf_stream_word(salt, sat + 4)
    sat = sat + 8
    let (a, b) = bf_encipher(st, l, r)
    st.p[2 * i] = a
    st.p[2 * i + 1] = b
    l = a
    r = b
  }
  for box in 0..<4 {
    for i in 0..<128 {
      l = l ^ bf_stream_word(salt, sat)
      r = r ^ bf_stream_word(salt, sat + 4)
      sat = sat + 8
      let (a, b) = bf_encipher(st, l, r)
      st.s[box * 256 + 2 * i] = a
      st.s[box * 256 + 2 * i + 1] = b
      l = a
      r = b
    }
  }
}

///|
fn bcrypt_hash(sha2pass : BytesView, sha2salt : BytesView) -> Bytes {
  let st = bf_fresh()
  bf_expand_state(st, sha2salt, sha2pass)
  for _ in 0..<64 {
    bf_expand_key(st, sha2salt)
    bf_expand_key(st, sha2pass)
  }
  let cdata = FixedArray::makei(bcrypt_words, fn(i) {
    bf_stream_word(bcrypt_ciphertext[:], i * 4)
  })
  for _ in 0..<64 {
    for j in 0..<(bcrypt_words / 2) {
      let (a, b) = bf_encipher(st, cdata[j * 2], cdata[j * 2 + 1])
      cdata[j * 2] = a
      cdata[j * 2 + 1] = b
    }
  }
  let out = FixedArray::make(bcrypt_hash_size, b'\x00')
  for i in 0..<bcrypt_words {
    let w = cdata[i]
    out[i * 4 + 0] = ((w >> 24) & 0xFFU).to_byte()
    out[i * 4 + 1] = ((w >> 16) & 0xFFU).to_byte()
    out[i * 4 + 2] = ((w >> 8) & 0xFFU).to_byte()
    out[i * 4 + 3] = (w & 0xFFU).to_byte()
  }
  @crypt.bytes_of(out)
}

///|
/// Derive `key_len` bytes from `pass` and `salt` using OpenSSH's `bcrypt_pbkdf`.
pub fn bcrypt_pbkdf(
  pass : BytesView,
  salt : BytesView,
  rounds : Int32,
  key_len : Int32,
) -> Bytes raise @spec.Refused {
  if pass.length() == 0 || salt.length() == 0 || rounds < 1 || key_len < 1 {
    raise @spec.Refused::Stanza(want="valid bcrypt_pbkdf parameters")
  }
  if rounds > 1024 {
    raise @spec.Refused::Limit(want=1024, got=rounds)
  }
  let sha2pass = @sha2.hash(pass, kind=@sha2.Sha512)
  let stride = (key_len + bcrypt_hash_size - 1) / bcrypt_hash_size
  let out_key = FixedArray::make(key_len, b'\x00')
  let mut amt = key_len
  let mut count = 1
  while amt > 0 {
    let countsalt = @buffer.Buffer(capacity=salt.length() + 4)
    countsalt.write_bytesview(salt)
    countsalt.write_byte(((count >> 24) & 0xFF).to_byte())
    countsalt.write_byte(((count >> 16) & 0xFF).to_byte())
    countsalt.write_byte(((count >> 8) & 0xFF).to_byte())
    countsalt.write_byte((count & 0xFF).to_byte())
    let sha2salt = @sha2.hash(countsalt.to_bytes(), kind=@sha2.Sha512)
    let mut tmpout = bcrypt_hash(sha2pass[:], sha2salt[:])
    let acc = FixedArray::makei(bcrypt_hash_size, fn(i) { tmpout[i] })
    for _ in 1..<rounds {
      let next_salt = @sha2.hash(tmpout[:], kind=@sha2.Sha512)
      tmpout = bcrypt_hash(sha2pass[:], next_salt[:])
      for i in 0..<bcrypt_hash_size {
        acc[i] = (acc[i].to_int() ^ tmpout[i].to_int()).to_byte()
      }
    }
    let chunk = if amt < bcrypt_hash_size { amt } else { bcrypt_hash_size }
    for i in 0..<chunk {
      let dest = i * stride + (count - 1)
      if dest < key_len {
        out_key[dest] = acc[i]
      }
    }
    amt = amt - chunk
    count = count + 1
  }
  @crypt.bytes_of(out_key)
}
