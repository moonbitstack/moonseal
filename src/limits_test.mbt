// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn pool_limits() -> @moonseed.Replay {
  @moonseed.Replay::new(
    Bytes::from_array(
      Array::makei(4096, fn(i) { ((i * 31 + 17) % 256).to_byte() }),
    ),
  )
}

///|
struct CountingSource {
  data : Bytes
  mut reads : Int32
  mut bytes_read : Int64
}

///|
impl @slice.ByteSource for CountingSource with fn length(self) {
  self.data.length().to_int64()
}

///|
impl @slice.ByteSource for CountingSource with fn read_at(self, offset, dst) {
  self.reads = self.reads + 1
  let start = offset.to_int()
  if start < 0 || start >= self.data.length() {
    return 0
  }
  let avail = self.data.length() - start
  let take = if avail < dst.length() { avail } else { dst.length() }
  let piece = self.data.clamped_view(start~, end=start + take)
  dst.copy_from(piece)
  self.bytes_read = self.bytes_read + take.to_int64()
  take
}

///|
test "limits: resolve_limits follows Preset < Limits < Flat precedence" {
  let preset = @moonseal.resolve_limits()
  assert_eq(preset.max_stanzas, 256)
  let custom : @moonseal.Limits = {
    max_header_bytes: 4096,
    max_stanzas: 4,
    max_scrypt_log_n: 16,
    max_payload_bytes: 1024,
  }
  let resolved = @moonseal.resolve_limits(opts=custom, max_stanzas=2)
  assert_eq(resolved.max_header_bytes, 4096)
  assert_eq(resolved.max_stanzas, 2)
  assert_eq(resolved.max_scrypt_log_n, 16)
  assert_eq(resolved.max_payload_bytes, 1024)
}

///|
test "limits: max_stanzas aborts open_with with Refused::Limit" {
  let rng = pool_limits()
  let a = @x25519.Identity::generate(random=rng)
  let b = @x25519.Identity::generate(random=rng)
  let box = @moonseal.seal([a.public(), b.public()], b"hello", random=rng)
  let refused = try {
    ignore(@moonseal.open_with([a], box, max_stanzas=1))
    false
  } catch {
    @spec.Refused::Limit(want=1, got=2) => true
    _ => false
  }
  assert_true(refused)
}

///|
test "limits: streaming open_stream_with aborts when payload exceeds quota" {
  let rng = pool_limits()
  let id = @x25519.Identity::generate(random=rng)
  let plain = Bytes::make(140000, b'A')
  let box = @moonseal.seal([id.public()], plain, random=rng)
  let sink = @moonseal.BytesSink::new()
  let refused = try {
    @moonseal.open_stream_with(
      sink,
      [id],
      @moonseal.BytesSource::new(box),
      max_payload_bytes=100000,
    )
    false
  } catch {
    @spec.Refused::Limit(want=100000, ..) => true
    _ => false
  }
  assert_true(refused)
}

///|
test "inspect: extracts metadata without any private identity" {
  let rng = pool_limits()
  let id = @x25519.Identity::generate(random=rng)
  let box = @moonseal.seal([id.public()], b"secret payload", random=rng)
  let info = @moonseal.inspect(box)
  assert_eq(info.version, "age-encryption.org/v1")
  assert_eq(info.stanza_kinds, ["X25519"])
  assert_false(info.armored)
  let armored = @moonseal.seal_armored([id.public()], b"secret", random=rng)
  let ainfo = @moonseal.inspect(@utf8.encode(armored))
  assert_true(ainfo.armored)
  assert_eq(ainfo.stanza_kinds, ["X25519"])
}

///|
test "open_range: decrypts arbitrary slice across chunk boundary without reading whole file" {
  let rng = pool_limits()
  let id = @x25519.Identity::generate(random=rng)
  // 5 chunks (320 KiB) of patterned plaintext.
  let plain = Bytes::from_array(
    Array::makei(320 * 1024, fn(i) { ((i * 13 + 7) % 256).to_byte() }),
  )
  let box = @moonseal.seal([id.public()], plain, random=rng)
  let src : CountingSource = { data: box, reads: 0, bytes_read: 0L, }
  // Request bytes spanning chunk 2 into chunk 3.
  let offset = (2 * 65536 - 100).to_int64()
  let len = 250
  let slice = @moonseal.open_range(src, [id], offset~, len~)
  let expected = plain.clamped_view(
    start=offset.to_int(),
    end=offset.to_int() + len,
  )
  assert_eq(slice[:], expected)
  // Must read far less than the entire 320 KiB ciphertext.
  assert_true(src.bytes_read < box.length().to_int64())
}
