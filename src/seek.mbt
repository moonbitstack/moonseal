// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Keyless metadata extracted from an `age` container header.
#derive(Eq, Debug)
pub(all) struct ContainerInfo {
  /// Format version string (`age-encryption.org/v1`).
  version : String
  /// Header length in bytes (offset where the 16-byte payload nonce begins).
  header_bytes : Int32
  /// Recipient stanza kinds in header order.
  stanza_kinds : Array[String]
  /// Whether the container carries an ASCII Armor wrapper.
  armored : Bool
}

///|
pub extend ContainerInfo with Eq::{equal, not_equal}

///|
pub extend ContainerInfo with Debug::{to_repr}

///|
/// Inspect an `age` container header without possessing any private identity.
pub fn inspect(data : BytesView) -> ContainerInfo raise @spec.Refused {
  let (decoded, armored) = if data.length() >= 27 &&
    data.clamped_view(end=27).equal(b"-----BEGIN AGE ENCRYPTED FI"[:]) {
    (@armor.decode(@utf8.decode_lossy(data)), true)
  } else {
    (data.to_owned(), false)
  }
  let (head, header_bytes) = @header.Header::decode(decoded[:])
  let stanza_kinds : Array[String] = []
  for s in head.stanzas() {
    stanza_kinds.push(s.kind)
  }
  { version: @header.version, header_bytes, stanza_kinds, armored, }
}

///|
/// Read the header and nonce from a `@moonvar/slice.ByteSource` without loading
/// the full ciphertext into memory.
fn read_source_header(
  source : &@slice.ByteSource,
) -> (@header.Header, Int64, Bytes) raise @spec.Refused {
  let total = source.length()
  let probe_len = if total < 65536L { total.to_int() } else { 65536 }
  let buf = @slice.MutByteSlice::alloc(probe_len) catch {
    _ => raise @spec.Refused::Header(at=0, want="readable ByteSource")
  }
  let got = source.read_at(0L, buf) catch {
    _ => raise @spec.Refused::Header(at=0, want="readable ByteSource")
  }
  let view = buf.to_bytes().clamped_view(end=got)
  let (head, head_len) = @header.Header::decode(view)
  let nonce_off = head_len.to_int64()
  let nonce_buf = @slice.MutByteSlice::alloc(@stream.nonce) catch {
    _ => raise @spec.Refused::Header(at=head_len, want="16-byte nonce")
  }
  let ngot = source.read_at(nonce_off, nonce_buf) catch {
    _ => raise @spec.Refused::Header(at=head_len, want="16-byte nonce")
  }
  if ngot < @stream.nonce {
    raise @spec.Refused::Header(at=head_len, want="a 16-byte payload nonce")
  }
  (head, nonce_off + @stream.nonce.to_int64(), nonce_buf.to_bytes())
}

///|
/// Decrypt only the requested plaintext byte range `[offset, offset + len)` from
/// an `age` binary container backed by `@moonvar/slice.ByteSource`.
///
/// Only the header, the 16-byte nonce, and the 64 KiB STREAM chunk(s) covering
/// `[offset, offset + len)` are read from `source`.
pub fn open_range(
  source : &@slice.ByteSource,
  identities : Array[&@spec.Identity],
  offset~ : Int64,
  len~ : Int32,
) -> Bytes raise @spec.Refused {
  if offset < 0L || len < 0 {
    raise @spec.Refused::Payload(at=0)
  }
  let (head, body_start, nonce) = read_source_header(source)
  let file_key = file_key_of(identities, head)
  if len == 0 {
    return b""
  }
  let total = source.length()
  let body_len = total - body_start
  if body_len < @stream.tag.to_int64() {
    raise @spec.Refused::Payload(at=@stream.nonce)
  }
  let full_chunk = (@stream.chunk + @stream.tag).to_int64()
  let num_chunks = (body_len + full_chunk - 1L) / full_chunk
  let first_idx = offset / @stream.chunk.to_int64()
  let end_byte = offset + len.to_int64()
  let last_idx = (end_byte - 1L) / @stream.chunk.to_int64()
  if first_idx >= num_chunks {
    return b""
  }
  let pkey = @stream.payload_key(file_key~, nonce~)
  let out = @buffer.Buffer(capacity=len)
  let mut idx = first_idx
  while idx <= last_idx && idx < num_chunks {
    let ct_off = body_start + idx * full_chunk
    let ct_rem = total - ct_off
    let ct_len = if ct_rem < full_chunk {
      ct_rem.to_int()
    } else {
      full_chunk.to_int()
    }
    let is_last = idx == num_chunks - 1L
    let cbuf = @slice.MutByteSlice::alloc(ct_len) catch {
      _ => raise @spec.Refused::Payload(at=idx.to_int() * @stream.chunk)
    }
    let got = source.read_at(ct_off, cbuf) catch {
      _ => raise @spec.Refused::Payload(at=idx.to_int() * @stream.chunk)
    }
    if got != ct_len {
      raise @spec.Refused::Payload(at=idx.to_int() * @stream.chunk)
    }
    let opener = @stream.Opener::at(key=pkey[:], index=idx)
    let plain = opener.chunk(cipher=cbuf.to_bytes()[:], last=is_last)
    let chunk_start = idx * @stream.chunk.to_int64()
    let slice_lo = if offset > chunk_start {
      (offset - chunk_start).to_int()
    } else {
      0
    }
    let slice_hi = if end_byte < chunk_start + plain.length().to_int64() {
      (end_byte - chunk_start).to_int()
    } else {
      plain.length()
    }
    if slice_lo < slice_hi {
      out.write_bytesview(plain.clamped_view(start=slice_lo, end=slice_hi))
    }
    idx = idx + 1L
  }
  out.to_bytes()
}
