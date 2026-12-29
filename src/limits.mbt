// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Anti-DoS container limits resolved via `@moonknob` (`Preset < Limits < Flat`).
#derive(Eq, Debug)
pub(all) struct Limits {
  /// Maximum header size in bytes (default: 1 MiB).
  max_header_bytes : Int32
  /// Maximum number of recipient stanzas in a header (default: 256).
  max_stanzas : Int32
  /// Maximum accepted `scrypt` work factor exponent (default: 22).
  max_scrypt_log_n : Int32
  /// Maximum decoded payload bytes (default: 1 GiB; `<= 0` disables check).
  max_payload_bytes : Int32
}

///|
pub extend Limits with Eq::{equal, not_equal}

///|
pub extend Limits with Debug::{to_repr}

///|
/// Default production limits (`Preset` layer).
pub let limits : Limits = {
  max_header_bytes: @header.limit,
  max_stanzas: 256,
  max_scrypt_log_n: 22,
  max_payload_bytes: 1 << 30,
}

///|
/// Merge two `Limits` records using `@moonknob`'s precedence rules.
pub impl @moonknob.Mergeable for Limits with fn merge_into(
  self,
  other,
  merge,
  prefix,
) {
  {
    max_header_bytes: merge.pick(
      @moonknob.Merge::scoped_name(prefix, "max_header_bytes"),
      self.max_header_bytes,
      Some(other.max_header_bytes),
    ),
    max_stanzas: merge.pick(
      @moonknob.Merge::scoped_name(prefix, "max_stanzas"),
      self.max_stanzas,
      Some(other.max_stanzas),
    ),
    max_scrypt_log_n: merge.pick(
      @moonknob.Merge::scoped_name(prefix, "max_scrypt_log_n"),
      self.max_scrypt_log_n,
      Some(other.max_scrypt_log_n),
    ),
    max_payload_bytes: merge.pick(
      @moonknob.Merge::scoped_name(prefix, "max_payload_bytes"),
      self.max_payload_bytes,
      Some(other.max_payload_bytes),
    ),
  }
}

///|
/// Resolve effective limits across `Preset < opts < flat overrides`.
pub fn resolve_limits(
  opts? : Limits,
  max_header_bytes? : Int32,
  max_stanzas? : Int32,
  max_scrypt_log_n? : Int32,
  max_payload_bytes? : Int32,
) -> Limits {
  let merge = @moonknob.Merge::new(@moonknob.Wins::Extra)
  let base = match opts {
    Some(o) => merge.combine(limits, o)
    None => limits
  }
  {
    max_header_bytes: merge.pick(
      "max_header_bytes",
      base.max_header_bytes,
      max_header_bytes,
    ),
    max_stanzas: merge.pick("max_stanzas", base.max_stanzas, max_stanzas),
    max_scrypt_log_n: merge.pick(
      "max_scrypt_log_n",
      base.max_scrypt_log_n,
      max_scrypt_log_n,
    ),
    max_payload_bytes: merge.pick(
      "max_payload_bytes",
      base.max_payload_bytes,
      max_payload_bytes,
    ),
  }
}

///|
/// Enforce header byte and stanza count quotas before attempting key unwrap.
fn check_header_limits(
  head : @header.Header,
  header_bytes : Int32,
  cfg : Limits,
) -> Unit raise @spec.Refused {
  if cfg.max_header_bytes > 0 && header_bytes > cfg.max_header_bytes {
    raise @spec.Refused::Limit(want=cfg.max_header_bytes, got=header_bytes)
  }
  let count = head.stanzas().length()
  if cfg.max_stanzas > 0 && count > cfg.max_stanzas {
    raise @spec.Refused::Limit(want=cfg.max_stanzas, got=count)
  }
  if cfg.max_scrypt_log_n > 0 {
    for stanza in head.stanzas() {
      if stanza.kind == "scrypt" && stanza.args.length() == 2 {
        let log_n = parse_log_n_text(stanza.args[1])
        if log_n > cfg.max_scrypt_log_n {
          raise @spec.Refused::Limit(want=cfg.max_scrypt_log_n, got=log_n)
        }
      }
    }
  }
}

///|
fn parse_log_n_text(text : StringView) -> Int32 {
  let mut value = 0
  for unit in text.code_units() {
    if unit < 48 || unit > 57 {
      return 0
    }
    value = value * 10 + (unit - 48).to_int()
    if value > 64 {
      return value
    }
  }
  value
}

///|
/// Open a file enforcing resolved `@moonknob` `Limits`.
pub fn open_with(
  identities : Array[&@spec.Identity],
  cipher : BytesView,
  opts? : Limits,
  max_header_bytes? : Int32,
  max_stanzas? : Int32,
  max_scrypt_log_n? : Int32,
  max_payload_bytes? : Int32,
) -> Bytes raise @spec.Refused {
  let cfg = resolve_limits(
    opts?,
    max_header_bytes?,
    max_stanzas?,
    max_scrypt_log_n?,
    max_payload_bytes?,
  )
  let (head, at) = @header.Header::decode(cipher)
  check_header_limits(head, at, cfg)
  let file_key = file_key_of(identities, head)
  payload_with(cipher.clamped_view(start=at), file_key, cfg)
}

///|
/// Open a stream enforcing resolved `@moonknob` `Limits` per chunk in real time.
pub fn open_stream_with(
  sink : &Sink,
  identities : Array[&@spec.Identity],
  source : &Source,
  opts? : Limits,
  max_header_bytes? : Int32,
  max_stanzas? : Int32,
  max_scrypt_log_n? : Int32,
  max_payload_bytes? : Int32,
) -> Unit raise @spec.Refused {
  let cfg = resolve_limits(
    opts?,
    max_header_bytes?,
    max_stanzas?,
    max_scrypt_log_n?,
    max_payload_bytes?,
  )
  let reader = Reader::new(source)
  let hlim = if cfg.max_header_bytes > 0 {
    cfg.max_header_bytes
  } else {
    @header.limit
  }
  let text = read_header_limit(reader, hlim)
  let (head, at) = @header.Header::decode(text)
  check_header_limits(head, at, cfg)
  let file_key = file_key_of(identities, head)
  reader.fill(want=@stream.nonce)
  if reader.available() < @stream.nonce {
    raise @spec.Refused::Header(
      at=reader.available(),
      want="a 16-byte payload nonce",
    )
  }
  let nonce = reader.take(len=@stream.nonce)
  let opener = @stream.Opener::new(key=@stream.payload_key(file_key~, nonce~))
  let mut base = 0
  let mut written = 0
  while true {
    reader.fill(want=@stream.chunk + @stream.tag + 1)
    let held = reader.available()
    if held == 0 {
      raise @spec.Refused::Payload(at=@stream.nonce + base)
    }
    let last = held <= @stream.chunk + @stream.tag
    let take = if last { held } else { @stream.chunk + @stream.tag }
    let plain = opener.chunk(cipher=reader.view().clamped_view(end=take), last~) catch {
      @spec.Refused::Payload(at~) =>
        raise @spec.Refused::Payload(at=@stream.nonce + base + at)
      error => raise error
    }
    let next_written = written + plain.length()
    if cfg.max_payload_bytes > 0 && next_written > cfg.max_payload_bytes {
      raise @spec.Refused::Limit(want=cfg.max_payload_bytes, got=next_written)
    }
    sink.write(bytes=plain)
    written = next_written
    ignore(reader.take(len=take))
    base = base + take
    if last {
      break
    }
  }
}

///|
fn payload_with(
  bytes : BytesView,
  file_key : BytesView,
  cfg : Limits,
) -> Bytes raise @spec.Refused {
  if bytes.length() < @stream.nonce {
    raise @spec.Refused::Header(
      at=bytes.length(),
      want="a 16-byte payload nonce",
    )
  }
  let nonce = bytes.clamped_view(end=@stream.nonce)
  let opener = @stream.Opener::new(key=@stream.payload_key(file_key~, nonce~))
  let body = bytes.clamped_view(start=@stream.nonce)
  let out = @buffer.Buffer(capacity=body.length())
  let mut base = 0
  let mut written = 0
  while true {
    let left = body.length() - base
    if left == 0 {
      raise @spec.Refused::Payload(at=@stream.nonce + base)
    }
    let last = left <= @stream.chunk + @stream.tag
    let take = if last { left } else { @stream.chunk + @stream.tag }
    let piece = opener.chunk(
      cipher=body.clamped_view(start=base, end=base + take),
      last~,
    ) catch {
      @spec.Refused::Payload(at~) =>
        raise @spec.Refused::Payload(at=@stream.nonce + base + at)
      error => raise error
    }
    let next_written = written + piece.length()
    if cfg.max_payload_bytes > 0 && next_written > cfg.max_payload_bytes {
      raise @spec.Refused::Limit(want=cfg.max_payload_bytes, got=next_written)
    }
    out.write_bytesview(piece)
    written = next_written
    base = base + take
    if last {
      break
    }
  }
  out.to_bytes()
}
