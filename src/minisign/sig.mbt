// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
let sig_raw_len : Int32 = 2 + 8 + 64

///|
/// A Minisign detached signature (`.minisig`).
struct Signature {
  prehashed : Bool
  key_id : Bytes
  sig : Bytes
  untrusted_comment : String
  trusted_comment : String
  global_sig : Bytes
}

///|
/// Parse a `.minisig` detached signature text.
pub fn Signature::of(text : StringView) -> Self raise @spec.Refused {
  let lines = split_lines(text)
  guard lines.length() >= 4 else {
    raise @spec.Refused::Stanza(want="four-line minisign signature")
  }
  let untrusted_comment = strip_prefix(lines[0], "untrusted comment: ")
  let raw = @base64.decode(lines[1], padding=true, strict=true) catch {
    _ => raise @spec.Refused::Stanza(want="base64 minisign signature")
  }
  guard raw.length() == sig_raw_len else {
    raise @spec.Refused::Key(want=sig_raw_len, got=raw.length())
  }
  let alg = raw.clamped_view(end=2)
  let prehashed = if alg.equal(alg_prehash[:]) {
    true
  } else if alg.equal(alg_legacy[:]) {
    false
  } else {
    raise @spec.Refused::Stanza(want="minisign Ed or ED algorithm header")
  }
  let key_id = raw.clamped_view(start=2, end=10).to_owned()
  let sig = raw.clamped_view(start=10, end=74).to_owned()
  guard lines[2].has_prefix("trusted comment: ") else {
    raise @spec.Refused::Stanza(want="trusted comment line")
  }
  let trusted_comment = lines[2].exact_view(start=17).to_owned()
  let global_sig = @base64.decode(lines[3], padding=true, strict=true) catch {
    _ => raise @spec.Refused::Stanza(want="base64 minisign global signature")
  }
  guard global_sig.length() == 64 else {
    raise @spec.Refused::Key(want=64, got=global_sig.length())
  }
  { prehashed, key_id, sig, untrusted_comment, trusted_comment, global_sig, }
}

///|
/// Encode as a `.minisig` detached signature text.
pub fn Signature::code(self : Signature) -> String {
  let out = @buffer.Buffer(capacity=sig_raw_len)
  out.write_bytesview(
    if self.prehashed {
      alg_prehash[:]
    } else {
      alg_legacy[:]
    },
  )
  out.write_bytesview(self.key_id[:])
  out.write_bytesview(self.sig[:])
  "untrusted comment: " +
  self.untrusted_comment +
  "\n" +
  @base64.encode(out.to_bytes(), padding=true) +
  "\ntrusted comment: " +
  self.trusted_comment +
  "\n" +
  @base64.encode(self.global_sig[:], padding=true) +
  "\n"
}

///|
pub fn Signature::prehashed(self : Signature) -> Bool {
  self.prehashed
}

///|
pub fn Signature::key_id(self : Signature) -> BytesView {
  self.key_id
}

///|
pub fn Signature::untrusted_comment(self : Signature) -> String {
  self.untrusted_comment
}

///|
pub fn Signature::trusted_comment(self : Signature) -> String {
  self.trusted_comment
}

///|
pub impl Show for Signature with fn output(self, logger) {
  logger.write_string(self.code())
}
