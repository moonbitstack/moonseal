// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn is_space(ch : Int32) -> Bool {
  ch == ' ' || ch == '\t' || ch == '\r'
}

///|
fn trim_line(line : StringView) -> StringView {
  let mut start = 0
  let mut end = line.length()
  while start < end && is_space(line[start].to_int()) {
    start = start + 1
  }
  while end > start && is_space(line[end - 1].to_int()) {
    end = end - 1
  }
  line[start:end]
}

///|
/// Parse an `age` recipients file (`#` comment lines and blank lines skipped),
/// dispatching each trimmed recipient line to the caller-supplied `of` parser.
///
/// Accepting `of` as a callback keeps `moonseal/spec` decoupled from every
/// concrete recipient package so unused KEMs and ciphers stay tree-shaken.
pub fn parse_recipients(
  text : StringView,
  of : (StringView) -> &Recipient raise Refused,
) -> Array[&Recipient] raise Refused {
  let out : Array[&Recipient] = []
  let len = text.length()
  let mut start = 0
  while start <= len {
    let mut end = start
    while end < len && text[end].to_int() != '\n' {
      end = end + 1
    }
    let trimmed = trim_line(text[start:end])
    if trimmed.length() > 0 && trimmed[0].to_int() != '#' {
      out.push(of(trimmed))
    }
    if end == len {
      break
    }
    start = end + 1
  }
  out
}

///|
/// Parse an `age` identities file (`#` comment lines and blank lines skipped),
/// dispatching each trimmed identity line to the caller-supplied `of` parser.
pub fn parse_identities(
  text : StringView,
  of : (StringView) -> &Identity raise Refused,
) -> Array[&Identity] raise Refused {
  let out : Array[&Identity] = []
  let len = text.length()
  let mut start = 0
  while start <= len {
    let mut end = start
    while end < len && text[end].to_int() != '\n' {
      end = end + 1
    }
    let trimmed = trim_line(text[start:end])
    if trimmed.length() > 0 && trimmed[0].to_int() != '#' {
      out.push(of(trimmed))
    }
    if end == len {
      break
    }
    start = end + 1
  }
  out
}
