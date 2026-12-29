// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
let sshsig_magic : Bytes = b"SSHSIG"

///|
let sshsig_version : Int32 = 1

///|
let pem_begin : String = "-----BEGIN SSH SIGNATURE-----"

///|
let pem_end : String = "-----END SSH SIGNATURE-----"

///|
let ed25519_type : String = "ssh-ed25519"

///|
/// An OpenSSH `SSHSIG` v1 detached signature envelope.
struct SshSig {
  public_blob : Bytes
  ns : String
  reserved : Bytes
  hash_alg : String
  sig_blob : Bytes
}

///|
/// Return the mandatory domain-separation namespace.
pub fn SshSig::ns(self : SshSig) -> String {
  self.ns
}

///|
/// Return the hash algorithm (`"sha512"` or `"sha256"`).
pub fn SshSig::hash_alg(self : SshSig) -> String {
  self.hash_alg
}

///|
/// Return the signer's SSH public key wire blob.
pub fn SshSig::public_blob(self : SshSig) -> BytesView {
  self.public_blob
}

///|
/// Return the raw SSH signature wire blob.
pub fn SshSig::sig_blob(self : SshSig) -> BytesView {
  self.sig_blob
}

///|
fn put_u32(out : @buffer.Buffer, v : Int32) -> Unit {
  out.write_byte(((v >> 24) & 0xFF).to_byte())
  out.write_byte(((v >> 16) & 0xFF).to_byte())
  out.write_byte(((v >> 8) & 0xFF).to_byte())
  out.write_byte((v & 0xFF).to_byte())
}

///|
fn put_str(out : @buffer.Buffer, data : BytesView) -> Unit {
  put_u32(out, data.length())
  out.write_bytesview(data)
}

///|
priv struct Cursor {
  data : BytesView
  mut at : Int32
}

///|
fn Cursor::u32(self : Cursor) -> Int32 raise @spec.Refused {
  guard self.data.length() - self.at >= 4 else {
    raise @spec.Refused::Stanza(want="truncated SSHSIG uint32")
  }
  let v = (self.data[self.at].to_int() << 24) |
    (self.data[self.at + 1].to_int() << 16) |
    (self.data[self.at + 2].to_int() << 8) |
    self.data[self.at + 3].to_int()
  self.at = self.at + 4
  v
}

///|
fn Cursor::str(self : Cursor) -> BytesView raise @spec.Refused {
  let n = self.u32()
  guard n >= 0 && self.data.length() - self.at >= n else {
    raise @spec.Refused::Stanza(want="truncated SSHSIG string")
  }
  let slice = self.data.clamped_view(start=self.at, end=self.at + n)
  self.at = self.at + n
  slice
}

///|
fn Cursor::text(self : Cursor) -> String raise @spec.Refused {
  @utf8.decode_lossy(self.str())
}

///|
/// Encode as an armored `-----BEGIN SSH SIGNATURE-----` block (70 columns).
pub fn SshSig::encode(self : SshSig) -> String {
  let buf = @buffer.Buffer(capacity=256)
  buf.write_bytesview(sshsig_magic[:])
  put_u32(buf, sshsig_version)
  put_str(buf, self.public_blob[:])
  put_str(buf, @utf8.encode(self.ns)[:])
  put_str(buf, self.reserved[:])
  put_str(buf, @utf8.encode(self.hash_alg)[:])
  put_str(buf, self.sig_blob[:])
  let b64 = @base64.encode(buf.to_bytes(), padding=true)
  let out = StringBuilder(capacity=b64.length() + 80)
  out.write_string(pem_begin)
  out.write_char('\n')
  let mut at = 0
  while at < b64.length() {
    let end = if at + 70 < b64.length() { at + 70 } else { b64.length() }
    out.write_view(b64.exact_view(start=at, end~))
    out.write_char('\n')
    at = end
  }
  out.write_string(pem_end)
  out.write_char('\n')
  out.to_string()
}

///|
pub impl Show for SshSig with fn output(self, logger) {
  logger.write_string(self.encode())
}

///|
/// Parse an armored `-----BEGIN SSH SIGNATURE-----` block.
pub fn SshSig::decode(text : StringView) -> Self raise @spec.Refused {
  let lines = split_lines(text)
  guard lines.length() >= 3 &&
    lines[0] == pem_begin &&
    lines[lines.length() - 1] == pem_end else {
    raise @spec.Refused::Armor(at=0, want="valid SSH SIGNATURE PEM envelope")
  }
  let body = StringBuilder()
  for i in 1..<(lines.length() - 1) {
    body.write_string(lines[i])
  }
  let raw = @base64.decode(body.to_string(), padding=true, strict=true) catch {
    _ => raise @spec.Refused::Armor(at=0, want="valid base64 SSHSIG body")
  }
  guard raw.length() >= sshsig_magic.length() &&
    raw.clamped_view(end=sshsig_magic.length()).equal(sshsig_magic[:]) else {
    raise @spec.Refused::Stanza(want="SSHSIG magic header")
  }
  let cur : Cursor = { data: raw.clamped_view(start=6), at: 0, }
  let version = cur.u32()
  guard version == sshsig_version else {
    raise @spec.Refused::Stanza(want="SSHSIG version 1")
  }
  let public_blob = cur.str().to_owned()
  let ns = cur.text()
  guard ns.length() > 0 else {
    raise @spec.Refused::Stanza(want="non-empty SSHSIG namespace")
  }
  let reserved = cur.str().to_owned()
  let hash_alg = cur.text()
  guard hash_alg == "sha512" || hash_alg == "sha256" else {
    raise @spec.Refused::Stanza(want="sha512 or sha256 hash algorithm")
  }
  let sig_blob = cur.str().to_owned()
  { public_blob, ns, reserved, hash_alg, sig_blob, }
}

///|
/// Build the `PROTOCOL.sshsig` signed data blob over a precomputed message hash.
fn sig_data(
  ns : String,
  reserved : BytesView,
  hash_alg : String,
  digest : BytesView,
) -> Bytes {
  let out = @buffer.Buffer(capacity=128)
  out.write_bytesview(sshsig_magic[:])
  put_str(out, @utf8.encode(ns)[:])
  put_str(out, reserved)
  put_str(out, @utf8.encode(hash_alg)[:])
  put_str(out, digest)
  out.to_bytes()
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
