// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn put_u32_be(buf : @buffer.Buffer, v : Int32) -> Unit {
  buf.write_byte(((v >> 24) & 0xFF).to_byte())
  buf.write_byte(((v >> 16) & 0xFF).to_byte())
  buf.write_byte(((v >> 8) & 0xFF).to_byte())
  buf.write_byte((v & 0xFF).to_byte())
}

///|
fn put_ssh_str(buf : @buffer.Buffer, data : BytesView) -> Unit {
  put_u32_be(buf, data.length())
  buf.write_bytesview(data)
}

///|
test "ssh: bcrypt_pbkdf produces deterministic non-zero output" {
  let a = @ssh.bcrypt_pbkdf(b"password", b"salt1234", 4, 48)
  let b = @ssh.bcrypt_pbkdf(b"password", b"salt1234", 4, 48)
  let c = @ssh.bcrypt_pbkdf(b"passwore", b"salt1234", 4, 48)
  assert_eq(a, b)
  assert_eq(a.length(), 48)
  assert_true(!a.equal(c))
}

///|
test "ssh: encrypted openssh-key-v1 aes256-ctr roundtrip and wrong passphrase rejected" {
  // Build a valid plaintext Ed25519 private section using a real curve point.
  let seed = Bytes::make(32, b'\x01')
  let pk = @ed25519.PrivateKey::of_secret(seed).public().bytes()
  let pub_blob = @buffer.Buffer(capacity=64)
  put_ssh_str(pub_blob, b"ssh-ed25519")
  put_ssh_str(pub_blob, pk)
  let sec = @buffer.Buffer(capacity=200)
  put_u32_be(sec, 0x12345678)
  put_u32_be(sec, 0x12345678)
  put_ssh_str(sec, b"ssh-ed25519")
  put_ssh_str(sec, pk)
  put_ssh_str(sec, seed.add(pk))
  put_ssh_str(sec, b"test@moonseal")
  let mut pad = 1
  while sec.to_bytes().length() % 16 != 0 {
    sec.write_byte(pad.to_byte())
    pad = pad + 1
  }
  let plain_sec = sec.to_bytes()
  let salt = b"0123456789abcdef"
  let rounds = 4
  let derived = @ssh.bcrypt_pbkdf(b"secret", salt, rounds, 48)
  let aes = @aes.Cipher::new(derived.clamped_view(end=32))
  let ctr = @mode.Ctr::new(aes, derived.clamped_view(start=32, end=48))
  let enc_sec = ctr.apply(plain_sec)
  let kdf_opts = @buffer.Buffer(capacity=32)
  put_ssh_str(kdf_opts, salt)
  put_u32_be(kdf_opts, rounds)
  let container = @buffer.Buffer(capacity=512)
  container.write_bytesview(b"openssh-key-v1\x00")
  put_ssh_str(container, b"aes256-ctr")
  put_ssh_str(container, b"bcrypt")
  put_ssh_str(container, kdf_opts.to_bytes())
  put_u32_be(container, 1)
  put_ssh_str(container, pub_blob.to_bytes())
  put_ssh_str(container, enc_sec)
  let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
    @base64.encode(container.to_bytes(), padding=true) +
    "\n-----END OPENSSH PRIVATE KEY-----\n"
  let id = @ssh.Identity::of_encrypted(pem, passphrase="secret")
  assert_eq(id.kind(), "ssh-ed25519")
  let refused = try {
    ignore(@ssh.Identity::of_encrypted(pem, passphrase="wrong"))
    false
  } catch {
    @spec.Refused::Stanza(..) => true
    _ => false
  }
  assert_true(refused)
  let got = @ssh.with_identity(id, k => k.kind())
  assert_eq(got, "ssh-ed25519")
}
