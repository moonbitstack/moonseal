// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// The magic every `openssh-key-v1` file starts with, and the label its PEM
/// wrapper carries.
let openssh_magic : Bytes = b"openssh-key-v1\x00"

///|
let openssh_label : String = "OPENSSH PRIVATE KEY"

///|
/// `string` for a key type, then `string` for the key itself.
fn ed25519_blob(public : BytesView) -> Bytes {
  let out = @buffer.Buffer(capacity=64)
  put_string(out, @utf8.encode(ed25519_kind))
  put_string(out, public)
  out.to_bytes()
}

///|
/// The RSA public key as SSH writes it: the type, the exponent, the modulus.
fn rsa_blob(exponent : BytesView, modulus : BytesView) -> Bytes {
  let out = @buffer.Buffer(capacity=modulus.length() + exponent.length() + 16)
  put_string(out, @utf8.encode(rsa_kind))
  put_mpint(out, exponent)
  put_mpint(out, modulus)
  out.to_bytes()
}

///|
/// A secret key from the text of a key file: an unencrypted OpenSSH private
/// key, a PKCS#1 RSA key, or a PKCS#8 wrapper around one.
pub fn Identity::of(text : StringView) -> Self raise @spec.Refused {
  Identity::of_inner(text, None)
}

///|
/// A secret key from an encrypted (or unencrypted) OpenSSH private key file.
///
/// Supports `bcrypt` KDF with `aes256-ctr` or `chacha20-poly1305@openssh.com`.
pub fn Identity::of_encrypted(
  text : StringView,
  passphrase~ : StringView,
) -> Self raise @spec.Refused {
  Identity::of_inner(text, Some(@utf8.encode(passphrase)))
}

///|
fn Identity::of_inner(
  text : StringView,
  passphrase : Bytes?,
) -> Self raise @spec.Refused {
  let (label, der) = @key.dearmor(text) catch {
    _ => raise @spec.Refused::Stanza(want="a PEM private key")
  }
  if label == openssh_label {
    return openssh_identity(der, passphrase)
  }
  if label == "RSA PRIVATE KEY" {
    return rsa_identity(
      @key.parse_rsa_private(der) catch {
        _ => raise @spec.Refused::Stanza(want="a PKCS#1 RSA private key")
      },
    )
  }
  if label == "PRIVATE KEY" {
    let inner = @key.parse_pkcs8(der) catch {
      _ => raise @spec.Refused::Stanza(want="a PKCS#8 private key")
    }
    return rsa_identity(
      @key.parse_rsa_private(inner) catch {
        _ => raise @spec.Refused::Stanza(want="a PKCS#8 RSA private key")
      },
    )
  }
  raise @spec.Refused::Stanza(want="an OpenSSH, PKCS#1 or PKCS#8 private key")
}

///|
fn decrypt_aes256_ctr(
  derived : BytesView,
  encrypted : BytesView,
) -> Bytes raise @spec.Refused {
  guard derived.length() == 48 else {
    raise @spec.Refused::Stanza(want="48 derived bytes for aes256-ctr")
  }
  let block = @aes.Cipher::new(derived.clamped_view(end=32)) catch {
    _ => raise @spec.Refused::Stanza(want="a valid AES-256 key")
  }
  let ctr = @mode.Ctr::new(block, derived.clamped_view(start=32, end=48)) catch {
    _ => raise @spec.Refused::Stanza(want="a valid AES-256-CTR IV")
  }
  ctr.apply(encrypted)
}

///|
fn decrypt_openssh_chacha(
  derived : BytesView,
  encrypted : BytesView,
) -> Bytes raise @spec.Refused {
  guard derived.length() == 64 else {
    raise @spec.Refused::Stanza(want="64 derived bytes for chacha20-poly1305")
  }
  guard encrypted.length() >= 16 else {
    raise @spec.Refused::Stanza(want="chacha20-poly1305 ciphertext with tag")
  }
  let main_key = derived.clamped_view(end=32)
  let ct = encrypted.clamped_view(end=encrypted.length() - 16)
  let tag = encrypted.clamped_view(start=encrypted.length() - 16)
  let nonce = Bytes::make(12, 0)
  let cipher = @chacha20.Cipher::new(main_key) catch {
    _ => raise @spec.Refused::Stanza(want="a valid ChaCha20 key")
  }
  let poly_block = cipher.block(0U, nonce[:]) catch {
    _ => raise @spec.Refused::Stanza(want="a valid ChaCha20 nonce")
  }
  let poly_key = poly_block.clamped_view(end=32)
  let computed = @poly1305.mac(poly_key, ct) catch {
    _ => raise @spec.Refused::Stanza(want="a valid Poly1305 key")
  }
  if !@crypt.eq(computed[:], tag) {
    raise @spec.Refused::Stanza(want="a valid passphrase for OpenSSH key")
  }
  cipher.xor(nonce=nonce[:], ct, counter=1U) catch {
    _ => raise @spec.Refused::Stanza(want="valid ChaCha20 decryption")
  }
}

///|
fn decrypt_openssh(
  cipher : String,
  kdf : String,
  kdf_opts : BytesView,
  encrypted : BytesView,
  passphrase : Bytes,
) -> Bytes raise @spec.Refused {
  guard kdf == "bcrypt" else {
    raise @spec.Refused::Stanza(want="bcrypt KDF for encrypted OpenSSH key")
  }
  let opts = Wire::new(kdf_opts)
  let salt = opts.string()
  let rounds = opts.uint32()
  let key_len = if cipher == "aes256-ctr" {
    48
  } else if cipher == "chacha20-poly1305@openssh.com" {
    64
  } else {
    raise @spec.Refused::Stanza(
      want="aes256-ctr or chacha20-poly1305@openssh.com cipher",
    )
  }
  let derived = bcrypt_pbkdf(passphrase[:], salt, rounds, key_len)
  if cipher == "aes256-ctr" {
    decrypt_aes256_ctr(derived[:], encrypted)
  } else {
    decrypt_openssh_chacha(derived[:], encrypted)
  }
}

///|
/// Parse an `openssh-key-v1` container, decrypting if `passphrase` is given.
fn openssh_identity(
  der : BytesView,
  passphrase : Bytes?,
) -> Identity raise @spec.Refused {
  if der.length() < openssh_magic.length() ||
    !der.clamped_view(end=openssh_magic.length()).equal(openssh_magic) {
    raise @spec.Refused::Stanza(want="an openssh-key-v1 container")
  }
  let wire = Wire::new(der.clamped_view(start=openssh_magic.length()))
  let cipher = wire.text()
  let kdf = wire.text()
  let kdf_opts = wire.string()
  let count = wire.uint32()
  if count != 1 {
    raise @spec.Refused::Stanza(want="an OpenSSH file holding one key")
  }
  ignore(wire.string())
  let raw_section = wire.string()
  let plain_section : BytesView = if cipher == "none" && kdf == "none" {
    raw_section
  } else {
    match passphrase {
      None =>
        raise @spec.Refused::Stanza(want="an unencrypted OpenSSH private key")
      Some(pass) => decrypt_openssh(cipher, kdf, kdf_opts, raw_section, pass)[:]
    }
  }
  let section = Wire::new(plain_section)
  let check = section.uint32()
  if check != section.uint32() {
    raise @spec.Refused::Stanza(
      want="an OpenSSH private key with matching check words",
    )
  }
  let kind = section.text()
  if kind == ed25519_kind {
    let public = section.string()
    let secret = section.string()
    guard public.length() == 32 && secret.length() == 64 else {
      raise @spec.Refused::Stanza(want="a 32-byte Ed25519 key and its seed")
    }
    let scalar = @sha2.hash(secret.clamped_view(end=32), kind=@sha2.Sha512).clamped_view(
      end=32,
    )
    let target = montgomery(public)
    return {
      kind: ed25519_kind,
      blob: ed25519_blob(public),
      secret: Secret::Ed25519(
        scalar=@crypt.mut_bytes(scalar),
        montgomery=target,
      ),
    }
  }
  if kind != rsa_kind {
    raise @spec.Refused::Stanza(want="an ssh-ed25519 or ssh-rsa private key")
  }
  let modulus = section.mpint()
  let exponent = section.mpint()
  let private_exponent = section.mpint()
  ignore(section.mpint())
  ignore(section.mpint())
  ignore(section.mpint())
  rsa_identity_of(modulus, exponent, private_exponent)
}

///|
fn rsa_identity(key : @key.RsaPrivate) -> Identity raise @spec.Refused {
  rsa_identity_of(
    key.modulus.to_octets(),
    key.public_exponent.to_octets(),
    key.private_exponent.to_octets(),
  )
}

///|
fn rsa_identity_of(
  modulus : BytesView,
  exponent : BytesView,
  private_exponent : BytesView,
) -> Identity raise @spec.Refused {
  if bits(modulus) < min_rsa_bits {
    raise @spec.Refused::Stanza(want="an RSA key of at least 2048 bits")
  }
  let key = @rsa.PrivateKey::new(modulus, exponent, private_exponent) catch {
    _ => raise @spec.Refused::Stanza(want="an RSA private key")
  }
  {
    kind: rsa_kind,
    blob: rsa_blob(exponent, modulus),
    secret: Secret::Rsa(key~, modulus=@crypt.mut_bytes(modulus)),
  }
}
