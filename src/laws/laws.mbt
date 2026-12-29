///|
/// Clamp an age scrypt work factor exponent to `[1, 30]`.
pub fn clamp_work_factor(
  n : Int32,
) -> Int32 where {
  proof_ensure: r => valid_work_factor(r),
} {
  if n < 1 {
    1
  } else if n > 30 {
    30
  } else {
    n
  }
}

///|
/// Compute the remaining age STREAM chunk bytes from `pos` to `size`.
pub fn remaining_chunk_bytes(
  pos : Int32,
  size : Int32,
) -> Int32 where {
  proof_require: pos >= 0 && size >= 0 && pos <= size,
  proof_ensure: r => r >= 0 && pos + r == size,
} {
  size - pos
}

///|
/// Verify that an age recipient stanza count lies in `[1, 256]`.
pub fn valid_stanza_count(
  count : Int32,
) -> Bool where {
  proof_require: count >= 1 && count <= 256,
  proof_ensure: r => r,
} {
  count >= 1 && count <= 256
}

///|
/// Two STREAM chunk slots `(idx_a, last_a)` and `(idx_b, last_b)` encode
/// distinct `(counter, eof)` nonces whenever either coordinate differs.
pub fn law_stream_nonce_injective(
  idx_a : Int32,
  last_a : Int32,
  idx_b : Int32,
  last_b : Int32,
) -> Bool where {
  proof_require: idx_a >= 0 &&
  idx_b >= 0 &&
  idx_a < 1000000 &&
  idx_b < 1000000 &&
  (last_a == 0 || last_a == 1) &&
  (last_b == 0 || last_b == 1) &&
  (idx_a != idx_b || last_a != last_b),
  proof_ensure: r => r,
} {
  idx_a * 2 + last_a != idx_b * 2 + last_b
}

///|
/// A non-final chunk (`0`) and a final EOF chunk (`1`) can never share the
/// same domain-separation flag byte, preventing silent truncation.
pub fn law_eof_flag_prevents_truncation(
  eof_a : Int32,
  eof_b : Int32,
) -> Bool where {
  proof_require: eof_a == 0 && eof_b == 1,
  proof_ensure: r => r,
} {
  eof_a != eof_b
}

///|
/// An accepted SSHSIG namespace length is always strictly positive, blocking
/// empty-namespace cross-protocol signature replay.
pub fn law_sshsign_namespace_nonempty(
  len : Int32,
) -> Bool where {
  proof_require: len > 0 && len <= 4096,
  proof_ensure: r => r,
} {
  len >= 1
}

///|
/// Remaining payload quota budget stays non-negative and conserves
/// `consumed + remaining == cap`.
pub fn law_limits_budget_nonneg(
  cap : Int32,
  consumed : Int32,
) -> Int32 where {
  proof_require: cap >= 0 && consumed >= 0 && consumed <= cap,
  proof_ensure: r => r >= 0 && consumed + r == cap,
} {
  cap - consumed
}
