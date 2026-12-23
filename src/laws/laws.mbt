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
