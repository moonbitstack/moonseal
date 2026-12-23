///|
test "moonseal formal laws" {
  assert_eq(@laws.clamp_work_factor(0), 1)
  assert_eq(@laws.clamp_work_factor(50), 30)
  assert_eq(@laws.clamp_work_factor(18), 18)
  assert_eq(@laws.remaining_chunk_bytes(16, 65536), 65520)
  assert_true(@laws.valid_stanza_count(4))
}
