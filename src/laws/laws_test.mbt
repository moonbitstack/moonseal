///|
test "moonseal laws" {
  assert_eq(@laws.clamp_work_factor(0), 1)
  assert_eq(@laws.clamp_work_factor(18), 18)
  assert_eq(@laws.clamp_work_factor(40), 30)
  assert_eq(@laws.remaining_chunk_bytes(1024, 65536), 64512)
  assert_true(@laws.valid_stanza_count(1))
  assert_true(@laws.valid_stanza_count(256))
  assert_true(@laws.law_stream_nonce_injective(0, 0, 0, 1))
  assert_true(@laws.law_stream_nonce_injective(1, 0, 2, 0))
  assert_true(@laws.law_eof_flag_prevents_truncation(0, 1))
  assert_true(@laws.law_sshsign_namespace_nonempty(4))
  assert_eq(@laws.law_limits_budget_nonneg(100, 40), 60)
}
