// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// What a case in the C2SP age test vectors is supposed to do.
#derive(Eq, Debug)
pub(all) enum Expect {
  Success
  HeaderFailure
  PayloadFailure
  MacFailure
  NoMatch
  ArmorFailure
  Skipped
}

///|
pub extend Expect with Eq::{equal, not_equal}

///|
pub extend Expect with Debug::{to_repr}

///|
pub extend Expect with Show::{to_string, output}

///|
pub impl Show for Expect with fn output(self, logger) {
  logger.write_string(
    match self {
      Success => "success"
      HeaderFailure => "header failure"
      PayloadFailure => "payload failure"
      MacFailure => "HMAC failure"
      NoMatch => "no match"
      ArmorFailure => "armor failure"
      Skipped => "skipped"
    },
  )
}

///|
/// One C2SP age test vector.
pub(all) struct Vector {
  name : String
  expect : Expect
  armored : Bool
  identities : Array[String]
  passphrases : Array[String]
  digest : String
  data : String
}

///|
/// All C2SP age test vectors combined across category shards.
pub let vectors : Array[Vector] = [
  ..armor_vectors, ..header_vectors, ..scrypt_vectors, ..stream_vectors, ..x25519_vectors,
]
