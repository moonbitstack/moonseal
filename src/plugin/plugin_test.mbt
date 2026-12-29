// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "plugin: recipient-v1 state machine handles wrap, msg, confirm and done" {
  let sess = @plugin.PluginRecipientSession::new(
    ["age1plugin1test"],
    Bytes::make(16, b'\x11'),
  )
  let out = sess.take_outgoing()
  assert_eq(out.length(), 3)
  assert_eq(out[0].kind, "add-recipient")
  assert_eq(out[1].kind, "wrap-file-key")
  assert_eq(out[2].kind, "done")

  match sess.handle(@spec.Stanza::new(kind="msg", args=[], body=b"touch key")) {
    @plugin.RecipientEvent::Msg(text) => assert_eq(text, "touch key")
    _ => fail("expected Msg")
  }
  assert_eq(sess.take_outgoing()[0].kind, "ok")

  match
    sess.handle(
      @spec.Stanza::new(kind="confirm", args=["ok", "cancel"], body=b"allow?"),
    ) {
    @plugin.RecipientEvent::Confirm(message~, yes~, no~) => {
      assert_eq(message, "allow?")
      assert_eq(yes, "ok")
      assert_eq(no, "cancel")
    }
    _ => fail("expected Confirm")
  }
  sess.reply_confirm(true)
  assert_eq(sess.take_outgoing()[0].body, b"yes")

  match
    sess.handle(
      @spec.Stanza::new(
        kind="recipient-stanza",
        args=["0", "X25519", "abc"],
        body=b"wrap",
      ),
    ) {
    @plugin.RecipientEvent::RecipientStanza(s) => {
      assert_eq(s.kind, "X25519")
      assert_eq(s.args, ["abc"])
      assert_eq(s.body, b"wrap")
    }
    _ => fail("expected RecipientStanza")
  }

  match sess.handle(@spec.Stanza::new(kind="done", args=[], body=b"")) {
    @plugin.RecipientEvent::Done => assert_true(sess.is_done())
    _ => fail("expected Done")
  }
}

///|
test "plugin: identity-v1 state machine returns file-key and rejects post-done" {
  let stanzas = [@spec.Stanza::new(kind="X25519", args=["s"], body=b"b")]
  let sess = @plugin.PluginIdentitySession::new(
    ["AGE-PLUGIN-TEST-1QQQ"],
    stanzas,
  )
  let out = sess.take_outgoing()
  assert_eq(out.length(), 3)
  assert_eq(out[0].kind, "add-identity")
  assert_eq(out[1].kind, "recipient-stanza")
  assert_eq(out[2].kind, "done")

  match
    sess.handle(
      @spec.Stanza::new(kind="file-key", args=["0"], body=Bytes::make(16, 7)),
    ) {
    @plugin.IdentityEvent::FileKey(fk) => assert_eq(fk.length(), 16)
    _ => fail("expected FileKey")
  }
  ignore(sess.handle(@spec.Stanza::new(kind="done", args=[], body=b"")))
  let rejected = try {
    ignore(sess.handle(@spec.Stanza::new(kind="msg", args=[], body=b"late")))
    false
  } catch {
    @spec.Refused::Stanza(..) => true
    _ => false
  }
  assert_true(rejected)
}
