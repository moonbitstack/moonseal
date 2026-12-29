// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Serialize a single `age-plugin-v1` stanza line and base64 body.
pub fn encode_stanza(stanza : @spec.Stanza) -> Bytes {
  let out = @buffer.Buffer(capacity=128)
  out.write_bytesview(b"-> ")
  out.write_bytesview(@utf8.encode(stanza.kind)[:])
  for arg in stanza.args {
    out.write_byte(b' ')
    out.write_bytesview(@utf8.encode(arg)[:])
  }
  out.write_byte(b'\n')
  let b64 = @base64.encode(stanza.body, padding=false)
  let mut at = 0
  while at < b64.length() {
    let end = if at + 64 < b64.length() { at + 64 } else { b64.length() }
    out.write_bytesview(@utf8.encode(b64.exact_view(start=at, end~))[:])
    out.write_byte(b'\n')
    at = end
  }
  if b64.length() % 64 == 0 {
    out.write_byte(b'\n')
  }
  out.to_bytes()
}

///|
/// Sans-I/O `age-plugin-v1` `recipient-v1` client session.
pub(all) enum RecipientEvent {
  /// Plugin requests user message display.
  Msg(String)
  /// Plugin requests user confirmation (`yes`, `no`).
  Confirm(message~ : String, yes~ : String, no~ : String)
  /// Plugin produced a wrapped recipient stanza.
  RecipientStanza(@spec.Stanza)
  /// Plugin reported an error stanza.
  Error(String)
  /// Session finished (`done`).
  Done
}

///|
/// State machine driving the client side of an `age-plugin-v1` `recipient-v1` exchange.
struct PluginRecipientSession {
  outbox : Array[@spec.Stanza]
  mut finished : Bool
}

///|
/// Create a new `recipient-v1` session queued with `add-recipient` and `wrap-file-key`.
pub fn PluginRecipientSession::new(
  recipients : Array[String],
  file_key : BytesView,
) -> Self {
  let outbox : Array[@spec.Stanza] = []
  for r in recipients {
    outbox.push(@spec.Stanza::new(kind="add-recipient", args=[r], body=b""))
  }
  outbox.push(
    @spec.Stanza::new(kind="wrap-file-key", args=[], body=file_key.to_owned()),
  )
  outbox.push(@spec.Stanza::new(kind="done", args=[], body=b""))
  { outbox, finished: false, }
}

///|
/// Drain pending outgoing stanzas to transmit to the plugin.
pub fn PluginRecipientSession::take_outgoing(
  self : PluginRecipientSession,
) -> Array[@spec.Stanza] {
  let batch : Array[@spec.Stanza] = []
  for s in self.outbox {
    batch.push(s)
  }
  self.outbox.clear()
  batch
}

///|
/// Feed an incoming stanza from the plugin and return the decoded protocol event.
pub fn PluginRecipientSession::handle(
  self : PluginRecipientSession,
  stanza : @spec.Stanza,
) -> RecipientEvent raise @spec.Refused {
  if self.finished {
    raise @spec.Refused::Stanza(want="no stanzas after plugin done")
  }
  match stanza.kind {
    "recipient-stanza" => {
      guard stanza.args.length() >= 2 else {
        raise @spec.Refused::Stanza(want="recipient-stanza with index and kind")
      }
      let args : Array[String] = []
      for i in 2..<stanza.args.length() {
        args.push(stanza.args[i])
      }
      RecipientEvent::RecipientStanza(
        @spec.Stanza::new(kind=stanza.args[1], args~, body=stanza.body),
      )
    }
    "msg" => {
      self.outbox.push(@spec.Stanza::new(kind="ok", args=[], body=b""))
      RecipientEvent::Msg(@utf8.decode_lossy(stanza.body[:]))
    }
    "confirm" => {
      let yes = if stanza.args.length() > 0 { stanza.args[0] } else { "yes" }
      let no = if stanza.args.length() > 1 { stanza.args[1] } else { "no" }
      RecipientEvent::Confirm(
        message=@utf8.decode_lossy(stanza.body[:]),
        yes~,
        no~,
      )
    }
    "error" => RecipientEvent::Error(@utf8.decode_lossy(stanza.body[:]))
    "done" => {
      self.finished = true
      RecipientEvent::Done
    }
    _ => raise @spec.Refused::Stanza(want="known age-plugin-v1 stanza")
  }
}

///|
/// Reply `ok` (or `fail`) to a `confirm` prompt.
pub fn PluginRecipientSession::reply_confirm(
  self : PluginRecipientSession,
  accepted : Bool,
) -> Unit {
  let body : Bytes = if accepted { b"yes" } else { b"no" }
  self.outbox.push(@spec.Stanza::new(kind="ok", args=[], body~))
}

///|
/// Whether the session has observed `done`.
pub fn PluginRecipientSession::is_done(self : PluginRecipientSession) -> Bool {
  self.finished
}

///|
/// Events emitted by an `age-plugin-v1` `identity-v1` client session.
pub(all) enum IdentityEvent {
  /// Plugin requests user message display.
  Msg(String)
  /// Plugin requests user confirmation.
  Confirm(message~ : String, yes~ : String, no~ : String)
  /// Plugin unwrapped and returned the 16-byte file key.
  FileKey(Bytes)
  /// Plugin reported an error stanza.
  Error(String)
  /// Session finished (`done`).
  Done
}

///|
/// State machine driving the client side of an `age-plugin-v1` `identity-v1` exchange.
struct PluginIdentitySession {
  outbox : Array[@spec.Stanza]
  mut finished : Bool
}

///|
/// Create a new `identity-v1` session queued with `add-identity` and `recipient-stanza`.
pub fn PluginIdentitySession::new(
  identities : Array[String],
  stanzas : Array[@spec.Stanza],
) -> Self {
  let outbox : Array[@spec.Stanza] = []
  for id in identities {
    outbox.push(@spec.Stanza::new(kind="add-identity", args=[id], body=b""))
  }
  for i in 0..<stanzas.length() {
    let s = stanzas[i]
    let args : Array[String] = ["0", s.kind]
    for a in s.args {
      args.push(a)
    }
    outbox.push(@spec.Stanza::new(kind="recipient-stanza", args~, body=s.body))
  }
  outbox.push(@spec.Stanza::new(kind="done", args=[], body=b""))
  { outbox, finished: false, }
}

///|
/// Drain pending outgoing stanzas to transmit to the plugin.
pub fn PluginIdentitySession::take_outgoing(
  self : PluginIdentitySession,
) -> Array[@spec.Stanza] {
  let batch : Array[@spec.Stanza] = []
  for s in self.outbox {
    batch.push(s)
  }
  self.outbox.clear()
  batch
}

///|
/// Feed an incoming stanza from the plugin and return the decoded protocol event.
pub fn PluginIdentitySession::handle(
  self : PluginIdentitySession,
  stanza : @spec.Stanza,
) -> IdentityEvent raise @spec.Refused {
  if self.finished {
    raise @spec.Refused::Stanza(want="no stanzas after plugin done")
  }
  match stanza.kind {
    "file-key" => IdentityEvent::FileKey(stanza.body)
    "msg" => {
      self.outbox.push(@spec.Stanza::new(kind="ok", args=[], body=b""))
      IdentityEvent::Msg(@utf8.decode_lossy(stanza.body[:]))
    }
    "confirm" => {
      let yes = if stanza.args.length() > 0 { stanza.args[0] } else { "yes" }
      let no = if stanza.args.length() > 1 { stanza.args[1] } else { "no" }
      IdentityEvent::Confirm(
        message=@utf8.decode_lossy(stanza.body[:]),
        yes~,
        no~,
      )
    }
    "error" => IdentityEvent::Error(@utf8.decode_lossy(stanza.body[:]))
    "done" => {
      self.finished = true
      IdentityEvent::Done
    }
    _ => raise @spec.Refused::Stanza(want="known age-plugin-v1 stanza")
  }
}

///|
/// Reply `ok` to a `confirm` prompt.
pub fn PluginIdentitySession::reply_confirm(
  self : PluginIdentitySession,
  accepted : Bool,
) -> Unit {
  let body : Bytes = if accepted { b"yes" } else { b"no" }
  self.outbox.push(@spec.Stanza::new(kind="ok", args=[], body~))
}

///|
/// Whether the session has observed `done`.
pub fn PluginIdentitySession::is_done(self : PluginIdentitySession) -> Bool {
  self.finished
}
