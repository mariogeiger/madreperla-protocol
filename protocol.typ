// The public description of Madreperla's cryptographic protocol. It names no
// person, no host and no device. Every constant here is one of the code's;
// the test vectors are its output.

#set document(title: "Madreperla: protocol description", author: "The Madreperla project")
#set page(paper: "a4", margin: (x: 23mm, y: 19mm), numbering: "1 / 1")
#set text(font: "Libertinus Serif", size: 10.5pt, lang: "en")
#set par(justify: true)
#set heading(numbering: "1.1")
#show heading: set block(above: 1.5em, below: 0.8em)
#show raw: set text(font: "DejaVu Sans Mono", size: 0.85em)
#show raw.where(block: true): block.with(fill: luma(245), inset: 8pt, radius: 3pt, width: 100%)
#show table: set par(justify: false)
#show table: block.with(breakable: false)
#show math.equation.where(block: true): set block(above: 0.9em, below: 0.9em)
#set table(stroke: 0.5pt + luma(190), inset: 6pt)

#let Seal = math.op("Seal")
#let Expand = math.op("HKDF-Expand")
#let Extract = math.op("HKDF-Extract")
#let sha = math.op("SHA-256")
#let l(label) = raw("\"" + label + "\"")

#align(center)[
  #text(size: 19pt, weight: "bold")[Madreperla]
  #v(-0.6em)
  #text(size: 13pt)[Description of the protocol]
  #v(-0.3em)
  December 2026
]

Madreperla is a private messenger for exactly two phones. They are paired in
person, then exchange short texts and voice calls, encrypted from one phone to
the other. This document describes all of its cryptography: the pairing, the
message channel, the calls, the storage on the phone and the transports. It is
complete enough to write an interoperable implementation of the encryption.

= Algorithms <algorithms>

Madreperla defines no cipher, hash function, signature or key exchange of its
own. It combines published algorithms:

#table(
  columns: (auto, 1fr, auto),
  table.header[*Algorithm*][*Use*][*Specification*],
  [ML-KEM-768], [Pairing; TLS key exchange], [NIST FIPS 203],
  [ChaCha20-Poly1305], [Messages, calls, storage; TLS], [RFC 8439],
  [HKDF-SHA256], [Every key derivation], [RFC 5869],
  [SHA-256], [Pairing transcript and commitment, mailbox names], [NIST FIPS 180-4],
  [HMAC-SHA256], [Proof of pairing on a direct link], [RFC 2104],
  [Argon2id], [Key derived from the PIN], [RFC 9106],
  [Ed25519], [Identity of the onion service], [RFC 8032],
  [TLS 1.3], [Connections to the relay, with its standard cipher suites], [RFC 8446],
  [X25519MLKEM768], [TLS key exchange, preferred], [RFC 10024],
  [AES-256-GCM], [Android storage, by the operating system], [NIST SP 800-38D],
)

Two transports also use Tor, through the Arti library. Tor's protocol is
defined by the Tor Project's public specifications
(#link("https://spec.torproject.org")[spec.torproject.org]), not by a standards
body.

= Notation

- $a || b$ is concatenation. Integers are big-endian unless stated otherwise.
- $sha(m)$ is the 32-byte digest of $m$.
- $Extract(s, k)$ and $Expand(k, i, n)$ are the two steps of HKDF-SHA256, with
  salt $s$, info $i$ and an output of $n$ bytes. $italic("KDF")(k, i) =
  Expand(Extract(emptyset, k), i, 32)$, where the absent salt is 32 zero bytes,
  as RFC 5869 says.
- $Seal(k, a, m)$ is ChaCha20-Poly1305 under key $k$, with associated data $a$,
  plaintext $m$ and a nonce of twelve zero bytes. It returns the ciphertext
  followed by the 16-byte tag. *Each key given to $Seal$ seals exactly one
  plaintext*, which is what makes the constant nonce safe.
- Labels such as #l("message") stand for their ASCII bytes.
- `base64url` is that of RFC 4648, without padding. A text whose unused final
  bits are not zero is refused, so that each value has one spelling.

= Pairing <pairing>

The two phones are side by side and scan three QR codes off each other's
screens. The _offerer_ shows the first and the last, the _responder_ the second.

+ The offerer generates an ephemeral ML-KEM-768 key pair $(italic("ek"),
  italic("dk"))$ and a random number $r$ of 32 bytes, and shows the text
  $ O = italic("prefix") || #raw(":O:") || #raw("base64url") (t || sha(r) || italic("ek")) $
  where $t$ is the time in Unix seconds, on 8 bytes, and $italic("ek")$ takes
  1184 bytes. The prefix names the transport: `MP2` for the relay, `MPT2` for
  Tor, `MPD2` for the detour (@transports).
+ The responder refuses an offer whose $t$ is more than 30 seconds in its
  future, or at least 300 seconds old. It encapsulates to $italic("ek")$, which
  gives a shared secret $s$ and a ciphertext $c$ of 1088 bytes, and shows
  $ R = italic("prefix") || #raw(":R:") || #raw("base64url") (sha(O) || c) $
+ The offerer refuses a reply whose digest is not that of its own offer, or one
  scanned 300 seconds or more after it made the offer. It decapsulates $c$ to
  obtain $s$, and only then reveals its number:
  $ V = italic("prefix") || #raw(":V:") || #raw("base64url") (r) $
  It does so for one reply. Another pairing takes another offer.
+ The responder refuses a number whose digest is not the one in $O$.
+ Both compute, over the exact texts shown:
  $ p &= Extract(sha(O || R || V), s) \
    italic("root") &= Expand(p, #l("madreperla/pair/v2/root"), 32) \
    d &= Expand(p, #l("madreperla/pair/v2/compare"), 8) $
+ Each phone shows $d mod 10^12$, with $d$ read as an integer, as twelve
  decimal digits in three groups of four. The two people compare the two
  screens, and each confirms on their own phone only if the digits are equal.

Nothing is kept until a person confirms. The root is then used to start the
channel and is not stored.

= Messages <messages>

== Keys

From the root, both phones derive a secret that names the pair to the
transports, and one hash ratchet for each direction:

$ italic("token") &= italic("KDF")(italic("root"), #l("madreperla/v1/mailbox")) \
  italic("CK")^a_1 &= italic("KDF")(italic("root"), #l("madreperla/v1/chain/a")) \
  italic("CK")^b_1 &= italic("KDF")(italic("root"), #l("madreperla/v1/chain/b")) $

The offerer sends on chain $a$ and the responder on chain $b$. On each chain:

$ italic("MK")_n &= Expand(italic("CK")_n, #l("message"), 32) \
  italic("CK")_(n+1) &= Expand(italic("CK")_n, #l("chain"), 32) $

== Packets

Packet $n$, counted from 1 in each direction, is
$ h || Seal(italic("MK")_n, h, italic("pad")(m)) $

The header $h$ takes 10 bytes: the version `01`, the sender (`00` for the
offerer, `01` for the responder), and $n$ on 8 bytes. The padding adds one byte
`80`, then zero bytes up to a multiple of 256. A packet takes at most 65 536
bytes, and a text at most 4000 characters.

The payload $m$ starts with a byte that gives its kind. Lengths and times are
variable-length integers: seven bits per byte, least significant group first,
with the high bit set on every byte but the last.

#table(
  columns: (auto, auto, 1fr),
  table.header[*Byte*][*Kind*][*Content*],
  [`00`], [Text], [length in bytes, then the text in UTF-8],
  [`01`], [Call], [call number (16 bytes), call key (32 bytes), time of the offer in Unix seconds],
  [`02`], [Answer], [call number (16 bytes)],
  [`03`], [Hang up], [call number (16 bytes)],
)

== Sending and receiving

The sender replaces $italic("CK")_n$ by $italic("CK")_(n+1)$ in the same write
to storage that records the packet, before the packet leaves the phone. It
sends the packet again, unchanged, until the server or the other phone confirms
that it has it.

The receiver refuses a packet from the wrong sender, or one numbered more than
1024 past the next packet it expects. It ignores a number it has already
opened, and skips the numbers that never came. Its chain moves only if the tag
is valid, so a forged packet changes nothing. The chain kept in storage moves
past a packet only once the person has seen it; a packet opened but never shown
is opened again after the next unlocking.

= Calls <calls>

A call is offered by a Call payload, with a random 16-byte number and a random
32-byte key $k$, and taken up by an Answer payload. An offer rings for 60
seconds, and for 60 more once the person accepts it, the time to enter the PIN.

Each side seals its audio under its own key:
$ k_a = italic("KDF")(k, #l("madreperla/v1/audio/a")), quad
  k_b = italic("KDF")(k, #l("madreperla/v1/audio/b")) $
where $a$ is the offerer _of the pairing_, whoever calls. The sender counts its
datagrams $q = 1, 2, dots$ for the call. A datagram is a header of 26 bytes, the
version `01`, the call number, the sender, and $q$ on 8 bytes, followed by
ChaCha20-Poly1305 of the plaintext, with the header as associated data and the
nonce $0^4 || q$. The plaintext is the number of the audio frame on 8 bytes,
then one Opus packet (RFC 6716) of 20 ms at 48 kHz, mono. An empty plaintext
keeps the path open, once a second when there is nothing to say. A datagram
takes at most 1200 bytes.

= Storage on the phone <storage>

The person chooses a PIN of six digits, which never leaves the phone and plays
no part in the pairing. On first use, the phone draws a storage key $K$ of 32
bytes and a salt $s_1$ of 16 bytes, and keeps $K$ only as
$ Seal("Argon2id"("PIN", s_1), #l("madreperla/local-storage-key/v1"), K) $
with Argon2id version 1.3, 64 MiB of memory, 3 passes, 1 lane and 32 bytes of
output. After each wrong PIN the phone waits longer before the next attempt: 1
second, then twice as long each time, up to one hour. The attempt is recorded
before the key is derived.

The state of the channel $S$ (the token, the two chains and the packets not yet
delivered) is sealed again each time it changes, under a key of its own, from a
new random salt $s_2$ of 32 bytes:
$ Seal(Expand(K, #l("madreperla/local-channel/v1") || s_2, 32),
  #l("madreperla/local-channel/v1"), S) $

The whole record is also entrusted to the operating system: on an iPhone, to
the Keychain, for this device alone and only while it is unlocked; on Android,
encrypted by AES-256-GCM under a key of the Android Keystore. The conversation
itself is never stored. It exists in memory, and is forgotten when the app is
left, except during a call.

= Transports <transports>

The encryption above is the same whatever carries it. Each app uses one of three
transports.

== Relay

A server keeps each packet until the other phone takes it. The phone reaches it
over HTTPS, with TLS 1.3 only, the X25519MLKEM768 key exchange being preferred
to X25519. The token, in `base64url`, is the bearer credential of every request
that concerns the pair; the server names the mailbox by $sha(italic("token"))$
and stores that name, never the token. It forgets packets once their recipient reports
having seen them. Audio goes through the same server, as UDP datagrams, or on an
HTTPS stream when datagrams do not get through; there each datagram follows its
length on 2 bytes.

== Detour

The detour is the relay, reached in two ways. While the server's address
answers, the phone uses it as above. When it does not, the phone reaches the
same server at its onion address, through Tor, entered by webtunnel bridges that
the server handed the pair beforehand, or directly if it holds none. Webtunnel is a transport of the Tor
Project that carries Tor inside an ordinary HTTPS connection to a website.

== Direct link

The two phones talk to each other through a Tor onion service, with no mailbox
between them. Its Ed25519 seed is
$italic("KDF")(italic("token"), #l("madreperla/tor/onion/v1"))$, so that only
the two phones know its address. The offerer hosts it and the responder connects
to port 443. Tor authenticates the service. To authenticate the client, the
service sends 32 random bytes $r$, the client answers
$"HMAC-SHA256"(italic("token"), #l("madreperla/tor/client/v1") || r)$, and the
service replies `01` if it is correct.

Frames follow in both directions: a kind on 1 byte, a length on 4 bytes, then
the data. The kinds are `01` for a packet (@messages), `02` for a datagram of
audio (@calls), `03` for the number of the last packet seen, on 8 bytes, and
`04` for an empty sign of life. A server only wakes the other phone. Its bearer
credential is
$italic("KDF")(italic("token"), #l("madreperla/tor/notifications/v1"))$, from
which neither the token nor the onion address can be computed.

= What others learn <others>

No server holds a key that opens a message or a call.

- *The server* sees the name of the mailbox, which side sends, the number and the
  padded length of each packet, the times, the calls' numbers, the tokens of the
  push services, and the phone's IP address unless it comes through Tor.
- *Apple's or Google's push service* learns that a message or a call is waiting,
  and when. The notification holds a symbol, or the number of the call that
  rings, and never any content.
- *The network* sees a connection to the server, or to Tor or a webtunnel
  website.

= Security and limits <limits>

*Against a quantum computer.* The pairing rests on ML-KEM-768 and everything
after it on symmetric keys of 256 bits, so recorded messages and calls stay
closed. The Tor links are not claimed to have this property.

*Past messages.* Each message key is used once, and the chains only move forward.
Whoever copies a phone's state cannot open the packets already sent or already
seen.

*Future messages.* No new key exchange follows the pairing. Whoever copies the
current state of a phone can open what follows, until the two phones are paired
again.

*The comparison.* An attacker who replaces the QR codes on the way between the
screens and the cameras pairs with each phone separately, and is betrayed by the
digits unless they happen to agree. Computing does not help. The attacker must
commit to its own offer before seeing the responder's reply, whose secret is
fresh, and must give the offerer a reply before seeing $r$. By then, the digits
of both phones are beyond its choice. One attempt succeeds with a probability of
$10^(-12)$, and each new attempt needs the two people to start again.

*The PIN.* Six digits are only a million possibilities. Argon2id slows down
guessing but does not prevent it: against someone who extracts the record, the
protection is that of the operating system.

*Traffic.* Padding hides the length of a message only within a step of 256
bytes. The size of an audio datagram follows that of its Opus packet. The times
and the number of exchanges are visible to whoever carries them.

*A compromised phone* protects nothing: it can read whatever it displays.

This protocol has not been audited by a third party.

= Test vectors <vectors>

In hexadecimal, $x^n$ being $n$ bytes of value $x$. Line breaks are not part of
the values.

#show raw.where(block: true): set block(above: 0.7em, below: 1em)
#show raw.where(block: true): set block(inset: 6pt)

*Pairing.* With $s = 01^32$ and, in place of the three codes, the texts `MPD2:O:offer`, `MPD2:R:reply` and `MPD2:V:opening`, the digits are `6477 7331 9138` and the root is

```
c62a715eb5a85db90f106418eeccd830162738127461ffdabf8efd25f0264b76
```

*Messages.* From that root, the token is

```
7cfc988bc61ba121ed1817a4d0eb8bb3a80cdfa3067c4dae70a70da098d9f567
```

The offerer's first packet, the text `pearl`, is

```
0100000000000000000188313b5d2037010948526f3f0acd2b983a9bf7a27ce1ba9fa58a13a677ef4f4fb65ec31fa3c0
7db56e7059d0cb0368c5281a10fc32279676883429038bae8c86fbed6957794e6bde2e55e90d99a3762ae2f9f9b0c45d
2bee2f2d13b7229f21ea2ac595872443f4e86c9f1a2842824ffe13f36850fe4809d9f5884efe5e7234ac621ab4bb3e0b
3924d3c8b1fc3b3368a6b9696c4bc45d4b5cde110ed722a5dbe8953a5f4536e3f1f747ea526ea0ccabca8a17aeab7894
df2a14b3027faee27035916cc5a7cf6bdab5d55015840de13bf516cf97e5571801d0033cf4dab7107cda7e35339d7f5a
314c15a4bce3b0dc56e6e04f3ccee22f57718a589b0634fc64327591be057119c0a03502c54d1168456e
```

Its second, the offer of call $02^16$ under the key $03^32$ at the time 1 800 000 000, is

```
01000000000000000002136dc67bb88e4cc6b5b1ebc084078c03431e73353de6316a78fd75e159552df4c9df8930d0d1
6d2cf82cae88ce94e9184bb0a7626926e793d3a9b8404d68981e5aaebf0375e08bc6477678c9b662133a842ace242c66
5d39a404fff9737831db8c1cb59605359502f57156c132da093d7666061820b33f6c24f9d0326744b266c054964033e5
5a8c50d7428cbf4fd81fa6b20a0702eccffc8a04fac4604c2cdace159ac462c847424d53cded7031f79059ec612b90a6
8ea34c8d2dc4c54bd3568fd50e81b20892df55ef81eb5172bec1bae91afa31eb2910c9773019a0598b3cabc2560c6a83
dfbca3c6463c176ce0e90d03f3d1cbebe62acddcd0815a4daa605a11a8e4b9af54a887588b359fa06205
```

*Calls.* For that call, the offerer's first datagram, which carries frame 7 and, in place of an Opus packet, the four bytes `opus`, is

```
01020202020202020202020202020202020000000000000000011ef7fe3fd9a83a29aa8b0278395de6ad9c5a4fad3ed9
394141d807d6
```

*Storage.* With the PIN `012345`, $s_1 = 04^16$ and $K = 05^32$, the sealed storage key is

```
fff0fced812488203b4d5d7cdcc00fba6d17004c9ab8b2714e36ad4f1862ea08301c11cf2c345cb4046f53e88d2cbb28
```

With $s_2 = 06^32$, the key that seals the channel is

```
b49410652c7c04138e9afb9494480b177174c79d597ff9710386adc5ea3fb8e5
```

*Direct link.* With a token $08^32$, the onion address and the credential for notifications are

```
xrcuhadnyrz7sm5upeixxq6crn6ygir3sf3jz5onklunowl5o7fjtyad.onion
1QwLynK0QCKjJIp0AXF1x12Npr-qjzFcPyD0DN9PeNE
```
