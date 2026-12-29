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

Madreperla is a private messenger between phones paired two by two. Two
phones are paired in person, then exchange short texts, photos, files,
voice memos and calls, encrypted from one phone to the other. A phone may be paired with
several people, one pair each: every pair has its own root, channel and
mailbox, and nothing ties one pair to another but the phone that holds them.
This document describes all of its cryptography: the pairing, the message
channel, the calls, the storage on the phone and the server. It is complete
enough to write an interoperable implementation of the encryption.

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
  [Argon2id], [Key derived from the secret], [RFC 9106],
  [TLS 1.3], [Connections to the server, with its standard cipher suites], [RFC 8446],
  [X25519MLKEM768], [TLS key exchange, preferred], [RFC 10024],
  [AES-256-GCM], [Android storage, by the operating system], [NIST SP 800-38D],
)

One of the roads to the server also uses Tor, through the Arti library. Tor's
protocol is defined by the Tor Project's public specifications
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

The two phones are side by side and scan QR codes off each other's screens. The
_offerer_ shows the first, the _responder_ the second, and the offerer the
last, unless the server carries it. Each phone shows an offer of its own from
the start: the one that scans the other's becomes the responder.

+ The offerer generates an ephemeral ML-KEM-768 key pair $(italic("ek"),
  italic("dk"))$ and a random number $r$ of 32 bytes, and shows the text
  $ O = #raw("MPD2:O:") || #raw("base64url") (t || sha(r) || italic("ek")) $
  where $t$ is the time in Unix seconds, on 8 bytes, and $italic("ek")$ takes
  1184 bytes.
+ The responder refuses an offer whose $t$ is more than 30 seconds in its
  future, or at least 300 seconds old. It encapsulates to $italic("ek")$, which
  gives a shared secret $s$ and a ciphertext $c$ of 1088 bytes, and shows
  $ R = #raw("MPD2:R:") || #raw("base64url") (sha(O) || c) $
+ The offerer refuses a reply whose digest is not that of its own offer, or one
  scanned 300 seconds or more after it made the offer. It decapsulates $c$ to
  obtain $s$, and only then reveals its number:
  $ V = #raw("MPD2:V:") || #raw("base64url") (r) $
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

A phone cannot see that the other one scanned its code: the other one says so
through the server, under the name of the code,
$ italic("name")(X) = italic("KDF")(X, #l("madreperla/pair/v2/name")) $
for a code $X$ among $O$ and $R$, from which nobody finds $X$ again. For $O$ the
responder says nothing more, and the offerer's camera opens by itself. For $R$
the offerer says $V$, which spares the third scan: the responder takes it as if
scanned, or leaves it if its digest is not the one in $O$, and shows the
digits. The two people alone confirm them. Where the server is not reached, or
only through Tor, each touches their own phone to go on, and $V$ is
scanned.

= Messages <messages>

== Keys

From the root, both phones derive a secret that names the pair to the server,
and one hash ratchet for each direction:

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

A photo is a JPEG kept to what draws its picture: before it is sealed, the
phone removes the application segments but JFIF's, the colour profile and
Adobe's colour transform, the comments, and whatever follows the end of the
image. Where it was taken, when, with which camera, its thumbnails and the
second pictures some cameras add all go.

A file of any other kind goes as it is, with all it says of itself, under its
name. The name comes from the other phone, so both keep it to the last
component of a path, without the characters that hide or that turn the order of
the letters, nor a dot first, and to 200 bytes.

A file that is too long for packets, and a video, cross beside them, as freights
(@freights): the packet carries only what names the freight and what opens it. A
video is an MP4 that the phone codes anew, kept to its pictures and its sound:
the boxes that say anything else, and the tracks that are neither, are blanked,
and the times it was made set to zero.

A voice memo is the microphone's sound coded with Opus, as a call's
(@calls), in packets of 20 ms at 24 kbit/s, up to 12 kHz of sound, without
redundancy, for the channel loses nothing. It lasts at most ten minutes; the
receiver keeps no more of a longer one.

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
  [`04`], [Photo], [length in bytes, then the JPEG],
  [`05`], [Piece], [how many pieces follow, then length in bytes, then the bytes],
  [`06`], [Memo], [how many Opus packets, then each one's length in bytes and its bytes],
  [`07`], [Farewell], [nothing],
  [`08`], [Edit], [number of a message, length in bytes, then its new text in UTF-8, or what it says if it is a memo],
  [`09`], [Delete], [number of a message],
  [`0a`], [React], [`01` if the message is the sender's own, else `00`; its number; length in bytes, then one emoji in UTF-8, or nothing],
  [`0b`], [File], [length in bytes, then the name in UTF-8; length in bytes, then the bytes],
  [`0c`], [Held], [three packet numbers $f$, $t$ and $o$: what the sender's phone holds],
  [`0d`], [Freight], [length in bytes, then a file's name in UTF-8; its waybill],
  [`0e`], [Video], [how long it plays, in milliseconds; length in bytes, then one of its pictures, a JPEG as a photo's; its waybill],
)

A waybill is the freight's number (16 bytes), its key (32 bytes), and how many
bytes it is.

After the payload comes the time it was sealed, in Unix seconds by the sender's
clock. The receiver shows a message's, or the time the message came if that is
earlier. Older apps send no time, and read the payload alone.

A payload that takes 65 254 bytes or more with its time and what comes after it
goes in pieces of 65 254 bytes, the last one shorter, in packets of consecutive
numbers; joined in order, their bytes are the whole. It takes at most 8 MiB, and
a phone seals none in pieces that would have more than 8 MiB wait to be
delivered. The
receiver opens the payload with its last piece. A piece that does not follow the
one before begins anew, and a whole payload abandons the pieces before it, whose
rest never came.

A message, that is a text, a photo, a memo, a file or a video, is named by the number of the
last packet that carried it. Its sender alone changes its text, by an Edit, or
takes it back, by a Delete. Either person reacts to any message with one emoji
at a time, by a React, and takes it back by one without an emoji. A change to a
message the receiver no longer holds changes nothing.

An Edit of a memo changes nothing in it: it says in words what the memo does, and
follows it where its sender asked for that. The receiver shows them beneath the
memo. Older apps ignore it. An iPhone whose system can writes down what its person
says as they record a memo, and what one of the other phone's says once they ask
for it; it does so on the phone alone, by the models that the system keeps. A memo
whose person could read what it says counts as heard.

A message may answer another, which then comes after its time: `01` if that one
is the sender's own, else `00`; its number; and the payload that would carry it.
The other phone may hold it no longer, so it goes whole, as it stood when it was
answered, without what it answered itself. The receiver shows it with the reply,
as the sender gives it. A later Edit changes nothing in it, but a Delete takes it
out of the replies to it as well. Older apps send none, and read the reply
alone.

A message goes from a phone as its app locks, or once it stayed there as long as
its person chose for the pair, if that is later: without end at first, or
nothing, 5 minutes, 1 or 8 hours, 1, 3 or 7 days, which count from when they sent
it or saw it. The choice is each phone's own, and the other is not told of it. A memo of the other
phone's counts from when its person heard it to its end, or read it, and stays until then
whatever was chosen. One whose freight has yet to cross stays until it has, on
both phones: its sender's counts from when the server has all of it, and the
receiver's from when its person saw it whole. A message that the person of a phone
saves stays there without end, whoever said it, until they no longer do: it then
goes in its time or, if that is past, as the app locks. A message goes before its
time, saved or not, when its sender deletes it, or when the pair is forgotten.

So a phone says what it holds, by a Held, each time its person sees new messages
or hears a memo to its end or reads it, as its app locks if messages went with it, and once
its app is unlocked if some went, or were heard, meanwhile. Its person has seen the receiver's
packets through $t$. Of the messages those carried, but for memos, freights and
those it saved, the phone still holds the ones numbered $f$ and more, and of its
own, but for those it saved, the ones numbered $o$ and more; the others are gone.
After the time of a Held come the receiver's messages that the phone holds and
tells apart, its memos, its freights and those saved: how many, then for each its
number and `01` if it was seen, or for a memo heard, or for a freight seen whole,
else `00`. Then come the phone's own messages that it saved: how many, then the
number of each. Older apps send only the first of these lists, or only part of it, or
none, and do not look for what they do not send. The receiver shows its
person which of their messages were seen, or heard for a memo, and which
messages are gone from the other phone; those it no longer changes nor reacts
to. It keeps the last Held with the pair. Each takes the place of the one
before, so what an app stopped before it could say, the next one says. A Held is
no message: no Held answers it.

A Farewell is the last packet of a pair. Its sender unpaired: it keeps the
pair until the server holds the Farewell, then forgets the pair, its keys and
its mailbox. Its receiver seals nothing more to the pair, and keeps what it
was told until its person removes the pair.

== Sending and receiving

The sender stores the packet, then $italic("CK")_(n+1)$ in place of
$italic("CK")_n$, before the packet leaves the phone. It sends the packet
again, unchanged, until the server confirms that it has it. A packet found
stored without the chain that moved past it never left, and is deleted.

The receiver refuses a packet from the wrong sender, or one numbered more than
1024 past the next packet it expects. It ignores a number it has already
opened, and skips the numbers that never came. Its chain moves only if the tag
is valid, so a forged packet changes nothing. The chain kept in storage moves
past a packet only once the person has seen it, and the person sees a payload
in pieces only once it is whole; a packet opened but never shown is opened
again after the next unlocking.

= Calls <calls>

A call is offered by a Call payload, with a random 16-byte number and a random
32-byte key $k$, and taken up by an Answer payload. An offer rings for 60
seconds, and for 60 more once the person accepts it, the time to enter the secret.
The offers of several people ring at once, also while a call is under way, which
ends once another is taken up.

Each side seals its sound and pictures under its own key:
$ k_a = italic("KDF")(k, #l("madreperla/v1/audio/a")), quad
  k_b = italic("KDF")(k, #l("madreperla/v1/audio/b")) $
where $a$ is the offerer _of the pairing_, whoever calls. The sender counts its
datagrams $q = 1, 2, dots$ for the call. A datagram is a header of 26 bytes, the
version `01`, the call number, the sender, and $q$ on 8 bytes, followed by
ChaCha20-Poly1305 of the plaintext, with the header as associated data and the
nonce $0^4 || q$. A datagram takes at most 1200 bytes. The first byte of the
plaintext gives its kind; numbers are big-endian.

#table(
  columns: (auto, auto, 1fr),
  table.header[*Byte*][*Kind*][*Content*],
  [`00`], [Sound], [the rest of the frame's number (7 bytes), which stays below $2^56$; then one Opus packet (RFC 6716) of 20 ms at 48 kHz, mono],
  [`01`], [Piece], [flags (1 byte): 1 for a key picture, 2 and 4 for the clockwise quarter turns that show it upright; picture's number (4), piece's number from 0 (2), how many pieces (2), time it is sent in milliseconds (4); then its bytes. One of a picture of no pieces carries nothing, and only fills the way],
  [`02`], [Camera], [`01` if the sender's camera films, else `00`; then `01`, since the sender tells of arrivals: apps before 0.1.93 do not, and leave it out],
  [`03`], [Report], [`01` if a key picture is needed, else `00`; pieces received (2) and lost (2) since the last report, and their mean wait on the way in milliseconds (2), or zeros; then each piece asked again: picture's number (4) and piece's (2), `ffff` for all of them],
  [`04`], [Arrivals], [a datagram's $q$ (8); when the soonest of those told of came, by the sender's clock, in quarters of a millisecond (4); then, for each datagram from $q$ on, how much later than the soonest it came, in quarters of a millisecond (2), or `ffff` if it did not],
)

Each phone says once a second what its camera does. That also keeps the path
open when there is nothing to say.

A picture is coded with H.264 (ITU-T H.264), each unit after a start code, a
key picture's parameter sets first, and cut into pieces of 1144 bytes, the last
one shorter. The receiver shows the pictures in their order, from a key picture
on. It asks again for the pieces that others overtook, and for a key picture
once one is late by half a second; what stays unanswered is asked for again
later and later, by the time that answers take (RFC 6298).

A phone that receives pictures tells ten times a second when each datagram came,
sound included. From this the sender finds how fast its camera may film, between
100 kbit/s and 1.5 Mbit/s, by Google's congestion control, as in WebRTC. For an
app that tells of no arrivals, it lowers its bit rate when a report says that more
than a tenth of the pieces were lost or that they wait more than 250 ms, and
raises it when the way is clear.

*Measures.* To find what spoils a call, those begun before 28 December 2026 are
measured, which the app says on the screen during the call. Each phone counts
for each second, in numbers alone: the datagrams sent, received, late and lost,
and the frames of sound rebuilt or missing; how long they wait; the loudness of
what is said and of what is heard; the pictures' bit rate; the road taken, the
kind of network, where the sound comes out, and whether the microphone is muted
and the phone too hot. Before them stand the phone's model and the versions of
its system and of the app. Once the call is over, the phone hands this text to
the server, under the pair's token. The server writes beside it what it relayed
in each second of the call: how many datagrams and bytes from each side, how
many late or lost, and whether they came as datagrams or on a stream. It deletes
both 5 days later. No sound, no picture and no name is among them.

= Storage on the phone <storage>

The person chooses a secret, which never leaves the phone and plays no part
in the pairing: a PIN of six digits, or a pattern drawn through a grid of 3×3
dots, as on Android: four dots or more, none twice, and a stroke that passes
over a dot not yet drawn draws it. The secret enters the derivation as bytes:
a PIN's six ASCII digits; a pattern's dots in the order drawn, numbered 1 to 9
as on a keypad, as the bytes 1 to 9, which no PIN's are. On first use, the
phone draws a storage key $K$ of 32 bytes and a salt $s_1$ of 16 bytes, and
keeps $K$ only as
$ Seal("Argon2id"("secret", s_1), #l("madreperla/local-storage-key/v1"), K) $
with Argon2id version 1.3, 64 MiB of memory, 3 passes, 1 lane and 32 bytes of
output, beside which of the two reads the secret. After each wrong secret the
phone waits longer before the next attempt: 1 second, then twice as long each
time, up to one hour. It counts them on the clock that runs since it was
started, which no one can set; started again, it waits the whole delay from
then. The attempt is recorded before the key is derived; a
secret that the lock cannot read, such as a PIN where a pattern is asked, costs
none.

To change the secret, the person enters it first, then chooses a new one, PIN
or pattern. The phone draws a new salt $s_1$ and seals the same $K$ under the
new secret, in place of the old seal: each key that wraps $K$ seals it once,
and what $K$ seals stays as it is.

Each pair's state $S$ (the token, the two chains, the name and the pearl the
person gave the pair's other person, what the other phone last said it holds,
and how long messages stay) is sealed apart, and again each time it changes,
under a key of its own, from a new random salt $s_2$ of 32 bytes:
$ Seal(Expand(K, #l("madreperla/local-pair/v1") || s_2, 32),
  #l("madreperla/local-pair/v1"), S) $
Beside it, unsealed, the phone keeps the first eight bytes of the name of the
pair's mailbox, which names the pair on the phone.

The packets the server does not yet have wait in the app's own folder, those of
one payload in one file, with what names their pair on the phone and what each
does to the other phone (@server). The file is sealed as a pair's state is,
from a salt of its own, under the label #l("madreperla/local-outbox/v1"), and
deleted once the server has all of them.

The whole record is also entrusted to the operating system: on an iPhone, to
the Keychain, for this device alone and only while it is unlocked; on Android,
encrypted by AES-256-GCM under a key of the Android Keystore. The conversation
itself is not in it. It exists in memory, and is forgotten when the app is
left, except during a call.

The sound of a memo that plays as the app is left stays in memory alone, and goes
on to its end though the app locks. Meanwhile the phone's locked screen and its
notices show the disc and the pearl of whom it is said with, and let whoever
holds the phone pause it, go on with it or move within it, without the secret.
Paused for more than ten minutes, it is heard no more without the secret. One that
ends meanwhile counts from then, and the next unlocking tells the other phone.

A message that is to stay longer rests in the app's own folder, with its number,
its times, what it answers, its reactions, whether it is saved, what a memo says in
words and what names its pair on the phone,
in a file sealed as a pair's state is, from a salt of its own, under the label
#l("madreperla/local-message/v1"). The bytes of a photo, a memo, a file or a video's picture, and
those of the one it answers, are each in a file of their own, sealed likewise
under the label #l("madreperla/local-attachment/v1"). The other phone's messages
are written before the chain moves past their packets. The name of a message's
file begins, unsealed, with when it is to go: its files are deleted then without
the secret, though the app is closed, or as soon after as the operating system
wakes it, and at the latest when it next starts.

A call rests there too, among the messages and sealed as they are, from its offer
on: when it was offered, by whom, whether it was taken up and how long it lasted,
so that the conversation tells it. It goes as a message does, but counts from when
its person saw that it was over.

Whose conversation is on the screen, so that the app opens there again, rests
in a file sealed in the same way, under the label
#l("madreperla/local-bookmark/v1"); the emoji its person last reacted with, so
that they are offered first, in another, under #l("madreperla/local-emoji/v1");
where each person's pearl lies on the screen, in a third, under
#l("madreperla/local-necklace/v1"); and the text being written to each person,
with the number of the message it answers, until it is sent or erased, in a
fourth, under #l("madreperla/local-drafts/v1").

One thing leaves that memory: what the person opens outside the conversation or
hands to another app. For that the phone writes one copy of it, in the clear, in
the app's own temporary folder, which no other app reads but the one the person
chose, and deletes it once done with, when the app is left, or at its next start
if it was stopped meanwhile. A video played in the conversation is opened piece
by piece, in memory alone. What the other app or the phone's library then
keeps is theirs.

Before it is sent, a video chosen, and a file too long to be held in memory
where the phone must copy it first, lie in the clear in a temporary folder of
the app's own that no other app reads, while the one is coded anew and either is
sealed. They are deleted once that is done, or at the app's next start if it was
stopped meanwhile. The same holds for what is saved to the phone's library.

= Freights <freights>

A freight is a video or a file of at most 1 GiB. Its sender draws a number
$italic("id")$ of 16 bytes and a key $F$ of 32 bytes, and cuts it into chunks
$c_0, c_1, dots$ of 262 144 bytes, the last one shorter. Chunk $n$, with $n$ on
8 bytes, becomes
$ Seal(Expand(F, #l("madreperla/v1/freight") || n, 32), italic("id"), c_n) $

It is sealed once. What rests on both phones and what crosses is the same, chunk
after chunk; the key is in the message alone, and goes with it. The receiver
takes a chunk only if it opens under its own number, and the waybill says how
many there are and how long the last one is: none can be altered, moved or left
out unseen.

Chunks cross while the app is open, but not during a call. The sender posts those
the server does not have; the receiver takes them as they come, while others are
still on their way. Either goes on from where it stopped.

Those that cross as the app is left go on though it locks, as long as the operating
system lets it run and some cross. For that alone the app keeps their waybills and the
pair's token in memory, until they crossed or the app is unlocked, and nothing
else of what it held. Meanwhile the phone's notices show how much of them crossed,
and let whoever holds the phone stop it, but tell neither what crosses nor with whom.

= The server <server>

A server keeps each packet until the other phone takes it. The phone reaches it
over HTTPS, with TLS 1.3 only, the X25519MLKEM768 key exchange being preferred
to X25519. The token, in `base64url`, is the bearer credential of every request
that concerns the pair; the server names the mailbox by $sha(italic("token"))$
and stores that name, never the token. It forgets packets once their recipient
reports having seen them.

The server serves a circle: the pairs it knows, and each new pair that one of
them vouches for. A phone whose new pair is refused asks, under the token of
another of its pairs, that the mailbox of that name be served too; either phone
of the pair may do so. Whoever pairs with someone of the circle is thus in it,
and two people who know no one there cannot begin between themselves. A
stranger's requests leave nothing on the server, and learn no passage and no
bridge. The server does not keep which pair vouched for which. The first pair of
all has none to vouch for it: the server's owner lets it in, by opening the
circle to whoever asks for a few minutes.

All of a phone's requests share one HTTP/2 connection. A phone posts its
packets in order, up to 2 MiB in one request, each in an envelope:
first what the packet does to the other phone while its app is closed, then the
packet's length on 4 bytes, then the packet.

#table(
  columns: (auto, auto, 1fr),
  table.header[*First byte*][*Then*][*What the packet does*],
  [`00`], [nothing], [it shows the notice of a message, or that the other phone unpaired],
  [`01`], [call number (16 bytes)], [it offers this call: the phone rings],
  [`02`], [call number (16 bytes)], [it withdraws this call: the phone stops ringing],
  [`03`], [nothing], [nothing: more pieces of its payload follow, or it is an Edit, a Delete, a React, a Held, an Answer, or a Hang up that withdraws no call],
)

The server keeps all the packets of a request or none, leaves out those it
already had, and answers with the number of the last one it has. It hands them
to the other phone in order, each after its length on 4 bytes, up to 1 MiB in
one answer, the packet that passes it included.

It keeps a freight's chunks under the pair's mailbox and the freight's number. It
forgets a freight when the receiver has it whole, when
its sender takes its message back, or 30 days after its last chunk came. It keeps
at most 4 GiB of them for a pair, and refuses more until some are taken.

A call's datagrams go through the same server, as UDP datagrams, or on an HTTPS
stream when those do not get through; there each follows its length on 2 bytes.

Each phone takes the first of three roads that leads to the server. The
encryption above is the same on all of them.

+ *Straight*, to the server's own address.
+ *Through a passage*: another server, which looks like an ordinary website, and
  whose secret path carries a stream of bytes to the server and to nowhere else.
  The phone speaks TLS to the server inside, as above.
+ *Through Tor*, to the server's onion address, entered by webtunnel bridges, or
  directly if the phone holds none. Webtunnel is a transport of the Tor Project
  that carries Tor inside an ordinary HTTPS connection to a website.

The server hands the pair its passages and bridges beforehand. A call goes as
UDP datagrams on the straight road alone.

While its person looks at how the phone reaches the server, the phone asks the
server every second or two whether it is well, to tell how long an answer takes.
The question names neither the phone nor a pair, and comes by the connection that
all its requests share. What the phone notes of its roads meanwhile stays in its
memory, and is forgotten when the app locks or closes.

It carries what two phones pairing say to each other before they have a token:
at most 64 bytes under the name of a code, which whoever knows that name may
leave or read. It keeps the first ones left there for 300 seconds, in memory
alone, and 1024 names at most.

So that the server can wake a phone whose app is closed, each phone hands it,
under each pair's token, the token its push service gave it, and the number
of the pearl it shows that pair's other person with, from 0 to 6. The server
adds that pearl's coloured disc and its number to the notices of that pair: a
locked phone paired with several people tells whom a message or a call comes
from by its colour, and by nothing else, and the notice, touched, opens their
conversation once the secret is entered.

The notice of a message brings an iPhone, for the app's icon, how many messages,
missed calls and Farewells wait there unseen, from all of its pairs. The server
counts them from what each packet does to the closed app, among the mailboxes to
which that phone handed the same push token, and keeps beside each mailbox the
numbers of the packets that count until they are seen.

= What others learn <others>

No server holds a key that opens a message or a call.

- *The server* sees the name of the mailbox, which side sends, the number and the
  padded length of each packet, and so a photo's, a file's or a memo's approximate length, what each packet does to the other phone, and so which change a message, react to one or say what a phone holds, the number, the length and the progress of each freight, the times, the calls' numbers, when the called
  phone rings and is picked up, the tokens of the push services, the pearls'
  numbers, and the phone's IP address unless it comes through a passage or
  Tor. A phone paired with several people hands the same push token to each of
  their mailboxes, and comes from the same address: the server can tell which
  mailboxes belong to one phone, and so who talks with whom; so it can as one
  vouches for another. Until 28 December
  2026 it also learns a call's measures (@calls), the loudness of the voices
  and the phones' models among them. As two phones
  pair, it sees the names of their codes and the number $r$, which are random to
  it, and that these two addresses pair.
- *A passage* sees the phone's IP address, when it is there, and how many bytes go
  by. It sees no request, and cannot pass for the server.
- *Apple's or Google's push service* learns that a message or a call is waiting,
  and when; Apple's, also how many wait unseen on that iPhone. The notification holds a pearl's number, and its disc, after a
  telephone for a call, or the number of the call that rings, and never any
  content.
- *Apple* learns which languages an iPhone writes memos down in, as the system
  fetches their models from it; never what is said.
- *The other phone of the pair* learns when its messages are seen, and when they
  went: as the app that held them locked or, for those that stayed longer, when
  it was next unlocked.
- *The network* sees a connection to the server, or to the website of a passage or
  of a webtunnel bridge, or to Tor.

= Security and limits <limits>

*Against a quantum computer.* The pairing rests on ML-KEM-768 and everything
after it on symmetric keys of 256 bits, so recorded messages and calls stay
closed. Tor itself is not claimed to have this property.

*Past messages.* Each message key is used once, and the chains only move forward.
Whoever copies a phone's state cannot open the packets already sent or already
seen. The messages that a phone's person chose to keep, for a while or without end,
can be read there meanwhile by whoever has the phone and its secret, as those on
the screen.
Once deleted, their files may leave traces in the phone's memory until it writes
over them, which only the storage key opens.

*Future messages.* No new key exchange follows the pairing. Whoever copies the
current state of a phone can open what follows, until the two phones are paired
again.

*The comparison.* An attacker who replaces the QR codes on the way between the
screens and the cameras pairs with each phone separately, and is betrayed by the
digits unless they happen to agree. Computing does not help. The attacker must
commit to its own offer before seeing the responder's reply, whose secret is
fresh, and must give the offerer a reply before seeing $r$. By then, the digits
of both phones are beyond its choice. Nor does the server gain by carrying $V$:
the offerer reveals it only once it has scanned a reply, as when it shows it, and
the responder takes no other number than the one $O$ commits to. A false word
that a code was scanned opens a camera, and nothing else. One attempt succeeds with a probability of
$10^(-12)$, and each new attempt needs the two people to start again.

*The secret.* Six digits are only a million possibilities, and the patterns
389 112. Argon2id slows down
guessing but does not prevent it: against someone who extracts the record, the
protection is that of the operating system.

*The circle* protects the server from strangers, and no message from anyone:
what a pair says is sealed alike from the server and from the rest of the
circle. No one leaves it: a pair once served stays so, and may vouch.

*Traffic.* Padding hides the length of a message only within a step of 256
bytes. The size of a call's datagram follows that of the Opus packet or of the piece of a picture in it,
and each is marked as voice or as video (RFC 8837), so that a busy network may hurry it. The times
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

The name of the first of these texts is

```
ef861a94c4630297705aff0b76ffe66ef3559e23e98c2b501d26f0e50fb9b08e
```

*Messages.* From that root, the token is

```
7cfc988bc61ba121ed1817a4d0eb8bb3a80cdfa3067c4dae70a70da098d9f567
```

The offerer's first packet, the text `pearl` sealed at the time 1 800 000 000, is

```
0100000000000000000188313b5d20370109ecf5b5398acd2b983a9bf7a27ce1ba9fa58a13a677ef4f4fb65ec31fa3c0
7db56e7059d0cb0368c5281a10fc32279676883429038bae8c86fbed6957794e6bde2e55e90d99a3762ae2f9f9b0c45d
2bee2f2d13b7229f21ea2ac595872443f4e86c9f1a2842824ffe13f36850fe4809d9f5884efe5e7234ac621ab4bb3e0b
3924d3c8b1fc3b3368a6b9696c4bc45d4b5cde110ed722a5dbe8953a5f4536e3f1f747ea526ea0ccabca8a17aeab7894
df2a14b3027faee27035916cc5a7cf6bdab5d55015840de13bf516cf97e5571801d0033cf4dab7107cda7e35339d7f5a
314c15a4bce3b0dc56e6e04f3ccee22f57718a589b0634fc64328507aced8ec7944f309371b1752a4e5c
```

Its second, the offer of call $02^16$ under the key $03^32$ at that same time, is

```
01000000000000000002136dc67bb88e4cc6b5b1ebc084078c03431e73353de6316a78fd75e159552df4c9df8930d0d1
6d2cf82cae88ce94e9184bb0a7626926e7377473bec04d68981e5aaebf0375e08bc6477678c9b662133a842ace242c66
5d39a404fff9737831db8c1cb59605359502f57156c132da093d7666061820b33f6c24f9d0326744b266c054964033e5
5a8c50d7428cbf4fd81fa6b20a0702eccffc8a04fac4604c2cdace159ac462c847424d53cded7031f79059ec612b90a6
8ea34c8d2dc4c54bd3568fd50e81b20892df55ef81eb5172bec1bae91afa31eb2910c9773019a0598b3cabc2560c6a83
dfbca3c6463c176ce0e90d03f3d1cbebe62acddcd0815a4daa601946375273753eb9c0369109845f00fa
```

Its third, the text `yes`, which answers the responder's first packet, the text
`moon?`, at that same time, is

```
010000000000000000036fbf893817fd510b684a9a17168cedf7e87736121357bc128f7fc7158e48ee40401a84ea2d1e
fc1b7852e83879dd584c7134b6f7d17826f4f749b7767a5e693ba009741b30a6ec645f1424d7fcd1e27d97bb36dedb96
4be9fefe94dfc3b97238276ea391178d05c5d113bd21e0d6a2e882a5f9eb2b4ddf5a553e9f8619536ec3f5fba3125983
6c38fd4052fea74e3980d9c69d3626c443f688689ea44bb8a69c84c6993672ed2a7e50d571a2247f5194bb342d52c0ca
fe9b308df601820a61e34cc4b28aa91e980db725c887d1d34bd222724598d0c257dc3c4763744845da45c0584b603334
9e409a06eb9999198f4af668a94e340766a46207d58ff1cd04bf79806d9bd87efad6a40045646e3d8b15
```

*Freights.* With $italic("id") = 08^16$ and $F = 07^32$, the first chunk of a freight that is the text `pearl` is

```
458a50aee0d0775d0aa2a550534f817853c75c9055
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

With $s_2 = 06^32$, the key that seals a pair is

```
597f8a4565af525906e0ef15b2675cd263720b1f9c332b139b4fa468e2df60c6
```
