# A message or secret carried by Diffie-Hellman exchanges

A proof of concept. Type a message or a secret in the page; the server reads it and shows it back. Two modes, chosen in
the page (the default is `mode` in `dhmessage.json`):

- **secret** (as shipped) - the page chooses the **whole** secret, any bytes and any length, and the server ends up
  holding exactly those bytes. Every value that crosses the wire is a value of the group.
- **letters** - nothing crosses the wire but Diffie-Hellman public values: the message is never sent, in any form. It
  is in the shared secrets. The page chooses only their **leading bytes** (1 to 3 per exchange); the rest of each
  shared secret is chance.

The page also has a **pre-agreed secret** box and an **eavesdropper** (Agency C). When the box is left blank the page
draws its private values at random and only the receiver can open the message. When it is set, the page draws its
private values from that secret instead - the deliberate leak - and a third party who holds the same secret and a copy
of the wire can reconstruct the message with no part in the exchange. See "The eavesdropper" below.

## How secret mode works

1. The page asks the server for one public value per piece (**offer**), as in letters mode. A piece is
   `groupbytes - 1` bytes of the secret, behind a 4-byte length; the last is filled out with zeros.
2. For each piece the page draws a fresh private value `a`, and works out its public value `A = g^a` and the exchange's
   shared value `K = B^a`. It makes `m = 01 || piece` and sends the **mask** `C = m^2 K mod p`.
3. The page sends the public values and the masks (**deliver**).
4. The server works out `K = A^b` for each, then `m^2 = C K^-1`, then `m`: a square root is `(m^2)^((p+1)/4)`
   (every prime here is 3 mod 4), and of the two roots the one that starts `01` is `m`. It joins the pieces, reads the
   length, and has the secret, to the byte (zero bytes at the end included). It keeps it (`data/messages.json`) and,
   this being a demonstration, sends it back for the page to show.

Squaring `m` keeps the mask in the same subgroup as the public values, so on the wire a mask looks like one more public
value. The `01` in front keeps `m` below half the prime, which is what tells the two square roots apart. Two powers in
the page per exchange, the same as letters mode before its tries; three powers and two or three multiplications on the
server. The number of exchanges shows the secret's length to within a piece, as in letters mode.

The server checks that each root squares back to `m^2` and starts `01`. A mask changed on the way, or made for another
offer, fails one or the other, except at most about one blind change in 128, which opens to bytes nobody chose (see
below).

## How letters mode works

1. The page asks the server for one public value per piece of the message (**offer**). The server makes a private
   value for each, keeps them, and answers with the public values.
2. For each piece, the page draws a private value of its own and steps it up one at a time until the shared secret of
   that exchange **starts with the piece's bytes**. Stepping the private value by one multiplies the shared secret by
   the server's public value, so a try is one multiplication, not a whole power.
3. The page sends the public values of the private values it stopped on (**deliver**).
4. The server does the ordinary power on each, reads the leading bytes of the secrets in order, and has the message.
   It keeps it (`data/messages.json`) and, this being a demonstration, sends it back for the page to show.

The message's length shows (one exchange per piece). An offer is used once, in both modes.

## Try it

PHP 5.4 or later and a browser; for secret mode, a server with gmp or bcmath (see the costs below). From this folder:

```
php -S 127.0.0.1:8000
```

Open `http://127.0.0.1:8000/index.php` (or `page.html`, or the folder), choose the mode, the group and, in letters
mode, the letters per exchange, type, and press **Send**. Tick **the text is hex** to give the bytes as hex;
**Random 32-byte secret** fills in 32 random bytes from the browser's generator. The page shows what the server read,
the bytes sent and the bytes read side by side, and every value that crossed the wire. `index.php?inbox=1` lists
everything the server has received.

## Settings

The page shows three settings and asks for them with every offer, so they can be changed between sends:

- **Mode** - secret or letters.
- **Group** - every size `groups.json` has.
- **Letters per exchange** - 1, 2 or 3; dimmed in secret mode, where it does not count.

`dhmessage.json` sets what the page starts with, and what the server falls back to when the page asks for something it
does not allow (a size `groups.json` does not have, say):

```json
{
	"mode": "secret",
	"groupbytes": 128,
	"letters": 1
}
```

- `mode` - `secret` or `letters`. Letters when it is not set, so a settings file from before modes keeps working.
- `groupbytes` - the size of the group each exchange is in: 32, 64, 128, 256, 384 or 512 (the primes are in
  `groups.json`, the same six as jsconnect's).
- `letters` - letters mode only: how many bytes of the message one exchange carries: 1, 2 or 3. Each extra byte is 256
  times the tries. Secret mode carries `groupbytes - 1` bytes per exchange (127 at the shipped size) and has no tries.

The page reads these defaults (and the sizes there are) with a `settings` command when it opens. When an offer comes
back in other settings than were asked for, the page shows what the server used and asks again with those (the first
offer is left to expire).

Letters mode, measured here in a browser (server with gmp):

| `groupbytes` | `letters` | Message | Exchanges | Tries | Time |
|---|---|---|---|---|---|
| 32 | 1 | hello | 5 | 934 | 0.2 s |
| 32 | 1 | Hello, world! 123 | 17 | 6,078 | 0.5 s |
| 32 | 2 | hello | 3 | 249,449 | 11.1 s |
| 32 | 2 | Hi there. | 5 | 369,161 | 16.0 s |
| 128 | 1 | hello | 5 | 1,127 | 2.0 s |
| 128 | 1 | Hello, world! 123 | 17 | 4,417 | 6.8 s |
| 256 | 1 | hello | 5 | 1,668 | 8.4 s |

Tries are luck: about 256 for each byte an exchange carries, on average.

Secret mode, measured 9 December 2026 with the page's own scripts under node and the server's pure-PHP arithmetic (no
gmp or bcmath - the slowest case). Every message round-tripped to the byte:

| `groupbytes` | Secret | Exchanges | Time |
|---|---|---|---|
| 32 | hello | 1 | 0.6 s |
| 32 | 31 bytes of text | 2 | 1.1 s |
| 32 | 141 bytes of UTF-8 | 5 | 2.5 s |
| 128 | hello | 1 | 12 s |

At 128 bytes the pure-PHP server spends about 7 seconds per exchange (two of its three powers have exponents the size of
the prime); at 256 bytes it runs past PHP's 30-second limit. With gmp both are milliseconds. In the page the cost is
the same two powers an exchange as in letters mode.

## The files

| File | What it is |
|---|---|
| `index.php` | the one address: the page, the inbox, and the four commands (settings, offer, deliver, wiretap) |
| `inc-dhmessage.php` | the receiver: settings, offer, deliver (both modes), store, the wire capture and wiretap |
| `js/dhmessage.js` | the sender: pieces, the tries (letters), the masks (secret), the requests; and the eavesdropper (the pi generator, the wire decode) |
| `page.html` | the page: the settings, the pre-agreed secret, and the eavesdropper panel |
| `js/trits.js`, `js/zoscii.js` | the arithmetic and byte helpers, as in jsconnect, unchanged |
| `inc-trits.php` | the server's arithmetic, as in jsconnect, with one addition: `tritsMulModHex` (a * b mod m, by gmp, bcmath or trits) |
| `dhmessage.json`, `groups.json` | the default settings; the primes |
| `data/` | offers waiting, wire captures for the eavesdropper, and the messages received |

## The eavesdropper (Agency C)

The scenario: a sender (Agent A) opens what the receiver (B) believes is a secure channel, but A and a third party (C)
agreed a secret beforehand. A has no way to reach C during the connection - only the wire does. C wants to read the
message from the wire alone.

This works only because a Diffie-Hellman exchange rests on one side's private value being unpredictable. If A draws its
private values from somewhere C can also read, C can draw the same ones. So:

- when the **pre-agreed secret** box is blank, the page uses the browser's generator - ordinary, secure DH, and the
  eavesdropper gets nothing;
- when it is set, the page draws its private values from the **digits of pi** (`dhmessagePiSource`), starting at a
  place the secret picks, and that is the whole leak.

Pi is public, so the digits hide nothing - the secret is only the starting place. The starting place is also mixed
with a fresh value from the wire (the server's own public value for that exchange, `dhmessageFold` of the secret and
that value), so it moves every session: the private values never repeat, and the receiver sees a random-looking
exchange it cannot tell from a real one. The digits themselves are genuine and are worked out once by the
Bailey-Borwein-Plouffe formula, then kept as the constant `DHMESSAGE_PI_HEX` (they begin 243f6a88..., the same
constant Blowfish seeds its tables from). This is a demo: pi is kept to a bounded window (4096 hex digits), so the
starting place is one of a few thousand; a real backdoor would stream pi without end, or key a hash with the secret, so
the place could not be guessed at all.

On the wire, nothing looks different - a derived private value is indistinguishable from a random one, so B cannot
tell. On a successful send the server keeps a **wire capture** (`data/wire-<session>.json`): the public values both
sides sent, and the masks in secret mode - what a tap would see, and nothing more. It holds no private value and no
plaintext. The eavesdropper panel fetches that capture (the `wiretap` command) and, with its copy of the pre-agreed
secret (pre-filled from what the sender typed, editable so a wrong secret can be tried), recovers the bytes:

- **secret mode** - for each exchange C regenerates A's private `a`, computes the shared value `K = B^a` from the
  server's public value on the wire, and opens the mask: one step per exchange, exact.
- **letters mode** - C regenerates A's starting private and redoes A's own search (stepping until A's public value on
  the wire is reached), then reads the leading bytes. It costs what the send did, and runs time-sliced; a wrong secret
  never matches and gives up after a bounded number of steps.

The point: the maths of DH is not broken. The channel is lost because one endpoint's randomness was chosen by someone
who should not control it - the same lesson as a backdoored generator or a leaked key. A clean sender (blank box) is
safe; a subverted one is wide open, and B cannot see the difference.

**Why it matters.** A party who can influence the software, the random-number generator or the hardware on a device
can plant exactly this and read "secure" traffic later, with nothing visible on the wire. The real case is the
Dual_EC_DRBG generator, withdrawn in 2014.

**How it is fixed.** Randomness that can be checked rather than trusted (audited, open generators; fresh entropy from
more than one source); software and hardware that can be inspected and reproduced from source; and protocols that bind
the exchange to the parties (signed or authenticated key exchange) so a tampered endpoint cannot sit in the middle
unseen. The defence is never to let one unverifiable component choose the keys.

## What it is not

- **Not private at the small sizes.** Whoever can undo one exchange reads the bytes in it, in either mode. A 256-bit exchange is
  undone on an ordinary computer and a 512-bit one by a university team. It ships at `groupbytes` 128, the 1024-bit
  group; `groupbytes` 256 is the 2048-bit group.
- **Not proof of who sent it, or of who received it.** Anyone can answer an offer, and someone in the middle can make
  an offer of their own.
- **Not tamper-proof in secret mode.** A mask changed blindly is refused at least 127 times in 128; the rest open to
  bytes nobody chose. Put a hash inside the secret where that matters.
- **Not a product.** No accounts, no limits on how much is offered or stored, and the reply carries the message back
  in the clear so the page can show it.
- In letters mode a message that ends in zero bytes loses them (the last exchange is filled out with zeros). Secret
  mode carries the length, so it does not.

(c) 2026 Cyborg Unicorn Pty Ltd.
