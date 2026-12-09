# A message or secret carried by Diffie-Hellman exchanges

A proof of concept. Type a message or a secret in the page; the server reads it and shows it back. Two modes, set on the
server (`mode` in `dhmessage.json`):

- **secret** (as shipped) - the page chooses the **whole** secret, any bytes and any length, and the server ends up
  holding exactly those bytes. Every value that crosses the wire is a value of the group.
- **letters** - nothing crosses the wire but Diffie-Hellman public values: the message is never sent, in any form. It
  is in the shared secrets. The page chooses only their **leading bytes** (1 to 3 per exchange); the rest of each
  shared secret is chance.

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

Open `http://127.0.0.1:8000/index.php`, type, press **Send**. Tick **the text is hex** to give the bytes as hex;
**Random 32-byte secret** fills in 32 random bytes from the browser's generator. The page shows what the server read,
the bytes sent and the bytes read side by side, and every value that crossed the wire. `index.php?inbox=1` lists
everything the server has received.

## Settings

`dhmessage.json`:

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

The page learns the server's settings from its first offer. When it guessed otherwise it asks again with the server's
(the first offer is left to expire).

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
| `index.php` | the one address: the page, the inbox, and the two commands |
| `inc-dhmessage.php` | the receiver: offer, deliver (both modes), store |
| `js/dhmessage.js` | the sender: pieces, the tries (letters), the masks (secret), the two requests |
| `page.html` | the page |
| `js/trits.js`, `js/zoscii.js` | the arithmetic and byte helpers, as in jsconnect, unchanged |
| `inc-trits.php` | the server's arithmetic, as in jsconnect, with one addition: `tritsMulModHex` (a * b mod m, by gmp, bcmath or trits) |
| `dhmessage.json`, `groups.json` | the settings; the primes |
| `data/` | offers waiting, and the messages received |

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
