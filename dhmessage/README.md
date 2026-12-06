# A message carried by Diffie-Hellman exchanges

A proof of concept. Type a message in the page; the server reads it and shows it back. Nothing crosses the wire but
Diffie-Hellman public values: the message is never sent, in any form. It is in the shared secrets.

## How it works

1. The page asks the server for one public value per piece of the message (**offer**). The server makes a private
   value for each, keeps them, and answers with the public values.
2. For each piece, the page draws a private value of its own and steps it up one at a time until the shared secret of
   that exchange **starts with the piece's bytes**. Stepping the private value by one multiplies the shared secret by
   the server's public value, so a try is one multiplication, not a whole power.
3. The page sends the public values of the private values it stopped on (**deliver**).
4. The server does the ordinary power on each, reads the leading bytes of the secrets in order, and has the message.
   It keeps it (`data/messages.json`) and, this being a demonstration, sends it back for the page to show.

The message's length shows (one exchange per piece). An offer is used once.

## Try it

PHP 5.4 or later and a browser. From this folder:

```
php -S 127.0.0.1:8000
```

Open `http://127.0.0.1:8000/index.php`, type, press **Send**. The page shows what the server read, and every value
that crossed the wire. `index.php?inbox=1` lists everything the server has received.

## Settings

`dhmessage.json`:

```json
{
	"groupbytes": 128,
	"letters": 1
}
```

- `groupbytes` - the size of the group each exchange is in: 32, 64, 128, 256, 384 or 512 (the primes are in
  `groups.json`, the same six as jsconnect's).
- `letters` - how many bytes of the message one exchange carries: 1, 2 or 3. Each extra byte is 256 times the tries.

Measured here in a browser (server with gmp):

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

## The files

| File | What it is |
|---|---|
| `index.php` | the one address: the page, the inbox, and the two commands |
| `inc-dhmessage.php` | the receiver: offer, deliver, store |
| `js/dhmessage.js` | the sender: pieces, the tries, the two requests |
| `page.html` | the page |
| `js/trits.js`, `js/zoscii.js`, `inc-trits.php` | the arithmetic and byte helpers, as in jsconnect, unchanged |
| `dhmessage.json`, `groups.json` | the settings; the primes |
| `data/` | offers waiting, and the messages received |

## What it is not

- **Not private at the small sizes.** Whoever can undo one exchange reads the bytes in it. A 256-bit exchange is
  undone on an ordinary computer and a 512-bit one by a university team. It ships at `groupbytes` 128, the 1024-bit
  group; `groupbytes` 256 is the 2048-bit group.
- **Not proof of who sent it, or of who received it.** Anyone can answer an offer, and someone in the middle can make
  an offer of their own.
- **Not a product.** No accounts, no limits on how much is offered or stored, and the reply carries the message back
  in the clear so the page can show it.
- A message that ends in zero bytes loses them (the last exchange is filled out with zeros).

(c) 2026 Cyborg Unicorn Pty Ltd.
