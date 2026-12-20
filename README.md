# jsconnect

A sealed connection between a web page and its own server, end to end, that does not depend on what carries it.

The page and the server exchange keys when the page opens. From then on every request the page sends and every reply
it gets is sealed under a ROM that only the two of them hold. It works the same over http and https, and through
whatever sits in between: a proxy, a CDN, a hosting company's TLS termination.

It is three browser scripts and three PHP includes. No library, no extension you must have, no build step. This is the
part of CyborgShell that does the job, on its own, under the MIT licence.

## What is supported

**Supported**

| | |
|---|---|
| Size of the group | exactly these six: 256, 512, 1024, 2048, 3072 or 4096 bits (`groupbytes` 32, 64, 128, 256, 384, 512) |
| Number of exchanges | any whole number from 1 to 256 |
| Server | PHP 5.4 or later; with gmp, with bcmath, or with neither |
| Page | a browser with ES5; no other library |
| Carrier | http or https; one POST of JSON to one address |
| What is sealed | every POST after the exchange: the request and its reply |
| Sessions | one per page load, any number of pages at once |

**Not supported**

- **Any other size of group.** A `groupbytes` that is not one of the six is ignored and 256 is used. A prime of your
  own means adding it to both lists in the code.
- **More than 256 exchanges.** A larger number is cut to 256.
- **A different group for each exchange.** All of a page load's exchanges are in the one group.
- **Exchanges sent separately.** They all go in one request to one address. Sending each by its own route (another
  server, a queue) is not built.
- **Settings that differ between the page and the server.** The exchange fails and the page says so.
- **Proving who the server is.** See "What it does not do".
- **Sealing a GET.** A picture or a download fetched by address goes plain.
- **Keeping a session over a reload, or sharing one between tabs.** Every load of a page exchanges again.
- **A server that is not PHP, or a caller that is not a browser page.** There is no other port in this project.

**What has been run**

In a browser against PHP with gmp, page open to a sealed request answered: 64 exchanges of 32 bytes, 8 of 128, 4 of
256, 2 of 512. The 64-byte and 384-byte groups and other numbers of exchanges go through the same code but have not
been run. Nor has any size but 256 been run on a server without gmp.

## What it does

1. **The exchange.** The page runs a number of Diffie-Hellman exchanges with the server. How many, and in a group of
   what size, are two settings (see Settings). The shared secrets, interleaved byte by byte, are a micro ROM that both
   ends now hold. **Or the pre-shared key** replaces the exchange: a key both ends already hold is the micro ROM (see
   The pre-shared key).
2. **The session ROM.** The server makes a 128 KB session ROM from the system's random bytes (skewed by any files you
   put in the material folder) and sends it to the page under the micro ROM.
3. **Every request after that** is the command `s` carrying the real request under the session ROM (rolling hash,
   then microBRICS2, then BRICS2 - the ZOSCII encodings). The reply comes back the same way.

What an observer on the path sees is the public values of the exchange and lists of addresses into a ROM they do not
have. The same request never looks the same twice.

Each request carries a sequence number, so a captured request cannot be replayed and a reply cannot be swapped for
another. Bytes changed on the way fail the rolling hash and the request is dropped.

The session lives in the page's memory only. Nothing is written to the browser's storage, so every load of the page
exchanges again.

## What it does not do

It does not prove to the page who the server is. Someone who can sit in the middle of the exchange can run one with
each end and read everything, and someone who can rewrite your scripts on their way to the browser owns the page.
That is true of any Diffie-Hellman exchange without a key agreed some other way. Https still answers "is this the
real server"; jsconnect answers "can anyone between us read this". Use both if you can. `docs/JSCONNECT.md` sets the
threats out plainly.

## The files

| File | Side | What it does |
|---|---|---|
| `js/trits.js` | page | the big-number arithmetic for the exchange |
| `js/zoscii.js` | page | the ZOSCII encodings (BRICS, microBRICS and the rest), ROMs, the rolling hash |
| `js/jsconnect.js` | page | the exchange, sealing a request, opening a reply |
| `inc-trits.php` | server | the same arithmetic: gmp when PHP has it, else bcmath, else plain PHP |
| `inc-zoscii.php` | server | the same encodings |
| `inc-jsconnect.php` | server | the exchange, the sessions, opening a request, sealing the reply |
| `system/jsconnect.json` | server | the settings |
| `system/jsconnect/presharedkey.json` | server | the pre-shared key, when you use one (`docs/presharedkey.json.example`) |
| `system/jsconnect/material/` | server | optional files whose bytes skew each session ROM |
| `system/jsconnect/sessions/` | server | one small file per page load; the old ones are deleted for you |
| `docs/JSCONNECT.md` | | the specification, as written inside CyborgShell |
| `example/` | | a working host and page, about 250 lines in all |

The six code files are the ones CyborgShell and Cyborg Forums run, unchanged.

## Try it

You need PHP 5.4 or later and a browser. From this folder:

```
php -S 127.0.0.1:8000
```

Open `http://127.0.0.1:8000/example/index.php`. The page shows its settings, says "Securing the connection..." for a
few seconds, then "Connected". Type something and press **Send sealed**: the page shows what crossed the wire and then what the server
said.

## Using it in your own product

### On the server

`inc-jsconnect.php` expects four things of the program that includes it. `example/index.php` has all four in about
twenty lines.

1. **The switches**, as text:
   ```php
   define("JSCONNECT", "TRUE");           // on
   define("JSCONNECTREQUIRED", "TRUE");   // TRUE = refuse any POST that is not sealed
   define("JSCONNECTDH", "TRUE");         // the page may connect by Diffie-Hellman (absent = TRUE)
   define("JSCONNECTPSK", "FALSE");       // the page may use the pre-shared key instead (absent = FALSE)
   ```
2. **Two result codes**: `define("RESULT_GOOD", 0);` and `define("RESULT_BAD", 1);`
3. **Where its folder is**: `$g_strServerSystemDir`, the folder that holds `jsconnect.json` and `jsconnect/sessions/`,
   with the slash on the end.
4. **A function that makes a response**:
   `getResponseJSON($strMessage_a, $strError_a, $arrActions_a, $strContent_a, $arrMetadata_a)` returning JSON with
   `result`, `message`, `results` (the content first) and `metadata` (a list of `name` / `value`, with `error` in it).
   The fifth argument is optional.

Then, where your program answers a POST, three cases:

```php
require_once('inc-jsconnect.php');

if ($strCommand == 'jsconnect')
{
	// 1. the exchange: always plain
	echo jsconnectHandshake($strContent);
}
else if ($strCommand == 's')
{
	// 2. a sealed request: the ordinary request it carries comes back, or null if it could not be opened
	$arrRequest = jsconnectUnseal($arrParameters);
	if ($arrRequest !== null)
	{
		echo yourOwnCommand($arrRequest);      // whatever is echoed from here is sealed when the script ends
	}
}
else if (jsconnectRequired())
{
	// 3. a plain request where sealing is required: refused, and the page told to exchange again
	echo getResponseJSON('', jsconnectErrorText(), array(), '', array(array('name' => 'jsconnect', 'value' => 'reset')));
}
```

`$arrParameters` is the request's parameters as `name => value` (`session` and `content` are the two it reads). Your
own commands do not change: they read an ordinary request and echo an ordinary response.

A request is JSON: `{ "metadata": [], "command": "...", "parameters": [{ "name": "...", "value": "..." }] }`.

### On the page

```html
<script src="js/trits.js"></script>
<script src="js/zoscii.js"></script>
<script src="js/jsconnect.js"></script>
```

```js
jsconnectStart(function(strStatus_a) { /* progress text for the person waiting */ }, function(blnOk_a, strError_a)
{
	var objSealed = jsconnectSeal({ metadata: [], command: 'echo', parameters: [{ name: 'text', value: 'hello' }] });

	jsconnectPost(objSealed, function(blnOk_b, strText_a)
	{
		var strResponse = jsconnectUnseal(strText_a);   // your ordinary response text, or null
	});
});
```

- `jsconnectStart(fnStatus, cb)` - the session this page already made, or a new exchange. Call it before every
  request: once there is a session it answers at once.
- `jsconnectSeal(objRequest)` - the sealed request to send in place of yours.
- `jsconnectUnseal(strResponseText)` - your response text, or `null`. On `null` the session has been dropped: call
  `jsconnectStart` and send the request again.
- `jsconnectActive()` - true once there is a session. `jsconnectReset()` - forget it.
- `jsconnectPost(objRequest, cb)` - a POST of JSON to the page's own address. Use your own transport if you have one.

The page posts to its own address (`window.location.pathname`). If your web service is somewhere else, send
`jsconnectSeal(...)` there yourself and hand the reply's text to `jsconnectUnseal`.

The page has to make the same number of exchanges in the same group as the server. It reads both from
`g_objCyborgShellConfig.jsconnect` (`exchanges`, `groupbytes`, and `dh` / `psk` - which methods the server offers),
which must be set before the three scripts load.
Have the server write it from its own settings so the two ends cannot differ. The example does:

```html
<script src="index.php?config=1"></script>
```

which answers `var g_objCyborgShellConfig = {"jsconnect":{"enabled":true,"exchanges":64,"groupbytes":32,"dh":true,"psk":false}};`
from `jsconnectConfig()`. Without it the page uses 4 exchanges of 256 bytes, Diffie-Hellman only.

## The pre-shared key

A key handed over in person beats one exchanged over the wire. With `JSCONNECTPSK` on, a key both ends already hold
replaces the Diffie-Hellman: it is the micro ROM the session ROM comes sealed under. Nothing else differs, and the key
never crosses the wire.

The key is the hand-typed microZOSCII key of the CyborgUnicorn nuget (`MicroZOSCII.FromBase62` / `ToBase62`): three
strings of 54 base-62 characters (`0-9A-Za-z`). Each string is one number, written as 80 hex nibbles (the value mod
16^80); the three in order are the 240-nibble micro ROM. Any 54 base-62 characters make a valid string, so a key can be
made with the nuget or typed at random. The server's is `system/jsconnect/presharedkey.json`, and the user can browse
to the same file:

```json
{ "keys": ["<54 base-62>", "<54 base-62>", "<54 base-62>"] }
```

When the server offers both methods, `jsconnectStart` first asks the user, explicitly: *Diffie-Hellman key exchange*
or *Pre-shared key*. On an ordinary page that is a card of its own over the page, with its style embedded in
`js/jsconnect.js` (no style sheet of yours needed); on a page with a terminal whose output is `#ge-clioutput` (as
CyborgShell's is) it is lines right under that output, styled by your sheet (the `gs-jsconnectline` classes). Nothing is
chosen for the user; Connect is dimmed until one is, and the three key boxes and the key file (browsed to or dropped)
are dimmed until *Pre-shared key* is. The page then asks `{"method": "psk"}` and opens the session ROM the server seals
under its key. A key other than the server's does not open it, and the choice comes back saying so. The choice and the
key stay in the page's memory, so a session the server drops is made again without asking. A server offering
Diffie-Hellman only asks nothing.

To try it with the example: set `JSCONNECTPSK` to `"TRUE"` in `example/index.php`, put three 54-character base-62
strings in `system/jsconnect/presharedkey.json` as above, and open the page. `jsconnectConnection()` on the server
says how the request now being served arrived: `dh`, `psk` or `plain`.

## Settings

`system/jsconnect.json` is the one place the exchange is configured. As shipped:

```json
{
	"material": "system/jsconnect/material",
	"exchanges": 64,
	"groupbytes": 32,
	"ttl": 86400
}
```

- `material` - a folder whose files' bytes skew each session ROM. Any files: MP3s, pictures. Empty is fine.
- `exchanges` - Diffie-Hellman exchanges per page load, 1 to 256. Without the setting: 4.
- `groupbytes` - the size of the group each exchange is in, in bytes: 32, 64, 128, 256, 384 or 512. Without the
  setting, or with a size that is not in the list: 256.
- `ttl` - seconds a session is served for. Its file is deleted after that.

The micro ROM is `exchanges` x `groupbytes` bytes.

### The groups

| `groupbytes` | Bits | The prime | One power on the page |
|---|---|---|---|
| 32 | 256 | 2^256 - 2^192 - 1 + 2^64 x ([2^126 pi] + 3220) | about 0.01 s |
| 64 | 512 | 2^512 - 2^448 - 1 + 2^64 x ([2^382 pi] + 131) | about 0.03 s |
| 128 | 1024 | the second Oakley group of RFC 2409 | about 0.13 s |
| 256 | 2048 | group 14 of RFC 3526 | about 0.5 s |
| 384 | 3072 | group 15 of RFC 3526 | about 1.1 s |
| 512 | 4096 | group 16 of RFC 3526 | about 2 s |

All six are safe primes of the one form (the RFC's own), with 2 as the generator. The two smallest are not in any
RFC: they are that form at that size, with the smallest constant that gives a safe prime. The lists are
`JSCONNECT_GROUP_PRIMES` in `js/jsconnect.js` and `jsconnectGroupPrimes()` in `inc-jsconnect.php`; a size added to one
is added to the other.

Measured here in a browser, from opening the page to "Connected":

| `exchanges` | `groupbytes` | Micro ROM | Time |
|---|---|---|---|
| 64 | 32 | 2048 bytes | 2.9 s |
| 8 | 128 | 1024 bytes | 2.5 s |
| 4 | 256 | 1024 bytes | 4.7 s |
| 2 | 512 | 1024 bytes | 7.4 s |

### What the size of the group decides

An exchange is as hard to undo as its group is large, and each exchange is undone on its own. More exchanges make a
larger micro ROM; they do not make any one exchange harder, and most of the work of undoing exchanges in a group is
done once for that group's prime and then serves every exchange made in it.

| Bits | Where it stands |
|---|---|
| 256 | undone on one ordinary computer |
| 512 | undone by university teams (2015: about a week of preparation for a prime, then about a minute an exchange) |
| 1024 | no public result; the preparation for one prime is judged to be within a state's means |
| 2048 and above | no known way |

Many small exchanges earn their place where they do not all travel together: sent by different routes (different
servers, queues under names drawn at random), no one observer holds them all, and the micro ROM needs every one. In
this project all of a page load's exchanges travel in one request, so someone who records that request has them
all. Read the settings as shipped (64 exchanges of 256 bits) that way: they show the two are settable and are there
to measure with; on one route they do not keep out someone who records the exchange and works on it. For that,
`groupbytes` is 256 or more.

## Bounds

The sizes that are fixed in the code, the same on both sides:

| What | Value | Where |
|---|---|---|
| The group | 256, 512, 1024, 2048, 3072 or 4096 bits, generator 2 | `groupbytes` in `system/jsconnect.json` |
| A shared secret | the group's size in bytes | `groupbytes` |
| A private exponent | 32 trit bytes on the page (about 253 bits); 32 random bytes on the server (256 bits) | `JSCONNECT_PRIVATE_TRITBYTES`, `JSCONNECT_PRIVATE_BYTES` |
| Exchanges per page load | 1 to 256 | `exchanges` in `system/jsconnect.json` |
| The micro ROM | `exchanges` x `groupbytes` bytes | made from the shared secrets |
| The session ROM | 131,072 bytes (128 KB) | `JSCONNECT_ROM_BYTES` |
| Sequence numbers remembered against replay | the last 64 | `JSCONNECT_SEQ_WINDOW` |
| A session's life | 86,400 seconds, never less than 60 | `ttl` in `system/jsconnect.json` |

The arithmetic itself has no bound you can reach. A number is an array of trit bytes, each holding five trits (0 to
242), so a 2048-bit number is 259 of them.

- **In every power of the exchange** (`tritMontMul`) the carry is taken at each trit byte. The largest value the loop
  ever holds is 242 + 242 + 243 = 727, below 3 x 243, whatever the length of the number. Nothing accumulates.
- **In the plain multiply** (`tritMul`, used once per modulus in setup) a column is summed before it is carried: at
  most about 483 for each trit byte of the shorter number. That is about 125,000 for 2048 bits and 500,000 for 8192
  bits. A 32-bit integer would hold it up to about 4.4 million trit bytes (some 35 million bits); JavaScript's numbers
  are exact well past that.
- **Division** (`tritDivMod`) works two trit bytes at a time: its largest intermediate is about 243 x 243.
- **On the server** gmp and bcmath are arbitrary size; the plain PHP fallback carries at each trit byte like the page.

So a larger group never overflows. It only costs time: one power is about half a second on the page at 2048 bits, and
the time goes up with roughly the square of the size.

The one thing the arithmetic asks of a modulus is that 3 does not divide it, which is true of every prime group.

## Before you put it on a real site

- **Keep `system/` where a browser cannot fetch it.** A session file is that session's ROM. The example serves this
  whole folder so that it runs with one command; a real site puts `system/` outside the web root, or denies it.
- **Make `system/jsconnect/sessions/` writable** by PHP.
- **Install php-gmp or php-bcmath.** Without either the same arithmetic runs in plain PHP and the exchange takes
  about 25 seconds instead of a few.
- **Choose the group for the site, not for the demonstration.** See "What the size of the group decides".
- **Tell the person what is happening.** The exchange takes seconds in the browser on every page load; the status
  function is there for that.
- **A GET cannot be sealed.** A picture or a download fetched by address goes plain. Send what must be private in a
  sealed request.
- Sealed data is about 2.1 times the size of the plain data, plus base64.

## Requirements

- Server: PHP 5.4 or later. gmp or bcmath recommended.
- Page: any browser with ES5. No jQuery, no other library.

## Licence

MIT. See `LICENSE`. (c) 2026 Cyborg Unicorn Pty Ltd.