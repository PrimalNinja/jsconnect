// dhmessage.js - the sender's side of a message or secret carried by Diffie-Hellman exchanges. A proof of concept.
//
// The receiver offers one public value per piece, and says which mode it runs:
//
// letters - for each piece this side draws a private value and steps it up one at a time until the shared secret of
// that exchange starts with the piece's bytes, then answers with the public value of the private value it stopped on.
// Stepping the private value by one multiplies the shared secret by the receiver's public value, so a try costs one
// multiplication, not a whole power. Only the leading bytes of each secret are chosen here.
//
// secret - this side chooses the whole secret. Its bytes, behind a 4-byte length, are cut into pieces of
// groupbytes - 1. For each piece: a fresh private value a, the public value A = g^a, the shared value K = B^a, and the
// mask C = m^2 K mod p with m = 01 || piece. A and C are sent; the receiver opens C with its own K.
//
// ES5. Needs js/trits.js and js/zoscii.js. (c) 2026 Cyborg Unicorn Pty Ltd.

var DHMESSAGE_PRIVATE_TRITBYTES = 32;	// the private value each exchange starts from: 32 trit bytes (about 253 bits)
var DHMESSAGE_TICK_MS = 20;				// tries run this long, then the page gets to draw
var DHMESSAGE_LENGTH_BYTES = 4;			// secret mode: the secret's length, big-endian, in front of its bytes
var DHMESSAGE_EAVES_MAX = 300000;		// letters-mode eavesdrop: most steps per exchange before giving up
// the hex digits of pi (the leak reads its private values out of these; pi is public, only the starting place is
// secret). These are genuine - the first are 243f6a88..., the constant Blowfish also seeds its tables from.
var DHMESSAGE_PI_HEX =
		'243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89452821e638d01377be5466cf34e90c6cc0ac' +
		'29b7c97c50dd3f84d5b5b54709179216d5d98979fb1bd1310ba698dfb5ac2ffd72dbd01adfb7b8e1afed6a267e96ba7c9045' +
		'f12c7f9924a19947b3916cf70801f2e2858efc16636920d871574e69a458fea3f4933d7e0d95748f728eb658718bcd588215' +
		'4aee7b54a41dc25a59b59c30d5392af26013c5d1b023286085f0ca417918b8db38ef8e79dcb0603a180e6c9e0e8bb01e8a3e' +
		'd71577c1bd314b2778af2fda55605c60e65525f3aa55ab945748986263e8144055ca396a2aab10b6b4cc5c341141e8cea154' +
		'86af7c72e993b3ee1411636fbc2a2ba9c55d741831f6ce5c3e169b87931eafd6ba336c24cf5c7a325381289586773b8f4898' +
		'6b4bb9afc4bfe81b6628219361d809ccfb21a991487cac605dec8032ef845d5de98575b1dc262302eb651b8823893e81d396' +
		'acc50f6d6ff383f442392e0b4482a484200469c8f04a9e1f9b5e21c66842f6e96c9a670c9c61abd388f06a51a0d2d8542f68' +
		'960fa728ab5133a36eef0b6c137a3be4ba3bf0507efb2a98a1f1651d39af017666ca593e82430e888cee8619456f9fb47d84' +
		'a5c33b8b5ebee06f75d885c12073401a449f56c16aa64ed3aa62363f77061bfedf72429b023d37d0d724d00a1248db0fead3' +
		'49f1c09b075372c980991b7b25d479d8f6e8def7e3fe501ab6794c3b976ce0bd04c006bac1a94fb6409f60c45e5c9ec2196a' +
		'246368fb6faf3e6c53b51339b2eb3b52ec6f6dfc511f9b30952ccc814544af5ebd09bee3d004de334afd660f2807192e4bb3' +
		'c0cba85745c8740fd20b5f39b9d3fbdb5579c0bd1a60320ad6a100c6402c7279679f25fefb1fa3cc8ea5e9f8db3222f83c75' +
		'16dffd616b152f501ec8ad0552ab323db5fafd23876053317b483e00df829e5c57bbca6f8ca01a87562edf1769dbd542a8f6' +
		'287effc3ac6732c68c4f5573695b27b0bbca58c8e1ffa35db8f011a010fa3d98fd2183b84afcb56c2dd1d35b9a53e479b6f8' +
		'4565d28e49bc4bfb9790e1ddf2daa4cb7e3362fb1341cee4c6e8ef20cada36774c01d07e9efe2bf11fb495dbda4dae909198' +
		'eaad8e716b93d5a0d08ed1d0afc725e08e3c5b2f8e7594b78ff6e2fbf2122b648888b812900df01c4fad5ea0688fc31cd1cf' +
		'f191b3a8c1ad2f2f2218be0e1777ea752dfe8b021fa1e5a0cc0fb56f74e818acf3d6ce89e299b4a84fe0fd13e0b77cc43b81' +
		'd2ada8d9165fa2668095770593cc7314211a1477e6ad206577b5fa86c75442f5fb9d35cfebcdaf0c7b3e89a0d6411bd3ae1e' +
		'7e4900250e2d2071b35e226800bb57b8e0af2464369bf009b91e5563911d59dfa6aa78c14389d95a537f207d5ba202e5b9c5' +
		'832603766295cfa911c819684e734a41b3472dca7b14a94a1b5100529a532915d60f573fbc9bc6e42b60a47681e6740008ba' +
		'6fb5571be91ff296ec6b2a0dd915b6636521e7b9f9b6ff34052ec585566453b02d5da99f8fa108ba47996e85076a4b7a70e9' +
		'b5b32944db75092ec4192623ad6ea6b049a7df7d9cee60b88fedb266ecaa8c71699a17ff5664526cc2b19ee1193602a57509' +
		'4c29a0591340e4183a3e3f54989a5b429d656b8fe4d699f73fd6a1d29c07efe830f54d2d38e6f0255dc14cdd20868470eb26' +
		'6382e9c6021ecc5e09686b3f3ebaefc93c9718146b6a70a1687f358452a0e286b79c5305aa5007373e07841c7fdeae5c8e7d' +
		'44ec5716f2b8b03ada37f0500c0df01c1f040200b3ffae0cf51a3cb574b225837a58dc0921bdd19113f97ca92ff694324773' +
		'22f547013ae5e58137c2dadcc8b576349af3dda7a94461460fd0030eecc8c73ea4751e41e238cd993bea0e2f3280bba1183e' +
		'b3314e548b384f6db9086f420d03f60a04bf2cb8129024977c795679b072bcaf89afde9a771fd9930810b38bae12dccf3f2e' +
		'5512721f2e6b7124501adde69f84cd877a5847187408da17bc9f9abce94b7d8cec7aec3adb851dfa63094366c464c3d2ef1c' +
		'18473215d908dd433b3724c2ba1612a14d432a65c45150940002133ae4dd71dff89e10314e5581ac77d65f11199b043556f1' +
		'd7a3c76b3c11183b5924a509f28fe6ed97f1fbfa9ebabf2c1e153c6e86e34570eae96fb1860e5e0a5a3e2ab3771fe71c4e3d' +
		'06fa2965dcb999e71d0f803e89d65266c8252e4cc9789c10b36ac6150eba94e2ea78a5fc3c531e0a2df4f2f74ea7361d2b3d' +
		'1939260f19c279605223a708f71312b6ebadfe6eeac31f66e3bc4595a67bc883b17f37d1018cff28c332ddefbe6c5aa56558' +
		'218568ab9802eecea50fdb2f953b2aef7dad5b6e2f841521b62829076170ecdd4775619f151013cca830eb61bd960334fe1e' +
		'aa0363cfb5735c904c70a239d59e9e0bcbaade14eecc86bc60622ca79cab5cabb2f3846e648b1eaf19bdf0caa02369b9655a' +
		'bb5040685a323c2ab4b3319ee9d5c021b8f79b540b19875fa09995f7997e623d7da8f837889a97e32d7711ed935f16681281' +
		'0e358829c7e61fd696dedfa17858ba9957f584a51b2272639b83c3ff1ac24696cdb30aeb532e30548fd948e46dbc312858eb' +
		'f2ef34c6ffeafe28ed61ee7c3c735d4a14d9e864b7e342105d14203e13e045eee2b6a3aaabeadb6c4f15facb4fd0c742f442' +
		'ef6abbb5654f3b1d41cd2105d81e799e86854dc7e44b476a3d816250cf62a1f25b8d2646fc8883a0c1c7b6a37f1524c369cb' +
		'749247848a0b5692b285095bbf00ad19489d1462b17423820e0058428d2a0c55f5ea1dadf43e233f70613372f0928d937e41' +
		'd65fecf16c223bdb7cde3759cbee74604085f2a7ce77326ea607808419f8509ee8efd85561d99735a969a7aac50c06c2';

var g_arrDhmessagePi = null;			// the digits above as values 0..15, parsed once

// a 32-bit value folded from a string, the same on both sides - used to choose where in pi the leak starts
function dhmessageFold(strText_a)
{
	var arrBytes = zbytesFromString(strText_a);
	var intState = 0x811c9dc5;
	var intI = 0;

	for (intI = 0; intI < arrBytes.length; intI++)
	{
		intState = (((intState << 5) | (intState >>> 27)) ^ arrBytes[intI]) >>> 0;
	}

	return intState >>> 0;
}

// the eavesdropper: from a wire capture (dhmessageWiretap - public values and masks only) and the pre-agreed secret
// (strSeed_a), recover the bytes the same way the page's private values were drawn. Uses nothing but the wire and the
// secret - no private value and no plaintext. In secret mode it is one step per exchange; in letters mode it has to
// redo the page's own search, so it runs time-sliced and can take as long as the send did. cb_a(objResult) with
// { error, mode, hex, message }
function dhmessageEavesdrop(objCapture_a, strSeed_a, fnStatus_a, cb_a)
{
	var objResult = { error: '', mode: String(objCapture_a.mode), hex: '', message: '' };
	var arrPrime = dhmessageFromHex(objCapture_a.prime);
	var intGroupBytes = objCapture_a.groupbytes;
	var arrServer = objCapture_a.serverpublics;
	var arrPage = objCapture_a.pagepublics;
	var arrMasks = objCapture_a.masks;
	var intCount = arrServer.length;
	var arrBytes = [];
	var arrExpInv = null;
	var arrExpSqrt = null;
	var intStep = 0;

	// the bytes recovered so far, read off as the message (letters: trailing zeros dropped) or the secret (the
	// 4-byte length in front says how many bytes follow)
	function finish(strError_a)
	{
		var intLength = 0;

		objResult.error = strError_a;
		if (objResult.error === '')
		{
			if (objResult.mode !== 'secret')
			{
				while ((arrBytes.length > 0) && (arrBytes[arrBytes.length - 1] === 0)) { arrBytes.pop(); }
			}
			else if (arrBytes.length < DHMESSAGE_LENGTH_BYTES)
			{
				objResult.error = 'Too little opened to hold the length.';
			}
			else
			{
				intLength = (arrBytes[0] * 16777216) + (arrBytes[1] * 65536) + (arrBytes[2] * 256) + arrBytes[3];
				if (intLength > (arrBytes.length - DHMESSAGE_LENGTH_BYTES))
				{
					objResult.error = 'The length opened is longer than what was captured.';
				}
				else
				{
					arrBytes = arrBytes.slice(DHMESSAGE_LENGTH_BYTES, DHMESSAGE_LENGTH_BYTES + intLength);
				}
			}
		}
		if (objResult.error === '')
		{
			objResult.hex = zbytesToHex(arrBytes);
			objResult.message = zbytesToString(arrBytes);
		}
		cb_a(objResult);
	}

	// one secret-mode exchange: regenerate A's private, K = B^a, m^2 = mask * K^-1, m = the square root that starts 01
	function secretStep()
	{
		var arrPrivate = tritRandom(DHMESSAGE_PRIVATE_TRITBYTES, dhmessagePiSource(strSeed_a, arrServer[intStep]));
		var arrShared = tritModExp(dhmessageFromHex(arrServer[intStep]), arrPrivate, arrPrime);
		var arrSquare = tritMulMod(dhmessageFromHex(arrMasks[intStep]), tritModExp(arrShared, arrExpInv, arrPrime), arrPrime);
		var arrRoot = tritModExp(arrSquare, arrExpSqrt, arrPrime);
		var arrOctets = null;
		var strRoot = '';
		var intI = 0;

		if (tritCmp(tritMulMod(arrRoot, arrRoot, arrPrime), arrSquare) !== 0)
		{
			finish('Exchange ' + (intStep + 1) + ' does not open with this secret.');
		}
		else
		{
			strRoot = dhmessageToHexBytes(arrRoot, intGroupBytes);
			if (strRoot.substring(0, 2) !== '01') { strRoot = dhmessageToHexBytes(tritSub(arrPrime, arrRoot), intGroupBytes); }
			if (strRoot.substring(0, 2) !== '01')
			{
				finish('Exchange ' + (intStep + 1) + ' does not open with this secret.');
			}
			else
			{
				arrOctets = zbytesFromHex(strRoot.substring(2));
				for (intI = 0; intI < arrOctets.length; intI++) { arrBytes.push(arrOctets[intI]); }
				intStep++;
				window.setTimeout(next, 0);
			}
		}
	}

	// one letters-mode exchange, time-sliced: regenerate A's starting private, then step it up (as A's own search did)
	// until A's public value on the wire is reached, and read the leading bytes of the shared secret there
	function lettersStep()
	{
		var arrPrivate = tritRandom(DHMESSAGE_PRIVATE_TRITBYTES, dhmessagePiSource(strSeed_a, arrServer[intStep]));
		var arrTheirs = dhmessageFromHex(arrServer[intStep]);
		var arrTarget = dhmessageFromHex(arrPage[intStep]);
		var arrPublic = tritModExp([2], arrPrivate, arrPrime);
		var arrShared = tritModExp(arrTheirs, arrPrivate, arrPrime);
		var intTries = 0;
		var arrOctets = null;
		var intShift = 0;
		var intI = 0;

		function slice()
		{
			var intTickStart = Date.now();
			var blnFound = (tritCmp(arrPublic, arrTarget) === 0);

			while (!blnFound && (intTries < DHMESSAGE_EAVES_MAX) && ((Date.now() - intTickStart) < DHMESSAGE_TICK_MS))
			{
				arrPublic = tritMulMod(arrPublic, [2], arrPrime);
				arrShared = tritMulMod(arrShared, arrTheirs, arrPrime);
				intTries++;
				blnFound = (tritCmp(arrPublic, arrTarget) === 0);
			}
			if (blnFound)
			{
				arrOctets = tritToOctets(arrShared);
				intShift = intGroupBytes - arrOctets.length;
				for (intI = 0; intI < objCapture_a.letters; intI++)
				{
					arrBytes.push(((intI - intShift) >= 0) ? arrOctets[intI - intShift] : 0);
				}
				intStep++;
				window.setTimeout(next, 0);
			}
			else if (intTries >= DHMESSAGE_EAVES_MAX)
			{
				finish('Exchange ' + (intStep + 1) + ' could not be followed with this secret (gave up after ' + DHMESSAGE_EAVES_MAX + ' steps).');
			}
			else
			{
				fnStatus_a('Eavesdropper following exchange ' + (intStep + 1) + ' of ' + intCount + ' (' + intTries + ' steps)...');
				window.setTimeout(slice, 0);
			}
		}

		slice();
	}

	function next()
	{
		if (intStep >= intCount)
		{
			finish('');
		}
		else if (objResult.mode === 'secret')
		{
			fnStatus_a('Eavesdropper opening exchange ' + (intStep + 1) + ' of ' + intCount + '...');
			window.setTimeout(secretStep, 0);
		}
		else
		{
			lettersStep();
		}
	}

	if (strSeed_a.length === 0)
	{
		window.setTimeout(function() { finish('No pre-agreed secret: the wire alone gives the eavesdropper nothing.'); }, 0);
	}
	else
	{
		if (objResult.mode === 'secret')
		{
			arrExpInv = tritSub(arrPrime, tritFromInt(2));
			arrExpSqrt = tritDivSmall(tritAdd(arrPrime, [1]), 4);
		}
		next();
	}
}

// the trits of a hex string
function dhmessageFromHex(strHex_a)
{
	var strHex = (strHex_a.length % 2 === 1) ? '0' + strHex_a : strHex_a;

	return tritFromOctets(zbytesFromHex(strHex));
}

// true when the secret, written as intGroupBytes_a bytes, starts with the target bytes
function dhmessageMatches(arrSecret_a, arrTarget_a, intGroupBytes_a)
{
	var blnResult = true;
	var arrBytes = tritToOctets(arrSecret_a);
	var intShift = intGroupBytes_a - arrBytes.length;
	var intByte = 0;
	var intI = 0;

	for (intI = 0; (intI < arrTarget_a.length) && blnResult; intI++)
	{
		intByte = ((intI - intShift) >= 0) ? arrBytes[intI - intShift] : 0;
		if (intByte !== arrTarget_a[intI]) { blnResult = false; }
	}

	return blnResult;
}

// letters mode: the message's bytes in pieces of intLetters_a, the last filled out with zero bytes
function dhmessagePieces(arrBytes_a, intLetters_a)
{
	var arrResult = [];
	var arrBytes = arrBytes_a;
	var arrPiece = null;
	var intI = 0;
	var intJ = 0;

	for (intI = 0; intI < arrBytes.length; intI += intLetters_a)
	{
		arrPiece = [];
		for (intJ = 0; intJ < intLetters_a; intJ++)
		{
			arrPiece.push(((intI + intJ) < arrBytes.length) ? arrBytes[intI + intJ] : 0);
		}
		arrResult.push(arrPiece);
	}

	return arrResult;
}

// the digits of pi as an array of values 0..15, parsed once from DHMESSAGE_PI_HEX
function dhmessagePiDigits()
{
	var intI = 0;

	if (g_arrDhmessagePi === null)
	{
		g_arrDhmessagePi = [];
		for (intI = 0; intI < DHMESSAGE_PI_HEX.length; intI++)
		{
			g_arrDhmessagePi.push(parseInt(DHMESSAGE_PI_HEX.charAt(intI), 16));
		}
	}

	return g_arrDhmessagePi;
}

// a byte source for one exchange: digits of pi read from a starting place the pre-agreed secret (strSeed_a) and a
// per-session nonce (strNonce_a, the server's public value for this exchange - it is on the wire) decide together.
// DEMO ONLY and deliberately predictable: the same secret and the same wire reproduce the same private values, which
// is the whole leak. The nonce is different every session, so the starting place moves and the private values never
// repeat. When strSeed_a is empty the browser's real generator is used instead and nothing is leaked.
function dhmessagePiSource(strSeed_a, strNonce_a)
{
	var arrPi = null;
	var intCursor = 0;

	if (strSeed_a.length === 0)
	{
		return zrngBytes;
	}
	arrPi = dhmessagePiDigits();
	intCursor = dhmessageFold(strSeed_a + '|' + strNonce_a) % arrPi.length;

	return function(intCount_a)
	{
		var arrResult = [];
		var intHi = 0;
		var intLo = 0;
		var intI = 0;

		for (intI = 0; intI < intCount_a; intI++)
		{
			intHi = arrPi[intCursor % arrPi.length];
			intCursor++;
			intLo = arrPi[intCursor % arrPi.length];
			intCursor++;
			arrResult.push((intHi * 16) + intLo);
		}

		return arrResult;
	};
}

// a POST of JSON to index.php in the page's folder (the page may be opened as index.php, as the folder, or as
// page.html): cb_a(objResponse) - { result, error, content }
function dhmessagePost(strCommand_a, arrParameters_a, cb_a)
{
	var objRequest = new XMLHttpRequest();

	objRequest.open('POST', window.location.pathname.replace(/[^\/]*$/, '') + 'index.php', true);
	objRequest.setRequestHeader('Content-Type', 'application/json');
	objRequest.onreadystatechange = function()
	{
		var objResponse = null;

		if (objRequest.readyState === 4)
		{
			try { objResponse = JSON.parse(objRequest.responseText); } catch (objError) { objResponse = null; }
			if ((objRequest.status !== 200) || (objResponse === null))
			{
				// what came back instead, without its tags, so a PHP error or a time-out shows on the page
				objResponse = { result: 1, error: 'The server did not answer (' + objRequest.status + ')' + ((objRequest.responseText.length > 0) ? (': ' + objRequest.responseText.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').substring(0, 400)) : ', and sent nothing back') + '.', content: {} };
			}
			cb_a(objResponse);
		}
	};
	objRequest.send(JSON.stringify({ metadata: [], command: strCommand_a, parameters: arrParameters_a }));
}

// secret mode, one exchange: a fresh private value, its public value, and the piece masked under the shared value.
// cb_a({ publicHex, maskHex }), after a pause so the page can draw
function dhmessageSeal(arrTheirs_a, arrPrime_a, arrPiece_a, fnBytes_a, cb_a)
{
	var arrPrivate = tritRandom(DHMESSAGE_PRIVATE_TRITBYTES, fnBytes_a);
	var arrShared = tritModExp(arrTheirs_a, arrPrivate, arrPrime_a);
	var arrM = tritFromOctets([1].concat(arrPiece_a));
	var arrMask = tritMulMod(tritMulMod(arrM, arrM, arrPrime_a), arrShared, arrPrime_a);
	var objSealed = { publicHex: zbytesToHex(tritToOctets(tritModExp([2], arrPrivate, arrPrime_a))), maskHex: zbytesToHex(tritToOctets(arrMask)) };

	window.setTimeout(function()
	{
		cb_a(objSealed);
	}, 0);
}

// secret mode: the length (4 bytes, big-endian) and the secret's bytes, in pieces of intGroupBytes_a - 1, the last
// filled out with zero bytes. Each piece is a plain array of byte values
function dhmessageSecretPieces(arrBytes_a, intGroupBytes_a)
{
	var arrResult = [];
	var intSize = Math.max(intGroupBytes_a - 1, 1);
	var intLength = arrBytes_a.length;
	var arrAll = [(intLength >>> 24) & 255, (intLength >>> 16) & 255, (intLength >>> 8) & 255, intLength & 255];
	var arrPiece = null;
	var intI = 0;
	var intJ = 0;

	for (intI = 0; intI < intLength; intI++)
	{
		arrAll.push(arrBytes_a[intI]);
	}
	for (intI = 0; intI < arrAll.length; intI += intSize)
	{
		arrPiece = [];
		for (intJ = 0; intJ < intSize; intJ++)
		{
			arrPiece.push(((intI + intJ) < arrAll.length) ? arrAll[intI + intJ] : 0);
		}
		arrResult.push(arrPiece);
	}

	return arrResult;
}

// sends a message or a secret (arrBytes_a) with the settings objSettings_a { mode, groupbytes, letters }: they count the
// pieces and go with the offer request. When the server's offer is in other settings (it refused one) this starts
// again with the server's. strSeed_a, when not empty, is a pre-agreed secret the private values are drawn from instead
// of the browser's generator - the deliberate leak an eavesdropper who holds it can follow (dhmessageEavesdrop).
// fnStatus_a(strText) as it goes; cb_a(objResult) with
// { error, mode, message (the text the receiver read, '' when not UTF-8), received (hex of the bytes the receiver
// read), sentHex (hex of the bytes given here), sent (this side's public values), masks (secret mode),
// offered (the receiver's public values), session (for a wiretap), tries, groupbytes, letters, ms }
function dhmessageSend(arrBytes_a, objSettings_a, strSeed_a, fnStatus_a, cb_a)
{
	var objResult = { error: '', mode: objSettings_a.mode, message: '', received: '', sentHex: zbytesToHex(arrBytes_a), sent: [], masks: [], offered: [], session: '', tries: 0, groupbytes: objSettings_a.groupbytes, letters: objSettings_a.letters, ms: 0 };
	var arrPieces = (objSettings_a.mode === 'secret') ? dhmessageSecretPieces(arrBytes_a, objSettings_a.groupbytes) : dhmessagePieces(arrBytes_a, objSettings_a.letters);
	var arrPrime = null;
	var intStart = Date.now();
	var intStep = 0;

	function finish(strError_a)
	{
		objResult.error = strError_a;
		objResult.ms = Date.now() - intStart;
		cb_a(objResult);
	}

	function deliver(objOffer_a)
	{
		var arrParameters = [{ name: 'session', value: objOffer_a.session }, { name: 'publics', value: objResult.sent }];

		if (objResult.mode === 'secret')
		{
			arrParameters.push({ name: 'masks', value: objResult.masks });
		}
		fnStatus_a('Sending ' + objResult.sent.length + ' public values' + ((objResult.mode === 'secret') ? ' and masks' : '') + '...');
		dhmessagePost('deliver', arrParameters, function(objResponse_a)
		{
			if (objResponse_a.result === 0)
			{
				objResult.message = String(objResponse_a.content.message);
				objResult.received = String(objResponse_a.content.secret);
				objResult.session = String(objOffer_a.session);
				finish('');
			}
			else
			{
				finish(objResponse_a.error);
			}
		});
	}

	function next(objOffer_a)
	{
		if (intStep >= arrPieces.length)
		{
			deliver(objOffer_a);
		}
		else if (objResult.mode === 'secret')
		{
			fnStatus_a('Exchange ' + (intStep + 1) + ' of ' + arrPieces.length + '...');
			dhmessageSeal(dhmessageFromHex(objOffer_a.publics[intStep]), arrPrime, arrPieces[intStep], dhmessagePiSource(strSeed_a, objOffer_a.publics[intStep]), function(objSealed_a)
			{
				objResult.sent.push(objSealed_a.publicHex);
				objResult.masks.push(objSealed_a.maskHex);
				intStep++;
				next(objOffer_a);
			});
		}
		else
		{
			fnStatus_a('Exchange ' + (intStep + 1) + ' of ' + arrPieces.length + '...');
			dhmessageSolve(dhmessageFromHex(objOffer_a.publics[intStep]), arrPrime, arrPieces[intStep], objOffer_a.groupbytes, dhmessagePiSource(strSeed_a, objOffer_a.publics[intStep]), function(objSolved_a)
			{
				objResult.sent.push(objSolved_a.publicHex);
				objResult.tries += objSolved_a.tries;
				intStep++;
				next(objOffer_a);
			});
		}
	}

	function offered(objResponse_a)
	{
		var objContent = objResponse_a.content;
		var strMode = (objResponse_a.result === 0) ? String(objContent.mode || 'letters') : '';
		var blnOther = false;

		if (objResponse_a.result === 0)
		{
			blnOther = (strMode !== objSettings_a.mode) || ((strMode === 'secret') && (objContent.groupbytes !== objSettings_a.groupbytes)) || ((strMode === 'letters') && (objContent.letters !== objSettings_a.letters));
		}
		if (objResponse_a.result !== 0)
		{
			finish(objResponse_a.error);
		}
		else if (blnOther)
		{
			// the server's settings are the ones that count: start again with them
			dhmessageSend(arrBytes_a, { mode: strMode, groupbytes: objContent.groupbytes, letters: objContent.letters }, strSeed_a, fnStatus_a, cb_a);
		}
		else
		{
			objResult.offered = objContent.publics;
			objResult.groupbytes = objContent.groupbytes;
			arrPrime = dhmessageFromHex(objContent.prime);
			next(objContent);
		}
	}

	if ((objSettings_a.mode !== 'secret') && (arrPieces.length === 0))
	{
		finish('There is nothing to send.');
	}
	else
	{
		fnStatus_a('Asking for ' + arrPieces.length + ' public values...');
		dhmessagePost('offer', [{ name: 'count', value: arrPieces.length }, { name: 'mode', value: objSettings_a.mode }, { name: 'groupbytes', value: objSettings_a.groupbytes }, { name: 'letters', value: objSettings_a.letters }], offered);
	}
}

// the server's default settings and the group sizes it has: cb_a(objResult) with { error, mode, groupbytes, letters,
// sizes }
function dhmessageSettings(cb_a)
{
	dhmessagePost('settings', [], function(objResponse_a)
	{
		var objResult = { error: '', mode: 'letters', groupbytes: 0, letters: 1, sizes: [] };

		if (objResponse_a.result === 0)
		{
			objResult.mode = String(objResponse_a.content.mode);
			objResult.groupbytes = objResponse_a.content.groupbytes;
			objResult.letters = objResponse_a.content.letters;
			objResult.sizes = objResponse_a.content.sizes;
		}
		else
		{
			objResult.error = objResponse_a.error;
		}
		cb_a(objResult);
	});
}

// one exchange: the private value whose shared secret with arrTheirs_a starts with arrTarget_a.
// cb_a({ publicHex, tries })
function dhmessageSolve(arrTheirs_a, arrPrime_a, arrTarget_a, intGroupBytes_a, fnBytes_a, cb_a)
{
	var arrPrivate = tritRandom(DHMESSAGE_PRIVATE_TRITBYTES, fnBytes_a);
	var arrSecret = tritModExp(arrTheirs_a, arrPrivate, arrPrime_a);
	var intTries = 0;

	function step()
	{
		var intTickStart = Date.now();
		var blnFound = dhmessageMatches(arrSecret, arrTarget_a, intGroupBytes_a);

		while (!blnFound && ((Date.now() - intTickStart) < DHMESSAGE_TICK_MS))
		{
			// private + 1: the shared secret times their public value
			arrSecret = tritMulMod(arrSecret, arrTheirs_a, arrPrime_a);
			intTries++;
			blnFound = dhmessageMatches(arrSecret, arrTarget_a, intGroupBytes_a);
		}
		if (blnFound)
		{
			cb_a({ publicHex: zbytesToHex(tritToOctets(tritModExp([2], tritAdd(arrPrivate, tritFromInt(intTries)), arrPrime_a))), tries: intTries + 1 });
		}
		else
		{
			window.setTimeout(step, 0);
		}
	}

	step();
}

// trit bytes as a hex string of exactly intBytes_a bytes (left-padded with zeros)
function dhmessageToHexBytes(arrX_a, intBytes_a)
{
	var strHex = zbytesToHex(tritToOctets(arrX_a));

	while (strHex.length < (intBytes_a * 2))
	{
		strHex = '0' + strHex;
	}

	return strHex;
}

// fetches the wire capture the server kept for a delivered session: cb_a(objResult) with { error, capture }
function dhmessageWiretap(strSession_a, cb_a)
{
	dhmessagePost('wiretap', [{ name: 'session', value: strSession_a }], function(objResponse_a)
	{
		cb_a((objResponse_a.result === 0) ? { error: '', capture: objResponse_a.content } : { error: objResponse_a.error, capture: null });
	});
}

