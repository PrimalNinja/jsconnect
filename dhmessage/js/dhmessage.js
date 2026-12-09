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

// a POST of JSON to the page's own address: cb_a(objResponse) - { result, error, content }
function dhmessagePost(strCommand_a, arrParameters_a, cb_a)
{
	var objRequest = new XMLHttpRequest();

	objRequest.open('POST', window.location.pathname, true);
	objRequest.setRequestHeader('Content-Type', 'application/json');
	objRequest.onreadystatechange = function()
	{
		var objResponse = null;

		if (objRequest.readyState === 4)
		{
			try { objResponse = JSON.parse(objRequest.responseText); } catch (objError) { objResponse = null; }
			if ((objRequest.status !== 200) || (objResponse === null))
			{
				objResponse = { result: 1, error: 'The server did not answer (' + objRequest.status + ').', content: {} };
			}
			cb_a(objResponse);
		}
	};
	objRequest.send(JSON.stringify({ metadata: [], command: strCommand_a, parameters: arrParameters_a }));
}

// secret mode, one exchange: a fresh private value, its public value, and the piece masked under the shared value.
// cb_a({ publicHex, maskHex }), after a pause so the page can draw
function dhmessageSeal(arrTheirs_a, arrPrime_a, arrPiece_a, cb_a)
{
	var arrPrivate = tritRandom(DHMESSAGE_PRIVATE_TRITBYTES, zrngBytes);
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

// sends a message or a secret (arrBytes_a), in the mode the server runs. objSettings_a { mode, groupbytes, letters }
// is what is known of the server's settings so far, used to count the pieces before the offer; when the offer says
// otherwise this starts again with the server's. fnStatus_a(strText) as it goes; cb_a(objResult) with
// { error, mode, message (the text the receiver read, '' when not UTF-8), received (hex of the bytes the receiver
// read), sentHex (hex of the bytes given here), sent (this side's public values), masks (secret mode),
// offered (the receiver's public values), tries, groupbytes, letters, ms }
function dhmessageSend(arrBytes_a, objSettings_a, fnStatus_a, cb_a)
{
	var objResult = { error: '', mode: objSettings_a.mode, message: '', received: '', sentHex: zbytesToHex(arrBytes_a), sent: [], masks: [], offered: [], tries: 0, groupbytes: objSettings_a.groupbytes, letters: objSettings_a.letters, ms: 0 };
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
			dhmessageSeal(dhmessageFromHex(objOffer_a.publics[intStep]), arrPrime, arrPieces[intStep], function(objSealed_a)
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
			dhmessageSolve(dhmessageFromHex(objOffer_a.publics[intStep]), arrPrime, arrPieces[intStep], objOffer_a.groupbytes, function(objSolved_a)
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
			dhmessageSend(arrBytes_a, { mode: strMode, groupbytes: objContent.groupbytes, letters: objContent.letters }, fnStatus_a, cb_a);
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
		dhmessagePost('offer', [{ name: 'count', value: arrPieces.length }], offered);
	}
}

// one exchange: the private value whose shared secret with arrTheirs_a starts with arrTarget_a.
// cb_a({ publicHex, tries })
function dhmessageSolve(arrTheirs_a, arrPrime_a, arrTarget_a, intGroupBytes_a, cb_a)
{
	var arrPrivate = tritRandom(DHMESSAGE_PRIVATE_TRITBYTES, zrngBytes);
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
