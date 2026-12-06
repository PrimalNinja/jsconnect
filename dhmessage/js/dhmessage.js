// dhmessage.js - the sender's side of a message carried by Diffie-Hellman exchanges themselves. A proof of concept.
//
// The receiver offers one public value per piece of the message. For each, this side draws a private value and steps
// it up one at a time until the shared secret of that exchange starts with the piece's bytes, then answers with the
// public value of the private value it stopped on. Stepping the private value by one multiplies the shared secret by
// the receiver's public value, so a try costs one multiplication, not a whole power.
//
// ES5. Needs js/trits.js and js/zoscii.js. (c) 2026 Cyborg Unicorn Pty Ltd.

var DHMESSAGE_PRIVATE_TRITBYTES = 32;	// the private value each exchange starts from: 32 trit bytes (about 253 bits)
var DHMESSAGE_TICK_MS = 20;				// tries run this long, then the page gets to draw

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

// the message's UTF-8 bytes in pieces of intLetters_a, the last filled out with zero bytes
function dhmessagePieces(strText_a, intLetters_a)
{
	var arrResult = [];
	var arrBytes = zbytesFromString(strText_a);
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

// sends a message: fnStatus_a(strText) as it goes; cb_a(objResult) with
// { error, message (what the receiver read), sent (the public values that crossed the wire), offered, tries, groupbytes, letters, ms }
function dhmessageSend(strText_a, intLetters_a, fnStatus_a, cb_a)
{
	var objResult = { error: '', message: '', sent: [], offered: [], tries: 0, groupbytes: 0, letters: intLetters_a, ms: 0 };
	var arrPieces = dhmessagePieces(strText_a, intLetters_a);
	var arrPrime = null;
	var intStart = Date.now();
	var intStep = 0;

	function finish(strError_a)
	{
		objResult.error = strError_a;
		objResult.ms = Date.now() - intStart;
		cb_a(objResult);
	}

	function next(objOffer_a)
	{
		if (intStep < arrPieces.length)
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
		else
		{
			fnStatus_a('Sending ' + objResult.sent.length + ' public values...');
			dhmessagePost('deliver', [{ name: 'session', value: objOffer_a.session }, { name: 'publics', value: objResult.sent }], function(objResponse_a)
			{
				if (objResponse_a.result === 0) { objResult.message = String(objResponse_a.content.message); }
				finish((objResponse_a.result === 0) ? '' : objResponse_a.error);
			});
		}
	}

	if (arrPieces.length === 0)
	{
		finish('There is nothing to send.');
	}
	else
	{
		fnStatus_a('Asking for ' + arrPieces.length + ' public values...');
		dhmessagePost('offer', [{ name: 'count', value: arrPieces.length }], function(objResponse_a)
		{
			if (objResponse_a.result !== 0)
			{
				finish(objResponse_a.error);
			}
			else if (objResponse_a.content.letters !== intLetters_a)
			{
				// the server's setting is the one that counts: start again with it
				dhmessageSend(strText_a, objResponse_a.content.letters, fnStatus_a, cb_a);
			}
			else
			{
				objResult.offered = objResponse_a.content.publics;
				objResult.groupbytes = objResponse_a.content.groupbytes;
				arrPrime = dhmessageFromHex(objResponse_a.content.prime);
				next(objResponse_a.content);
			}
		});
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
