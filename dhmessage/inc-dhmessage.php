<?php
// inc-dhmessage.php - a message or a secret carried by Diffie-Hellman exchanges. A proof of concept.
//
// The receiver offers one public value per piece. Two modes (dhmessage.json "mode"):
//
// "letters" - the sender keeps drawing private values until the shared secret of an exchange STARTS WITH the next
// letters of the message, and answers with the matching public value. The receiver does the ordinary power on each and
// reads the leading bytes of the secrets in order. Nothing but public values crosses the wire, and the sender controls
// only those leading bytes: the rest of each secret is chance.
//
// "secret" - the sender chooses the whole secret. Its bytes (behind a 4-byte length) are cut into pieces of
// groupbytes - 1; each piece m = 01 || piece is squared and multiplied by the exchange's shared value K = g^ab, and the
// product C = m^2 K mod p travels with the sender's public value A = g^a. The receiver works out K = A^b, then
// m^2 = C K^-1, then m from its square root (p = 3 mod 4: a root is (m^2)^((p+1)/4)), the one of the two roots that
// starts 01. Squaring keeps C in the same subgroup as the public values, so it looks like one of them.
//
// Settings: dhmessage.json { "mode": "secret", "groupbytes": 128, "letters": 1 } - the mode ("letters" when not
// set), the size of the group each exchange is in (a size groups.json has), and in letters mode how many bytes of the
// message one exchange carries (1 to 3). These are the defaults the page starts with; the page may ask for others
// with each offer (it is a demonstration), and any it asks for that are not allowed fall back to these.
// PHP 5.4+. Needs inc-trits.php. (c) 2026 Cyborg Unicorn Pty Ltd.

require_once(__DIR__ . '/inc-trits.php');

define("DHMESSAGE_PRIVATE_BYTES", 32);		// a private value: 256 random bits
define("DHMESSAGE_EXCHANGES_MAX", 512);		// the most exchanges one offer may hold
define("DHMESSAGE_OFFER_SECONDS", 600);		// an offer nobody answered is deleted after this long
define("DHMESSAGE_GENERATOR", "2");
define("DHMESSAGE_LENGTH_BYTES", 4);		// secret mode: the secret's length, big-endian, in front of its bytes

$g_arrDhmessageConfig = null;

// the settings for one offer: dhmessage.json's, with the page's choices (arrWanted_a: mode, groupbytes, letters, any of
// them) where they are allowed, and the chosen group's prime
function dhmessageChoose($arrWanted_a)
{
	$arrResult = dhmessageConfig();
	$intWanted = 0;

	if (is_array($arrWanted_a))
	{
		if (isset($arrWanted_a['mode']) && (($arrWanted_a['mode'] === 'letters') || ($arrWanted_a['mode'] === 'secret')))
		{
			$arrResult['mode'] = $arrWanted_a['mode'];
		}
		if (isset($arrWanted_a['groupbytes']) && is_numeric($arrWanted_a['groupbytes']))
		{
			$intWanted = (int)$arrWanted_a['groupbytes'];
			if (isset($arrResult['groups'][(string)$intWanted]))
			{
				$arrResult['groupbytes'] = $intWanted;
			}
		}
		if (isset($arrWanted_a['letters']) && is_numeric($arrWanted_a['letters']))
		{
			$arrResult['letters'] = min(max((int)$arrWanted_a['letters'], 1), 3);
		}
	}
	$arrResult['prime'] = isset($arrResult['groups'][(string)$arrResult['groupbytes']]) ? $arrResult['groups'][(string)$arrResult['groupbytes']] : '';

	return $arrResult;
}

// writes the wire capture for one delivered session (data/wire-<session>.json): the server's public values, the
// page's public values, and the masks (secret mode) - the bytes that were on the wire, nothing else
function dhmessageCapture($strSession_a, $arrOffer_a, $arrPublics_a, $arrMasks_a)
{
	$arrCapture = array(
		'mode' => isset($arrOffer_a['mode']) ? $arrOffer_a['mode'] : 'letters',
		'prime' => isset($arrOffer_a['prime']) ? $arrOffer_a['prime'] : '',
		'groupbytes' => isset($arrOffer_a['groupbytes']) ? $arrOffer_a['groupbytes'] : 0,
		'letters' => isset($arrOffer_a['letters']) ? $arrOffer_a['letters'] : 1,
		'serverpublics' => isset($arrOffer_a['publics']) ? $arrOffer_a['publics'] : array(),
		'pagepublics' => $arrPublics_a,
		'masks' => $arrMasks_a
	);

	@file_put_contents(dhmessageDataDir() . 'wire-' . $strSession_a . '.json', json_encode($arrCapture), LOCK_EX);
}

// the settings (dhmessage.json), with the group's prime and every group's prime (groups.json)
function dhmessageConfig()
{
	global $g_arrDhmessageConfig;
	$arrRead = null;
	$arrGroups = null;
	$strKey = '';
	$strPrime = '';

	if ($g_arrDhmessageConfig === null)
	{
		$g_arrDhmessageConfig = array('mode' => 'letters', 'groupbytes' => 32, 'letters' => 1, 'prime' => '', 'groups' => array());
		$arrGroups = json_decode((string)@file_get_contents(__DIR__ . '/groups.json'), true);
		if (is_array($arrGroups))
		{
			foreach ($arrGroups as $strKey => $strPrime)
			{
				$g_arrDhmessageConfig['groups'][(string)$strKey] = strtolower($strPrime);
			}
		}
		$arrRead = json_decode((string)@file_get_contents(__DIR__ . '/dhmessage.json'), true);
		if (is_array($arrRead))
		{
			if (isset($arrRead['mode']) && (($arrRead['mode'] === 'letters') || ($arrRead['mode'] === 'secret')))
			{
				$g_arrDhmessageConfig['mode'] = $arrRead['mode'];
			}
			if (isset($arrRead['letters']) && is_int($arrRead['letters']))
			{
				$g_arrDhmessageConfig['letters'] = min(max($arrRead['letters'], 1), 3);
			}
			if (isset($arrRead['groupbytes']) && is_int($arrRead['groupbytes']) && is_array($arrGroups) && isset($arrGroups[(string)$arrRead['groupbytes']]))
			{
				$g_arrDhmessageConfig['groupbytes'] = $arrRead['groupbytes'];
			}
		}
		$strKey = (string)$g_arrDhmessageConfig['groupbytes'];
		$g_arrDhmessageConfig['prime'] = (is_array($arrGroups) && isset($arrGroups[$strKey])) ? strtolower($arrGroups[$strKey]) : '';
	}

	return $g_arrDhmessageConfig;
}

// the folder the offers and the messages are kept in
function dhmessageDataDir()
{
	return __DIR__ . '/data/';
}

// the sender's values in, the message or secret out. Letters mode: one public value per exchange, the leading bytes
// of each secret in order. Secret mode: a public value and a mask per exchange, each mask opened under its exchange's
// shared value. The offer is used once.
// Answers array('error' => '', 'mode' => mode, 'message' => text, 'secret' => hex of the bytes received)
function dhmessageDeliver($strSession_a, $arrPublics_a, $arrMasks_a)
{
	$arrResult = array('error' => '', 'mode' => '', 'message' => '', 'secret' => '', 'session' => '');
	$arrOffer = null;
	$arrOpened = null;
	$strPath = dhmessageDataDir() . 'offer-' . $strSession_a . '.json';
	$strBytes = '';
	$strSecret = '';
	$intI = 0;

	if (!preg_match('/^[0-9a-f]{32}$/', $strSession_a) || !is_file($strPath))
	{
		$arrResult['error'] = 'That offer is not known (it is used once, and kept ten minutes).';
	}
	else
	{
		$arrOffer = json_decode((string)@file_get_contents($strPath), true);
		@unlink($strPath);
		$arrResult['session'] = $strSession_a;
		if (is_array($arrOffer) && !isset($arrOffer['mode']))
		{
			// an offer made before modes existed
			$arrOffer['mode'] = 'letters';
		}
		if (!is_array($arrOffer) || !isset($arrOffer['privates']) || !is_array($arrPublics_a) || (count($arrPublics_a) != count($arrOffer['privates'])))
		{
			$arrResult['error'] = 'One public value is expected for each one offered.';
		}
		else if (($arrOffer['mode'] == 'secret') && (!is_array($arrMasks_a) || (count($arrMasks_a) != count($arrOffer['privates']))))
		{
			$arrResult['error'] = 'One mask is expected for each public value.';
		}
		else if ($arrOffer['mode'] == 'secret')
		{
			$arrResult['mode'] = 'secret';
			$arrOpened = dhmessageOpenSecret($arrOffer, $arrPublics_a, $arrMasks_a);
			$arrResult['error'] = $arrOpened['error'];
			if ($arrResult['error'] == '')
			{
				$arrResult['secret'] = bin2hex($arrOpened['secret']);
				$arrResult['message'] = dhmessageText($arrOpened['secret']);
				dhmessageStore('secret', $arrResult['message'], $arrResult['secret'], count($arrPublics_a), $arrOffer['groupbytes'], $arrOffer['letters']);
			}
		}
		else
		{
			$arrResult['mode'] = 'letters';
			for ($intI = 0; ($intI < count($arrPublics_a)) && ($arrResult['error'] == ''); $intI++)
			{
				if (!dhmessagePublicOk($arrPublics_a[$intI], $arrOffer['prime']))
				{
					$arrResult['error'] = 'Public value ' . ($intI + 1) . ' is not a value of the group.';
				}
				else
				{
					$strSecret = str_pad(tritsModPowHex(strtolower($arrPublics_a[$intI]), $arrOffer['privates'][$intI], $arrOffer['prime']), $arrOffer['groupbytes'] * 2, '0', STR_PAD_LEFT);
					$strBytes .= (string)hex2bin(substr($strSecret, 0, $arrOffer['letters'] * 2));
				}
			}
			if ($arrResult['error'] == '')
			{
				// the last exchange is filled out with zero bytes when the message does not end on a whole piece
				$arrResult['message'] = rtrim($strBytes, "\0");
				$arrResult['secret'] = bin2hex($arrResult['message']);
				$arrResult['message'] = dhmessageText($arrResult['message']);
				dhmessageStore('letters', $arrResult['message'], $arrResult['secret'], count($arrPublics_a), $arrOffer['groupbytes'], $arrOffer['letters']);
			}
		}
		if ($arrResult['error'] == '')
		{
			// a copy of exactly what crossed the wire, for the eavesdropper to fetch (dhmessageWiretap). It holds no
			// private value and no plaintext - only the public values both sides sent, and the masks in secret mode
			dhmessageCapture($strSession_a, $arrOffer, $arrPublics_a, is_array($arrMasks_a) ? $arrMasks_a : array());
		}
	}

	return $arrResult;
}

// the messages received, the newest first
function dhmessageMessages()
{
	$arrResult = json_decode((string)@file_get_contents(dhmessageDataDir() . 'messages.json'), true);

	return is_array($arrResult) ? array_reverse($arrResult) : array();
}

// an offer: one private value kept and one public value given for each exchange asked for, in the settings the page
// asked for (see dhmessageChoose). Answers array('error', 'session', 'publics', 'prime', 'mode', 'groupbytes', 'letters')
function dhmessageOffer($intCount_a, $arrWanted_a)
{
	$arrConfig = dhmessageChoose($arrWanted_a);
	$arrResult = array('error' => '', 'session' => '', 'publics' => array(), 'prime' => $arrConfig['prime'], 'mode' => $arrConfig['mode'], 'groupbytes' => $arrConfig['groupbytes'], 'letters' => $arrConfig['letters']);
	$arrPrivates = array();
	$strPrivate = '';
	$intI = 0;

	dhmessageSweep();
	if ($arrConfig['prime'] == '')
	{
		$arrResult['error'] = 'groups.json has no prime for the group that is set.';
	}
	else if (($intCount_a < 1) || ($intCount_a > DHMESSAGE_EXCHANGES_MAX))
	{
		$arrResult['error'] = 'Between 1 and ' . DHMESSAGE_EXCHANGES_MAX . ' exchanges can be offered.';
	}
	else
	{
		for ($intI = 0; $intI < $intCount_a; $intI++)
		{
			$strPrivate = bin2hex(dhmessageRandomBytes(DHMESSAGE_PRIVATE_BYTES));
			$arrPrivates[] = $strPrivate;
			$arrResult['publics'][] = tritsModPowHex(DHMESSAGE_GENERATOR, $strPrivate, $arrConfig['prime']);
		}
		$arrResult['session'] = bin2hex(dhmessageRandomBytes(16));
		if (@file_put_contents(dhmessageDataDir() . 'offer-' . $arrResult['session'] . '.json', json_encode(array('privates' => $arrPrivates, 'publics' => $arrResult['publics'], 'prime' => $arrConfig['prime'], 'mode' => $arrConfig['mode'], 'groupbytes' => $arrConfig['groupbytes'], 'letters' => $arrConfig['letters'])), LOCK_EX) === false)
		{
			$arrResult['error'] = 'The data folder cannot be written.';
		}
	}

	return $arrResult;
}

// secret mode: each exchange's mask opened under its shared value, the pieces joined, the length read off the front.
// Answers array('error' => '', 'secret' => the bytes)
function dhmessageOpenSecret($arrOffer_a, $arrPublics_a, $arrMasks_a)
{
	$arrResult = array('error' => '', 'secret' => '');
	$strPrime = $arrOffer_a['prime'];
	$intHex = $arrOffer_a['groupbytes'] * 2;
	// every prime in groups.json ends in f, so p - 1 and p - 2 end in e and d
	$strMinusOne = substr($strPrime, 0, -1) . 'e';
	$strMinusTwo = substr($strPrime, 0, -1) . 'd';
	$strRootPower = dhmessageSqrtPower($strPrime);
	$strBytes = '';
	$strShared = '';
	$strSquare = '';
	$strRoot = '';
	$arrLength = array();
	$intLength = 0;
	$intI = 0;

	for ($intI = 0; ($intI < count($arrPublics_a)) && ($arrResult['error'] == ''); $intI++)
	{
		if (!dhmessagePublicOk($arrPublics_a[$intI], $strPrime))
		{
			$arrResult['error'] = 'Public value ' . ($intI + 1) . ' is not a value of the group.';
		}
		else if (!dhmessagePublicOk($arrMasks_a[$intI], $strPrime))
		{
			$arrResult['error'] = 'Mask ' . ($intI + 1) . ' is not a value of the group.';
		}
		else
		{
			// K = A^b, m^2 = C K^-1 (K^-1 = K^(p-2)), m = a square root of m^2: the one of the two that starts 01
			$strShared = tritsModPowHex(strtolower($arrPublics_a[$intI]), $arrOffer_a['privates'][$intI], $strPrime);
			$strSquare = tritsMulModHex(strtolower($arrMasks_a[$intI]), tritsModPowHex($strShared, $strMinusTwo, $strPrime), $strPrime);
			$strRoot = tritsModPowHex($strSquare, $strRootPower, $strPrime);
			if (tritsMulModHex($strRoot, $strRoot, $strPrime) !== $strSquare)
			{
				$arrResult['error'] = 'Exchange ' . ($intI + 1) . ' does not open: the mask was not made for this offer, or was changed on the way.';
			}
			else
			{
				$strRoot = str_pad($strRoot, $intHex, '0', STR_PAD_LEFT);
				if (substr($strRoot, 0, 2) !== '01')
				{
					// the other root, p - r
					$strRoot = str_pad(tritsMulModHex($strRoot, $strMinusOne, $strPrime), $intHex, '0', STR_PAD_LEFT);
				}
				if (substr($strRoot, 0, 2) !== '01')
				{
					$arrResult['error'] = 'Exchange ' . ($intI + 1) . ' does not open: the mask was not made for this offer, or was changed on the way.';
				}
				else
				{
					$strBytes .= (string)hex2bin(substr($strRoot, 2));
				}
			}
		}
	}
	if (($arrResult['error'] == '') && (strlen($strBytes) < DHMESSAGE_LENGTH_BYTES))
	{
		$arrResult['error'] = 'Too little arrived to hold the secret\'s length.';
	}
	else if ($arrResult['error'] == '')
	{
		$arrLength = unpack('N', substr($strBytes, 0, DHMESSAGE_LENGTH_BYTES));
		$intLength = $arrLength[1];
		if (($intLength < 0) || ($intLength > (strlen($strBytes) - DHMESSAGE_LENGTH_BYTES)))
		{
			$arrResult['error'] = 'The secret\'s length is longer than what arrived.';
		}
		else
		{
			$arrResult['secret'] = substr($strBytes, DHMESSAGE_LENGTH_BYTES, $intLength);
		}
	}

	return $arrResult;
}

// a public value is hex and lies from 2 to p - 2
function dhmessagePublicOk($strHex_a, $strPrime_a)
{
	$blnResult = false;
	$strValue = '';
	$strPrime = ltrim($strPrime_a, '0');
	$strTop = '';

	if (is_string($strHex_a) && preg_match('/^[0-9a-fA-F]+$/', $strHex_a))
	{
		$strValue = ltrim(strtolower($strHex_a), '0');
		// p - 1: every prime in groups.json ends in f
		$strTop = substr($strPrime, 0, -1) . 'e';
		if (($strValue != '') && ($strValue != '1') && (strlen($strValue) <= strlen($strPrime)))
		{
			$blnResult = (strlen($strValue) < strlen($strPrime)) || (strcmp($strValue, $strTop) < 0);
		}
	}

	return $blnResult;
}

function dhmessageRandomBytes($intCount_a)
{
	$strResult = '';
	$intI = 0;

	if (function_exists('random_bytes'))
	{
		$strResult = random_bytes($intCount_a);
	}
	else if (function_exists('openssl_random_pseudo_bytes'))
	{
		$strResult = openssl_random_pseudo_bytes($intCount_a);
	}
	if (strlen($strResult) != $intCount_a)
	{
		$strResult = '';
		for ($intI = 0; $intI < $intCount_a; $intI++)
		{
			$strResult .= chr(mt_rand(0, 255));
		}
	}

	return $strResult;
}

// what the page shows and starts from: dhmessage.json's settings and the group sizes groups.json has, smallest first
function dhmessageSettings()
{
	$arrConfig = dhmessageConfig();
	$arrResult = array('mode' => $arrConfig['mode'], 'groupbytes' => $arrConfig['groupbytes'], 'letters' => $arrConfig['letters'], 'sizes' => array());
	$strKey = '';
	$strPrime = '';

	foreach ($arrConfig['groups'] as $strKey => $strPrime)
	{
		$arrResult['sizes'][] = (int)$strKey;
	}
	sort($arrResult['sizes']);

	return $arrResult;
}

// (p + 1) / 4 as hex: the power that gives a square root mod p when p = 3 mod 4 (every prime in groups.json ends in
// f). p ends in f, so p + 1 carries; /4 is a shift of two bits
function dhmessageSqrtPower($strPrime_a)
{
	$strResult = '';
	$strDigits = '0' . strtolower($strPrime_a);
	$strSum = '';
	$intCarry = 1;
	$intRemainder = 0;
	$intValue = 0;
	$intI = 0;

	for ($intI = strlen($strDigits) - 1; $intI >= 0; $intI--)
	{
		$intValue = hexdec($strDigits[$intI]) + $intCarry;
		$intCarry = ($intValue > 15) ? 1 : 0;
		$strSum = dechex($intValue & 15) . $strSum;
	}
	for ($intI = 0; $intI < strlen($strSum); $intI++)
	{
		$intValue = $intRemainder * 16 + hexdec($strSum[$intI]);
		$strResult .= dechex($intValue >> 2);
		$intRemainder = $intValue & 3;
	}
	$strResult = ltrim($strResult, '0');
	if ($strResult == '')
	{
		$strResult = '0';
	}

	return $strResult;
}

// keeps a received message or secret (data/messages.json): the text when it is UTF-8, and always the bytes as hex
function dhmessageStore($strMode_a, $strMessage_a, $strHex_a, $intExchanges_a, $intGroupBytes_a, $intLetters_a)
{
	$strPath = dhmessageDataDir() . 'messages.json';
	$arrAll = json_decode((string)@file_get_contents($strPath), true);

	if (!is_array($arrAll))
	{
		$arrAll = array();
	}
	$arrAll[] = array('datetime' => gmdate('Y-m-d H:i:s'), 'mode' => $strMode_a, 'message' => $strMessage_a, 'hex' => $strHex_a, 'exchanges' => $intExchanges_a, 'groupbits' => $intGroupBytes_a * 8, 'letters' => $intLetters_a);
	@file_put_contents($strPath, json_encode($arrAll), LOCK_EX);
}

// deletes the offers nobody answered
function dhmessageSweep()
{
	$arrFiles = glob(dhmessageDataDir() . '{offer,wire}-*.json', GLOB_BRACE);
	$strFile = '';

	if (is_array($arrFiles))
	{
		foreach ($arrFiles as $strFile)
		{
			if ((time() - (int)@filemtime($strFile)) > DHMESSAGE_OFFER_SECONDS)
			{
				@unlink($strFile);
			}
		}
	}
}

// the bytes as text when they are UTF-8 (json_encode refuses anything else), '' when not
function dhmessageText($strBytes_a)
{
	$strResult = '';

	if (preg_match('//u', $strBytes_a) === 1)
	{
		$strResult = $strBytes_a;
	}

	return $strResult;
}
// the wire capture a delivered session left (dhmessageCapture): what an eavesdropper on the wire would have. It is
// of no use without the pre-agreed secret the page's private values were drawn from.
// Answers array('error', 'mode', 'prime', 'groupbytes', 'letters', 'serverpublics', 'pagepublics', 'masks')
function dhmessageWiretap($strSession_a)
{
	$arrResult = array('error' => '');
	$strPath = dhmessageDataDir() . 'wire-' . $strSession_a . '.json';
	$arrCapture = null;

	if (!preg_match('/^[0-9a-f]{32}$/', $strSession_a) || !is_file($strPath))
	{
		$arrResult['error'] = 'No wire capture is kept for that session.';
	}
	else
	{
		$arrCapture = json_decode((string)@file_get_contents($strPath), true);
		if (!is_array($arrCapture))
		{
			$arrResult['error'] = 'The wire capture could not be read.';
		}
		else
		{
			$arrResult = array_merge($arrResult, $arrCapture);
		}
	}

	return $arrResult;
}

?>
