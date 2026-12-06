<?php
// inc-dhmessage.php - a message carried by Diffie-Hellman exchanges themselves. A proof of concept.
//
// The receiver offers one public value per piece of the message. For each, the sender keeps drawing private values
// until the shared secret of that exchange STARTS WITH the next letters of the message, and answers with the matching
// public value. The receiver does the ordinary power on each and reads the leading bytes of the secrets in order.
// Nothing but public values crosses the wire.
//
// Settings: dhmessage.json { "groupbytes": 32, "letters": 1 } - the size of the group each exchange is in (a size
// groups.json has) and how many bytes of the message one exchange carries (1 to 3).
// PHP 5.4+. Needs inc-trits.php. (c) 2026 Cyborg Unicorn Pty Ltd.

require_once(__DIR__ . '/inc-trits.php');

define("DHMESSAGE_PRIVATE_BYTES", 32);		// a private value: 256 random bits
define("DHMESSAGE_EXCHANGES_MAX", 512);		// the most exchanges one offer may hold
define("DHMESSAGE_OFFER_SECONDS", 600);		// an offer nobody answered is deleted after this long
define("DHMESSAGE_GENERATOR", "2");

$g_arrDhmessageConfig = null;

// the settings (dhmessage.json), with the group's prime from groups.json
function dhmessageConfig()
{
	global $g_arrDhmessageConfig;
	$arrRead = null;
	$arrGroups = null;
	$strKey = '';

	if ($g_arrDhmessageConfig === null)
	{
		$g_arrDhmessageConfig = array('groupbytes' => 32, 'letters' => 1, 'prime' => '');
		$arrGroups = json_decode((string)@file_get_contents(__DIR__ . '/groups.json'), true);
		$arrRead = json_decode((string)@file_get_contents(__DIR__ . '/dhmessage.json'), true);
		if (is_array($arrRead))
		{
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

// the sender's public values in, the message out: one power per exchange, the leading bytes of each secret in order.
// The offer is used once. Answers array('error' => '', 'message' => text)
function dhmessageDeliver($strSession_a, $arrPublics_a)
{
	$arrResult = array('error' => '', 'message' => '');
	$arrOffer = null;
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
		if (!is_array($arrOffer) || !isset($arrOffer['privates']) || !is_array($arrPublics_a) || (count($arrPublics_a) != count($arrOffer['privates'])))
		{
			$arrResult['error'] = 'One public value is expected for each one offered.';
		}
		else
		{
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
				dhmessageStore($arrResult['message'], count($arrPublics_a), $arrOffer['groupbytes'], $arrOffer['letters']);
			}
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

// an offer: one private value kept and one public value given for each exchange asked for.
// Answers array('error', 'session', 'publics', 'prime', 'groupbytes', 'letters')
function dhmessageOffer($intCount_a)
{
	$arrConfig = dhmessageConfig();
	$arrResult = array('error' => '', 'session' => '', 'publics' => array(), 'prime' => $arrConfig['prime'], 'groupbytes' => $arrConfig['groupbytes'], 'letters' => $arrConfig['letters']);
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
		if (@file_put_contents(dhmessageDataDir() . 'offer-' . $arrResult['session'] . '.json', json_encode(array('privates' => $arrPrivates, 'prime' => $arrConfig['prime'], 'groupbytes' => $arrConfig['groupbytes'], 'letters' => $arrConfig['letters'])), LOCK_EX) === false)
		{
			$arrResult['error'] = 'The data folder cannot be written.';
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

// keeps a received message (data/messages.json)
function dhmessageStore($strMessage_a, $intExchanges_a, $intGroupBytes_a, $intLetters_a)
{
	$strPath = dhmessageDataDir() . 'messages.json';
	$arrAll = json_decode((string)@file_get_contents($strPath), true);

	if (!is_array($arrAll))
	{
		$arrAll = array();
	}
	$arrAll[] = array('datetime' => gmdate('Y-m-d H:i:s'), 'message' => $strMessage_a, 'exchanges' => $intExchanges_a, 'groupbits' => $intGroupBytes_a * 8, 'letters' => $intLetters_a);
	@file_put_contents($strPath, json_encode($arrAll), LOCK_EX);
}

// deletes the offers nobody answered
function dhmessageSweep()
{
	$arrFiles = glob(dhmessageDataDir() . 'offer-*.json');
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
?>
