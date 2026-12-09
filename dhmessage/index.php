<?php
// index.php - the proof of concept's one address: the page (GET), the receiver's inbox (GET ?inbox=1) and the three
// commands the page sends (POST): "settings", "offer", "deliver" (with "masks" too in secret mode) and "wiretap". Run it from
// this folder:
//     php -S 127.0.0.1:8000
// and open http://127.0.0.1:8000/index.php
// PHP 5.4+. (c) 2026 Cyborg Unicorn Pty Ltd.

require_once(__DIR__ . '/inc-dhmessage.php');

function pocInbox()
{
	$arrMessages = dhmessageMessages();
	$arrItem = array();
	$strRows = '';

	$strMode = '';
	$strHex = '';
	$strCarried = '';

	foreach ($arrMessages as $arrItem)
	{
		// entries kept before modes existed are letters mode, with no hex
		$strMode = isset($arrItem['mode']) ? (string)$arrItem['mode'] : 'letters';
		$strHex = isset($arrItem['hex']) ? (string)$arrItem['hex'] : '';
		$strCarried = (int)$arrItem['exchanges'] . ' x ' . (int)$arrItem['groupbits'] . ' bits, ';
		$strCarried .= ($strMode == 'secret') ? 'the whole secret chosen by the sender' : ((int)$arrItem['letters'] . ' per exchange');
		$strRows .= '<tr><td>' . htmlspecialchars($arrItem['datetime']) . ' UTC</td><td>' . htmlspecialchars($strMode) . '</td><td>' . htmlspecialchars($arrItem['message']) . '</td><td>' . htmlspecialchars($strHex) . '</td><td>' . $strCarried . '</td></tr>';
	}
	if ($strRows == '')
	{
		$strRows = '<tr><td colspan="5">Nothing received yet.</td></tr>';
	}

	return '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>Received</title><style>body { font-family: monospace; margin: 24px; } td, th { border: 1px solid #888; padding: 6px 10px; text-align: left; word-break: break-all; } table { border-collapse: collapse; }</style></head><body><h3>Messages and secrets the server has received</h3><table><tr><th>When</th><th>Mode</th><th>Text</th><th>Bytes (hex)</th><th>Carried by</th></tr>' . $strRows . '</table><p><a href="index.php">Back to the sender</a></p></body></html>';
}

// the request's parameters ([{ name, value }...]) as name => value
function pocParameters($arrRequest_a)
{
	$arrResult = array();
	$arrList = (is_array($arrRequest_a) && isset($arrRequest_a['parameters']) && is_array($arrRequest_a['parameters'])) ? $arrRequest_a['parameters'] : array();
	$arrItem = array();

	foreach ($arrList as $arrItem)
	{
		if (is_array($arrItem) && isset($arrItem['name']))
		{
			$arrResult[$arrItem['name']] = isset($arrItem['value']) ? $arrItem['value'] : '';
		}
	}

	return $arrResult;
}

function pocResponse($strError_a, $arrContent_a)
{
	return json_encode(array('result' => ($strError_a == '') ? 0 : 1, 'error' => $strError_a, 'content' => $arrContent_a));
}

function pocMain()
{
	$arrRequest = null;
	$arrParameters = array();
	$arrAnswer = array();
	$strCommand = '';

	if (($_SERVER['REQUEST_METHOD'] !== 'POST') && isset($_GET['inbox']))
	{
		header('Content-Type: text/html; charset=utf-8');
		echo pocInbox();
	}
	else if ($_SERVER['REQUEST_METHOD'] !== 'POST')
	{
		header('Content-Type: text/html; charset=utf-8');
		readfile(__DIR__ . '/page.html');
	}
	else
	{
		header('Content-Type: application/json; charset=utf-8');
		$arrRequest = json_decode(file_get_contents('php://input'), true);
		$strCommand = (is_array($arrRequest) && isset($arrRequest['command'])) ? (string)$arrRequest['command'] : '';
		$arrParameters = pocParameters($arrRequest);

		if ($strCommand == 'settings')
		{
			// the defaults the page starts from, and the group sizes there are
			echo pocResponse('', dhmessageSettings());
		}
		else if ($strCommand == 'offer')
		{
			// the receiver's side of every exchange: one public value for each piece the sender says the message has, in
			// the mode, group and letters the page chose (where allowed)
			$arrAnswer = dhmessageOffer(isset($arrParameters['count']) ? (int)$arrParameters['count'] : 0, $arrParameters);
			echo pocResponse($arrAnswer['error'], $arrAnswer);
		}
		else if ($strCommand == 'wiretap')
		{
			// what an eavesdropper on the wire kept for a session: public values and masks only
			echo pocResponse('', dhmessageWiretap(isset($arrParameters['session']) ? (string)$arrParameters['session'] : ''));
		}
		else if ($strCommand == 'deliver')
		{
			// the sender's public values (and in secret mode its masks): the message or secret is read out, kept, and
			// (this being a demonstration) sent back so the page can show what arrived
			$arrAnswer = dhmessageDeliver(isset($arrParameters['session']) ? (string)$arrParameters['session'] : '', isset($arrParameters['publics']) ? $arrParameters['publics'] : null, isset($arrParameters['masks']) ? $arrParameters['masks'] : null);
			echo pocResponse($arrAnswer['error'], $arrAnswer);
		}
		else
		{
			echo pocResponse('Unknown command.', array());
		}
	}
}

pocMain();
?>
