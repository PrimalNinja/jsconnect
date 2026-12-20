<?php
// example/index.php - the smallest host for jsconnect: one address that gives the page (GET) and answers it (POST).
// It shows everything a product of your own has to supply: four things inc-jsconnect.php expects of its host, and
// three cases in the code that answers a POST. Run it from the project's folder:
//     php -S 127.0.0.1:8000
// and open http://127.0.0.1:8000/example/index.php
// PHP 5.4+. MIT licence (see LICENSE). (c) 2026 Cyborg Unicorn Pty Ltd.

// ---- 1 of 4: the switches. TRUE / FALSE as text.
define("JSCONNECT", "TRUE");			// the sealed connection on
define("JSCONNECTREQUIRED", "TRUE");	// TRUE = a POST that is not sealed is refused (the handshake aside)
define("JSCONNECTDH", "TRUE");			// the page may make the connection by Diffie-Hellman key exchange
define("JSCONNECTPSK", "FALSE");		// TRUE = the page may use the pre-shared key instead (system/jsconnect/presharedkey.json); with both on the page asks which

// ---- 2 of 4: the result codes of a response
define("RESULT_GOOD", 0);
define("RESULT_BAD", 1);

// ---- 3 of 4: the folder that holds jsconnect.json and jsconnect/sessions/ (with the slash on the end). Keep it
// where a browser cannot fetch from it, and make jsconnect/sessions/ writable by PHP.
$g_strServerSystemDir = dirname(__DIR__) . '/system/';

// ---- 4 of 4: a response in the shape the page's script reads: result, message, results (the content first) and
// metadata (name / value pairs, "error" among them)
function getResponseJSON($strMessage_a, $strError_a, $arrActions_a, $strContent_a, $arrMetadata_a = array())
{
	$arrMetadata = array(array("name" => "error", "value" => $strError_a), array("name" => "actions", "value" => $arrActions_a));

	foreach ($arrMetadata_a as $arrItem)
	{
		$arrMetadata[] = $arrItem;
	}

	return json_encode(array("result" => (strlen($strError_a) > 0) ? RESULT_BAD : RESULT_GOOD, "message" => $strMessage_a, "results" => array($strContent_a), "metadata" => $arrMetadata));
}

require_once(dirname(__DIR__) . '/inc-jsconnect.php');

// your product's own commands: an ordinary request in, an ordinary response out. Nothing in here knows about sealing.
function exampleCommand($strCommand_a, $arrParameters_a)
{
	$strResult = '';
	$strText = isset($arrParameters_a['text']) ? (string)$arrParameters_a['text'] : '';

	if ($strCommand_a == 'echo')
	{
		$strResult = getResponseJSON('', '', array(), 'The server read: ' . $strText);
	}
	else if ($strCommand_a == 'time')
	{
		$strResult = getResponseJSON('', '', array(), 'The server\'s time is ' . date('Y-m-d H:i:s'));
	}
	else
	{
		$strResult = getResponseJSON('', 'Unknown command.', array(), '');
	}

	return $strResult;
}

// the request's parameters ([{ name, value }...]) as name => value
function exampleParameters($arrRequest_a)
{
	$arrResult = array();
	$arrList = (is_array($arrRequest_a) && isset($arrRequest_a['parameters']) && is_array($arrRequest_a['parameters'])) ? $arrRequest_a['parameters'] : array();

	foreach ($arrList as $arrItem)
	{
		if (is_array($arrItem) && isset($arrItem['name']))
		{
			$arrResult[$arrItem['name']] = isset($arrItem['value']) ? $arrItem['value'] : '';
		}
	}

	return $arrResult;
}

function exampleMain()
{
	$arrRequest = null;
	$arrParameters = array();
	$arrConfig = array();
	$strCommand = '';

	if (($_SERVER['REQUEST_METHOD'] !== 'POST') && isset($_GET['config']))
	{
		// the page's settings, written from the server's own (system/jsconnect.json), so the two ends cannot differ:
		// page.html loads this as a script before the three jsconnect scripts
		$arrConfig = jsconnectConfig();
		header('Content-Type: application/javascript; charset=utf-8');
		echo 'var g_objCyborgShellConfig = ' . json_encode(array('jsconnect' => array('enabled' => $arrConfig['enabled'], 'exchanges' => $arrConfig['exchanges'], 'groupbytes' => $arrConfig['groupbytes'], 'dh' => $arrConfig['dh'], 'psk' => $arrConfig['psk']))) . ';';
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
		$arrParameters = exampleParameters($arrRequest);

		if ($strCommand == 'jsconnect')
		{
			// case 1: the handshake. Always plain; it answers with the sealed session ROM (and, for Diffie-Hellman, this
			// side's public values)
			echo jsconnectHandshake(isset($arrParameters['content']) ? (string)$arrParameters['content'] : '');
		}
		else if ($strCommand == 's')
		{
			// case 2: a sealed request. jsconnectUnseal gives the ordinary request it carries; from here whatever is
			// echoed is buffered and sealed when the script ends. A request that cannot be opened is answered by
			// jsconnectUnseal itself (the page then exchanges again) and comes back as null
			$arrRequest = jsconnectUnseal($arrParameters);
			if ($arrRequest !== null)
			{
				echo exampleCommand(isset($arrRequest['command']) ? (string)$arrRequest['command'] : '', exampleParameters($arrRequest));
			}
		}
		else if (jsconnectRequired())
		{
			// case 3: a plain request where sealing is required: refused, and the page told to exchange again
			echo getResponseJSON('', jsconnectErrorText(), array(), '', array(array('name' => 'jsconnect', 'value' => 'reset')));
		}
		else
		{
			echo exampleCommand($strCommand, $arrParameters);
		}
	}
}

exampleMain();
?>
