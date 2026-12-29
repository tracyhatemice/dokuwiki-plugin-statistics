<?php

// phpcs:disable PSR1.Files.SideEffects.FoundWithSymbols
/**
 * Statistics plugin - data logger
 *
 * This logger is called via JavaScript
 *
 * @license    GPL 2 (http://www.gnu.org/licenses/gpl.html)
 * @author     Andreas Gohr <gohr@cosmocode.de>
 */
use dokuwiki\plugin\statistics\IgnoreException;
use dokuwiki\ErrorHandler;
use dokuwiki\Session;

if (!defined('DOKU_INC')) define('DOKU_INC', realpath(__DIR__ . '/../../../') . '/');
define('DOKU_DISABLE_GZIP_OUTPUT', 1);
require_once(DOKU_INC . 'inc/init.php');

global $INPUT;

/** @var helper_plugin_statistics $plugin */
$plugin = plugin_load('helper', 'statistics');

// Populate cached DeviceDetector result once per session before closing the session and sending headers
$ua = \dokuwiki\plugin\statistics\Logger::normalizeUserAgent($INPUT->server->str('HTTP_USER_AGENT'));
$pluginSession = $plugin->getSession();
$cachedUa = $pluginSession->get('ua_parsed');
if (!is_array($cachedUa) || ($cachedUa['agent'] ?? null) !== $ua) {
    $opened = $pluginSession->open();
    try {
        $pluginSession->set('ua_parsed', \dokuwiki\plugin\statistics\Logger::parseUserAgent($ua));
    } finally {
        if ($opened) $pluginSession->close();
    }
}

Session::getInstance()->close();

$plugin->sendGIF(); // browser be done

$logger = $plugin->getLogger();
$do = $INPUT->str('do');
if ($do === 'v') {
    // Resolve GeoIP strictly outside the SQLite write transaction
    $logger->logIp();
}
$logger->begin(); // triggers autologging

switch ($do) {
    case 'v':
        $logger->logPageView();
        break;
    case 'o':
        $logger->logOutgoing();
}

$logger->end();
