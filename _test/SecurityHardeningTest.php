<?php

namespace dokuwiki\plugin\statistics\test;

use dokuwiki\plugin\statistics\Logger;
use DokuWikiTest;
use helper_plugin_statistics;

/**
 * Security, hardening, and performance regression tests for statistics plugin
 *
 * @group plugin_statistics
 * @group plugins
 */
class SecurityHardeningTest extends DokuWikiTest
{
    protected $pluginsEnabled = ['statistics', 'sqlite'];

    /** @var helper_plugin_statistics */
    protected $helper;

    protected const USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
        . 'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

    public function setUp(): void
    {
        parent::setUp();

        global $INPUT;
        $this->helper = plugin_load('helper', 'statistics');
        $_SERVER['HTTP_USER_AGENT'] = self::USER_AGENT;
        $INPUT->server->set('HTTP_USER_AGENT', self::USER_AGENT);

        $session = $this->helper->getSession();
        $session->open();
        $session->set('uid', '0123456789abcdef0123456789abcdef');
        $session->set('id', 'fedcba9876543210fedcba9876543210');
        $session->set('ua_parsed', null);
    }

    public function tearDown(): void
    {
        $this->helper->httpClient = null;
        $pdo = $this->helper->getDB()->getPdo();
        if ($pdo->inTransaction()) {
            $pdo->rollBack();
        }
        $session = $this->helper->getSession();
        $session->open();
        foreach (['uid', 'id', 'ua_parsed'] as $key) {
            $session->set($key, null);
        }
        parent::tearDown();
    }

    public function testUrlColumnEscapesHrefBlocksJavascriptAndPreservesEntitiesAndUtf8(): void
    {
        $admin = plugin_load('admin', 'statistics', true);

        $rows = [
            ['url' => 'javascript:alert(1)'],
            ['url' => 'http://example.com/?a=1&b="><script>x</script>'],
            ['url' => 'https://example.com/path/with/many/params?first=1&second=2&third=3&fourth=4&fifth=5'],
            ['url' => 'https://example.com/' . str_repeat('中', 40) . '?q=1'],
        ];

        ob_start();
        $admin->html_resulttable($rows);
        $html = ob_get_clean();

        $this->assertStringNotContainsString('href="javascript:', $html);
        $this->assertStringNotContainsString('<script>', $html);
        $this->assertStringContainsString('rel="noopener noreferrer"', $html);
        // Must never split &amp; entity across truncation
        $this->assertDoesNotMatchRegularExpression('/&a(?!mp;)\s*&hellip;|&am\s*&hellip;/', $html);
        $this->assertTrue(mb_check_encoding($html, 'UTF-8'));
    }

    public function testTimeframeParametersNormalizedAndEscapedInHtmlAndToc(): void
    {
        global $INPUT;
        $_REQUEST = [];
        $server = $INPUT->server;
        $INPUT = new \dokuwiki\Input\Input();
        $INPUT->server = $server;
        $INPUT->set('f', '2026-01-01"><script>alert(1)</script>');
        $INPUT->set('t', 'not-a-date"><svg/onload=1>');

        $admin = plugin_load('admin', 'statistics', true);
        $admin->handle();

        $tocLinks = implode("\n", array_map(static fn($item) => $item['link'], $admin->getTOC()));
        $this->assertStringNotContainsString('<script>', $tocLinks);
        $this->assertStringNotContainsString('"', $tocLinks);

        ob_start();
        $admin->html_timeselect();
        $timeselect = ob_get_clean();

        $this->assertStringNotContainsString('<script>', $timeselect);
        $this->assertStringNotContainsString('<svg', $timeselect);
        $today = date('Y-m-d');
        $this->assertStringContainsString('value="' . $today . '"', $timeselect);
    }

    public function testNegativePaginationOffsetClampedToZero(): void
    {
        global $INPUT;
        $_REQUEST = [];
        $server = $INPUT->server;
        $INPUT = new \dokuwiki\Input\Input();
        $INPUT->server = $server;
        $INPUT->set('s', '-50');

        $admin = plugin_load('admin', 'statistics', true);
        $admin->handle();

        ob_start();
        $admin->html_pager(20, 1);
        $pager = ob_get_clean();

        $this->assertStringNotContainsString('s=-', $pager);
        $this->assertStringContainsString('s=20', $pager);
    }

    public function testLoggerRejectsNonHttpRefererAndOutlink(): void
    {
        global $INPUT;
        $logger = new Logger($this->helper);

        $this->assertNull($logger->logReferer('javascript:alert(1)'));
        $this->assertNull($logger->logReferer('data:text/html,<script>alert(1)</script>'));
        $this->assertNull($logger->logReferer("https://example.com/\r\nX-Injected: 1"));

        $INPUT->set('p', 'start');
        $INPUT->set('ol', 'javascript:alert(1)');
        $logger->logOutgoing();
        $INPUT->set('ol', 'data:text/html,hi');
        $logger->logOutgoing();

        $count = (int)$this->helper->getDB()->queryValue('SELECT COUNT(*) FROM outlinks');
        $this->assertSame(0, $count);
    }

    public function testResolveIpSkipsPrivateReservedAndInvalidIps(): void
    {
        $mockHttp = $this->createMock(\dokuwiki\HTTP\DokuHTTPClient::class);
        $mockHttp->expects($this->never())->method('get');
        $this->helper->httpClient = $mockHttp;

        foreach (['127.0.0.1', '10.0.0.5', '192.168.1.1', '::1', '0.0.0.0'] as $privateIp) {
            $this->assertSame([], $this->helper->resolveIP($privateIp), "Failed for $privateIp");
        }

        $this->expectException(\dokuwiki\plugin\statistics\IpResolverException::class);
        $this->helper->resolveIP("8.8.8.8&foo=1\r\nX-Test: 1");
    }

    public function testResolveIpConfiguresHardenedHttpClientAndEncodesIpv6(): void
    {
        $ipv6 = '2001:4860:4860::8888';
        $mockHttp = $this->createMock(\dokuwiki\HTTP\DokuHTTPClient::class);
        $mockHttp->expects($this->once())
            ->method('get')
            ->with('http://geoip/lookup/city?ip=' . rawurlencode($ipv6))
            ->willReturn(json_encode(['Country' => ['Code' => 'US', 'Names' => ['en' => 'United States']]]));

        $this->helper->httpClient = $mockHttp;
        $data = $this->helper->resolveIP($ipv6);

        $this->assertSame('US', $data['Country']['Code']);
        $this->assertSame(2, $mockHttp->timeout);
        $this->assertSame('', $mockHttp->proxy_host);
        $this->assertSame(0, $mockHttp->max_redirect);
        $this->assertSame(65536, $mockHttp->max_bodysize);
    }

    public function testLogIpDoesNotCacheTransientGeoipFailure(): void
    {
        global $INPUT;
        $ip = '1.1.1.1';
        $_SERVER['REMOTE_ADDR'] = $ip;
        $this->helper->getDB()->exec('DELETE FROM iplocation WHERE ip = ?', [$ip]);

        $mockHttp = $this->createMock(\dokuwiki\HTTP\DokuHTTPClient::class);
        $mockHttp->expects($this->once())->method('get')->willReturn(false);
        $this->helper->httpClient = $mockHttp;

        $logger = new Logger($this->helper);
        // Simulate dispatch.php: logIp() outside tx, then logPageView() inside tx
        $this->assertSame($ip, $logger->logIp());
        $INPUT->set('p', 'start');
        $INPUT->set('r', '');
        $logger->begin();
        $logger->logPageView();
        $logger->end();

        $row = $this->helper->getDB()->queryRecord('SELECT * FROM iplocation WHERE ip = ?', [$ip]);
        $this->assertNull($row, 'Transient geoip failure must not be cached for 30 days');
    }

    public function testLogIpMemoizesOutsideTransactionAndHotPathsSkipGeoip(): void
    {
        global $INPUT;
        $ip = '9.9.9.9';
        $_SERVER['REMOTE_ADDR'] = $ip;
        $this->helper->getDB()->exec('DELETE FROM iplocation WHERE ip = ?', [$ip]);

        $mockHttp = $this->createMock(\dokuwiki\HTTP\DokuHTTPClient::class);
        $mockHttp->expects($this->once())
            ->method('get')
            ->with('http://geoip/lookup/city?ip=' . $ip)
            ->willReturn(json_encode(['Country' => ['Code' => 'CH', 'Names' => ['en' => 'Switzerland']]]));
        $this->helper->httpClient = $mockHttp;

        $logger = new Logger($this->helper);
        // Simulate dispatch.php calling logIp() outside the SQLite transaction
        $logger->logIp();
        $INPUT->set('p', 'start');
        $INPUT->set('r', '');
        $logger->begin();
        $logger->logPageView();
        $logger->end();

        // Hot-path loggers on a fresh uncached IP must NOT make any HTTP call
        $freshIp = '8.8.4.4';
        $_SERVER['REMOTE_ADDR'] = $freshIp;
        $this->helper->getDB()->exec('DELETE FROM iplocation WHERE ip = ?', [$freshIp]);
        $mockHttp2 = $this->createMock(\dokuwiki\HTTP\DokuHTTPClient::class);
        $mockHttp2->expects($this->never())->method('get');
        $this->helper->httpClient = $mockHttp2;

        $logger2 = new Logger($this->helper);
        $logger2->logMedia('wiki:logo.png', 'image/png', true, 123);
        $logger2->logEdit('start', 'E');
        $logger2->logSearch('dokuwiki', ['dokuwiki']);
    }

    public function testLogLoginRespectsAnonips(): void
    {
        global $conf;
        $conf['plugin']['statistics']['anonips'] = 1;
        $ip = '203.0.113.10';
        $_SERVER['REMOTE_ADDR'] = $ip;
        $this->helper->getDB()->exec('DELETE FROM logins');

        $logger = new Logger($this->helper);
        $logger->logLogin('l', 'alice');

        $storedIp = $this->helper->getDB()->queryValue('SELECT ip FROM logins WHERE user = ?', ['alice']);
        $this->assertNotSame($ip, $storedIp);
        $this->assertSame(md5($ip . strrev($ip)), $storedIp);
    }

    public function testInitSessionValidatesPlgstatsCookieFormat(): void
    {
        global $INPUT;
        $action = plugin_load('action', 'statistics');
        $session = $this->helper->getSession();
        $session->open();
        $session->set('uid', null);
        $session->set('id', null);

        $_COOKIE[\dokuwiki\PrefCookie::COOKIENAME] = 'plgstats#not-a-valid-hex-cookie!!!';
        $INPUT->server->set('HTTP_USER_AGENT', self::USER_AGENT);

        $action->initSession();

        $uid = $session->get('uid');
        $this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', (string)$uid);
        $this->assertNotSame('not-a-valid-hex-cookie!!!', $uid);
        unset($_COOKIE[\dokuwiki\PrefCookie::COOKIENAME]);
    }

    public function testInitSessionNoopsUnderNosession(): void
    {
        // Execute initSession() in an isolated PHP process with NOSESSION defined
        $dokuInc = var_export(DOKU_INC, true);
        $script = <<<PHP
define('DOKU_INC', {$dokuInc});
define('NOSESSION', true);
require_once DOKU_INC . 'inc/init.php';
\$action = plugin_load('action', 'statistics');
\$action->initSession();
\$hlp = plugin_load('helper', 'statistics');
echo json_encode([
    'uid' => \$hlp->getSession()->get('uid'),
    'cookie' => \$_COOKIE[\\dokuwiki\\PrefCookie::COOKIENAME] ?? null,
]);
PHP;
        $cmd = escapeshellarg(PHP_BINARY) . ' -d display_errors=stderr -r ' . escapeshellarg($script);
        $out = shell_exec($cmd);
        $data = json_decode((string)$out, true);

        $this->assertIsArray($data, 'Subprocess output: ' . (string)$out);
        $this->assertNull($data['uid'], 'initSession() must not populate session under NOSESSION');
        $this->assertNull($data['cookie'], 'initSession() must not set DOKU_PREFS cookie under NOSESSION');
    }

    public function testLoggerCapsOversizedInputs(): void
    {
        global $INPUT;
        $longUa = self::USER_AGENT . ' ' . str_repeat('A', 2000);
        $_SERVER['HTTP_USER_AGENT'] = $longUa;
        $INPUT->server->set('HTTP_USER_AGENT', $longUa);

        $longRef = 'https://example.com/' . str_repeat('r', 3000);
        $longOut = 'https://example.com/' . str_repeat('o', 3000);
        $longCamp = str_repeat('c', 500);
        $longPage = str_repeat('p', 500);

        $INPUT->set('utm_campaign', $longCamp);
        $INPUT->set('utm_source', '');
        $INPUT->set('utm_medium', '');
        $INPUT->set('p', $longPage);
        $INPUT->set('r', $longRef);
        $INPUT->set('ol', $longOut);
        $_SERVER['REMOTE_ADDR'] = '127.0.0.1';

        $logger = new Logger($this->helper);
        $logger->begin();
        $logger->logPageView();
        $logger->logOutgoing();
        $logger->end();

        $db = $this->helper->getDB();
        $ua = (string)$db->queryValue('SELECT ua FROM sessions WHERE session = ?', ['fedcba9876543210fedcba9876543210']);
        $ref = (string)$db->queryValue('SELECT url FROM referers ORDER BY id DESC LIMIT 1');
        $out = (string)$db->queryValue('SELECT link FROM outlinks ORDER BY dt DESC LIMIT 1');
        $camp = (string)$db->queryValue('SELECT campaign FROM campaigns WHERE session = ?', ['fedcba9876543210fedcba9876543210']);
        $page = (string)$db->queryValue('SELECT page FROM pageviews ORDER BY dt DESC LIMIT 1');

        $this->assertLessThanOrEqual(512, strlen($ua));
        $this->assertLessThanOrEqual(2048, strlen($ref));
        $this->assertLessThanOrEqual(2048, strlen($out));
        $this->assertLessThanOrEqual(255, strlen($camp));
        $this->assertLessThanOrEqual(255, strlen($page));
    }

    public function testLoggerCachesParsedUserAgentInSession(): void
    {
        $session = $this->helper->getSession();
        $session->open();
        $session->set('ua_parsed', null);
        $freshSessionId = '11111111111111111111111111111111';
        $session->set('id', $freshSessionId);
        $this->helper->getDB()->exec('DELETE FROM sessions WHERE session = ?', [$freshSessionId]);

        // First construction parses and caches UA metadata in session
        $logger1 = new Logger($this->helper);
        $cached = $session->get('ua_parsed');
        $this->assertIsArray($cached);
        $this->assertSame(self::USER_AGENT, $cached['agent'] ?? null);
        $this->assertFalse($cached['bot'] ?? true);

        // Verify cached values are reused on subsequent Logger instantiation
        $session->set('ua_parsed', [
            'agent' => self::USER_AGENT,
            'type' => 'browser',
            'name' => 'CachedBrowser',
            'version' => '99',
            'platform' => 'CachedOS',
            'bot' => false,
        ]);
        $logger2 = new Logger($this->helper);
        $logger2->begin();
        $logger2->end();

        $row = $this->helper->getDB()->queryRecord(
            'SELECT ua_info, ua_ver, os FROM sessions WHERE session = ?',
            [$freshSessionId]
        );
        $this->assertSame('CachedBrowser', $row['ua_info']);
        $this->assertSame('99', $row['ua_ver']);
        $this->assertSame('CachedOS', $row['os']);
    }

    public function testSchemaUpdate0006CreatesMissingIndexes(): void
    {
        $db = $this->helper->getDB();
        $indexes = array_column(
            $db->queryAll("SELECT name FROM sqlite_master WHERE type = 'index'"),
            'name'
        );

        $this->assertContains('idx_audit_ip', $indexes);
        $this->assertContains('idx_session_end', $indexes);
        $this->assertContains('idx_iplocation_dt', $indexes);
    }

    public function testAuditUsersSupportsLightweightModeWithoutTopActions(): void
    {
        $log = $this->helper->getAuditLog();
        $this->helper->getDB()->exec('DELETE FROM audit');
        $now = time();
        $base = ['dt' => $now, 'facility' => 'f', 'ip' => '192.0.2.1', 'subject' => '', 'message' => 'm', 'details' => '', 'file' => '', 'line' => 0];
        $log->store($base + ['user' => 'alice', 'action' => 'a']);
        $log->store($base + ['user' => 'alice', 'action' => 'b']);
        $log->store($base + ['user' => '', 'action' => 'a']);

        $query = $this->helper->getQuery();
        $today = date('Y-m-d');
        $query->setTimeFrame($today, $today);
        $query->setPagination(0, 10);

        $rows = $query->auditusers(false);
        $this->assertCount(2, $rows);
        $this->assertSame('alice', $rows[0]['audituser']);
        $this->assertArrayNotHasKey('topactions', $rows[0]);
        $this->assertSame(\dokuwiki\plugin\statistics\Query::ANONYMOUS, $rows[1]['audituser']);
    }

    public function testAuditRecordCapsMetadataAndPreservesValidUtf8(): void
    {
        $longUtf8 = str_repeat('中', 400); // 1200 bytes > MAX_MESSAGE (1000)
        $row = \dokuwiki\plugin\statistics\AuditRecord::fromLogEvent([
            'datetime' => time(),
            'facility' => str_repeat('f', 200) . "\nline2",
            'message' => $longUtf8,
            'details' => [
                'user' => str_repeat('u', 300) . "\r\ninjected",
                'ip' => str_repeat('1', 200) . "\n",
                'action' => str_repeat('a', 300) . "\tbad",
                'id' => str_repeat('s', 500) . "\n",
            ],
            'file' => str_repeat('p', 500) . "\n",
            'line' => 42,
        ]);

        $this->assertLessThanOrEqual(64, strlen($row['facility']));
        $this->assertLessThanOrEqual(128, strlen($row['user']));
        $this->assertLessThanOrEqual(64, strlen($row['ip']));
        $this->assertLessThanOrEqual(128, strlen($row['action']));
        $this->assertLessThanOrEqual(255, strlen($row['subject']));
        $this->assertLessThanOrEqual(255, strlen($row['file']));
        $this->assertStringNotContainsString("\n", $row['facility'] . $row['user'] . $row['action'] . $row['subject']);
        $this->assertTrue(mb_check_encoding($row['message'], 'UTF-8'));
    }

    public function testStatisticsGraphSumUpPieChartInitializesOtherAndHandlesInvalidUtf8(): void
    {
        $db = $this->helper->getDB();
        $db->exec('DELETE FROM pageviews');
        $db->exec('DELETE FROM iplocation');
        foreach (["Bad\xC3\x28", 'A', 'B', 'C', 'D', 'E'] as $idx => $country) {
            $ip = '198.51.100.' . ($idx + 1);
            $code = 'C' . $idx;
            $db->exec(
                "INSERT INTO iplocation (ip, country, code, city, host, dt) VALUES (?, ?, ?, '', '', CURRENT_TIMESTAMP)",
                $ip,
                $country,
                $code
            );
            $db->exec(
                "INSERT INTO pageviews (dt, page, ip, screen_x, screen_y, view_x, view_y, session) VALUES (CURRENT_TIMESTAMP, 'start', ?, 0, 0, 0, 0, ?)",
                $ip,
                'sess_' . $idx
            );
        }

        $today = date('Y-m-d');
        $this->helper->getQuery()->setTimeFrame($today, $today);
        $graph = new \dokuwiki\plugin\statistics\StatisticsGraph($this->helper, $today, $today, 300, 300);

        ob_start();
        $graph->countries();
        $html = ob_get_clean();

        $this->assertMatchesRegularExpression('/data="\{[^"]+\}"/', $html);
        $this->assertStringContainsString('other', $html);
    }

    public function testSearchEnginesIgnoresArrayQueryParams(): void
    {
        $se = new \dokuwiki\plugin\statistics\SearchEngines('https://www.google.com/search?q[]=foo&q[]=bar');
        $this->assertSame('google', $se->getEngine());
        $this->assertNull($se->getQuery());

        $seGeneric = new \dokuwiki\plugin\statistics\SearchEngines('https://example.org/?search[]=baz');
        $this->assertNull($seGeneric->getEngine());
        $this->assertNull($seGeneric->getQuery());
    }

    public function testLogMediaHandlesMimeWithoutSlash(): void
    {
        $this->helper->getDB()->exec('DELETE FROM media');
        $logger = new Logger($this->helper);
        $logger->logMedia('wiki:blob.bin', 'octet-stream', false, 42);

        $row = $this->helper->getDB()->queryRecord('SELECT mime1, mime2 FROM media ORDER BY dt DESC LIMIT 1');
        $this->assertSame('octet-stream', $row['mime1']);
        $this->assertSame('', $row['mime2']);
    }

    public function testRetentionPrunesOrphanedSearchwordsAndCampaigns(): void
    {
        global $conf;
        $conf['plugin']['statistics']['retention'] = 30;
        $conf['plugin']['statistics']['audit_retention'] = 0;

        $db = $this->helper->getDB();
        $db->exec('DELETE FROM searchwords');
        $db->exec('DELETE FROM search');
        $db->exec('DELETE FROM campaigns');
        $db->exec('DELETE FROM sessions');
        @unlink(getCacheName('statistics_retention', '.statistics-retention'));

        $oldSid = $db->exec("INSERT INTO search (dt, ip, session, query) VALUES (datetime('now', '-40 days'), '', 'old_s', 'old')");
        $newSid = $db->exec("INSERT INTO search (dt, ip, session, query) VALUES (CURRENT_TIMESTAMP, '', 'new_s', 'new')");
        $db->exec('INSERT INTO searchwords (sid, word) VALUES (?, ?)', $oldSid, 'oldword');
        $db->exec('INSERT INTO searchwords (sid, word) VALUES (?, ?)', $newSid, 'newword');

        $db->exec("INSERT INTO sessions (session, dt, end, uid, ua, ua_info, ua_type, ua_ver, os) VALUES ('old_s', datetime('now', '-40 days'), datetime('now', '-40 days'), 'u1', '', '', 'browser', '0', '')");
        $db->exec("INSERT INTO sessions (session, dt, end, uid, ua, ua_info, ua_type, ua_ver, os) VALUES ('new_s', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'u1', '', '', 'browser', '0', '')");
        $db->exec("INSERT INTO campaigns (session, campaign, source, medium) VALUES ('old_s', 'oldcamp', 's', 'm')");
        $db->exec("INSERT INTO campaigns (session, campaign, source, medium) VALUES ('new_s', 'newcamp', 's', 'm')");

        ob_start();
        $data = null;
        $event = new \dokuwiki\Extension\Event('INDEXER_TASKS_RUN', $data);
        plugin_load('action', 'statistics')->retention($event, null);
        ob_end_clean();

        $words = array_column($db->queryAll('SELECT word FROM searchwords'), 'word');
        $camps = array_column($db->queryAll('SELECT campaign FROM campaigns'), 'campaign');

        $this->assertSame(['newword'], $words);
        $this->assertSame(['newcamp'], $camps);
    }

    public function testActionHooksSwallowDatabaseExceptions(): void
    {
        $db = $this->helper->getDB();
        // Temporarily rename media table to force a DB error inside logmedia()
        $db->exec('ALTER TABLE media RENAME TO media_bak');
        try {
            $action = plugin_load('action', 'statistics');
            $data = [
                'status' => 200,
                'media' => 'wiki:logo.png',
                'mime' => 'image/png',
                'download' => false,
                'file' => __FILE__,
            ];
            $event = new \dokuwiki\Extension\Event('FETCH_MEDIA_STATUS', $data);
            $action->logmedia($event, null);
            $this->addToAssertionCount(1);
        } finally {
            $db->exec('ALTER TABLE media_bak RENAME TO media');
        }
    }

    public function testLoggerDoesNotReopenClosedSessionToWriteUaCache(): void
    {
        if (defined('NOSESSION')) {
            $this->markTestSkipped('NOSESSION is defined, there is no PHP session');
        }
        $session = $this->helper->getSession();
        $session->open();
        $session->set('ua_parsed', null);
        \dokuwiki\Session::getInstance()->close();

        // Simulate fetch.php / doku.php after session close (before headers sent)
        $logger = new Logger($this->helper);
        $this->assertInstanceOf(Logger::class, $logger);
        $this->assertNotSame(PHP_SESSION_ACTIVE, session_status());
        $this->assertNull($session->get('ua_parsed'), 'Logger must not reopen a closed session');
    }

    public function testNormalizeUserAgentConsistentAcrossUtf8Boundary(): void
    {
        global $INPUT;
        // 510 ASCII bytes + 3-byte UTF-8 char straddling byte 512
        $boundaryUa = str_repeat('X', 510) . '中' . 'tail';
        $_SERVER['HTTP_USER_AGENT'] = $boundaryUa;
        $INPUT->server->set('HTTP_USER_AGENT', $boundaryUa);

        $action = plugin_load('action', 'statistics');
        $action->initSession();

        $stored = (string)$this->helper->getSession()->get('user_agent');
        $this->assertTrue(mb_check_encoding($stored, 'UTF-8'));
        $this->assertSame(Logger::normalizeUserAgent($boundaryUa), $stored);
        $this->assertSame(510, strlen($stored));
    }

    public function testRetentionSkipsWhenLockedAndRollsBackOnDbError(): void
    {
        global $conf;
        $conf['plugin']['statistics']['retention'] = 30;
        $conf['plugin']['statistics']['audit_retention'] = 0;

        $touch = getCacheName('statistics_retention', '.statistics-retention');
        $lockFile = $touch . '.lock';
        @unlink($touch);
        io_makeFileDir($lockFile);

        // 1. Holding non-blocking flock must cause retention() to skip immediately
        $fp = fopen($lockFile, 'c+');
        $this->assertNotFalse($fp);
        $this->assertTrue(flock($fp, LOCK_EX | LOCK_NB));
        try {
            $db = $this->helper->getDB();
            $db->exec('DELETE FROM logins');
            $db->exec("INSERT INTO logins (dt, ip, user, type) VALUES (datetime('now', '-40 days'), '', 'u', 'l')");

            ob_start();
            $data = null;
            $event = new \dokuwiki\Extension\Event('INDEXER_TASKS_RUN', $data);
            plugin_load('action', 'statistics')->retention($event, null);
            ob_end_clean();

            $this->assertSame(1, (int)$db->queryValue('SELECT COUNT(*) FROM logins'), 'Locked retention must skip');
            $this->assertFileDoesNotExist($touch);
        } finally {
            flock($fp, LOCK_UN);
            fclose($fp);
        }

        // 2. Mid-transaction DB error must roll back earlier deletes and leave $touch absent
        $db = $this->helper->getDB();
        $db->exec('DELETE FROM edits');
        $db->exec("INSERT INTO edits (dt, page, type, ip, session) VALUES (datetime('now', '-40 days'), 'start', 'E', '', 's')");
        $db->exec('ALTER TABLE logins RENAME TO logins_bak');
        try {
            ob_start();
            $data = null;
            $event = new \dokuwiki\Extension\Event('INDEXER_TASKS_RUN', $data);
            plugin_load('action', 'statistics')->retention($event, null);
            ob_end_clean();

            $this->assertFalse($db->getPdo()->inTransaction(), 'Transaction must be rolled back on error');
            $this->assertSame(1, (int)$db->queryValue('SELECT COUNT(*) FROM edits'), 'Earlier DELETE must roll back');
            $this->assertFileDoesNotExist($touch, 'Touch file must not be written when retention fails');
        } finally {
            $db->exec('ALTER TABLE logins_bak RENAME TO logins');
        }
    }
}
