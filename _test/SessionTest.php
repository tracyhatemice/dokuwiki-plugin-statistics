<?php

namespace dokuwiki\plugin\statistics\test;

use action_plugin_statistics;
use dokuwiki\Debug\SessionDeprecationHandler;
use dokuwiki\Logger as CoreLogger;
use dokuwiki\plugin\statistics\IgnoreException;
use dokuwiki\plugin\statistics\Logger;
use dokuwiki\PrefCookie;
use dokuwiki\Session;
use DokuWikiTest;
use helper_plugin_statistics;

/**
 * Session management tests for the statistics plugin
 *
 * @group plugin_statistics
 * @group plugins
 */
class SessionTest extends DokuWikiTest
{
    protected $pluginsEnabled = ['statistics', 'sqlite'];

    protected const USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
        . 'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36';
    protected const OTHER_USER_AGENT = 'Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0';

    /** @var action_plugin_statistics */
    protected $action;

    /** @var helper_plugin_statistics */
    protected $helper;

    public function setUp(): void
    {
        parent::setUp();

        global $INPUT;

        $this->action = plugin_load('action', 'statistics');
        $this->helper = plugin_load('helper', 'statistics');

        $_SERVER['HTTP_USER_AGENT'] = self::USER_AGENT;
        $INPUT->server->set('HTTP_USER_AGENT', self::USER_AGENT);
        unset($_COOKIE[PrefCookie::COOKIENAME]);

        Session::getInstance()->open();
        $this->clearStatisticsSession();
        unset($_SESSION[DOKU_COOKIE]['statistics']);

        @unlink(CoreLogger::getInstance(CoreLogger::LOG_DEPRECATED)->getLogfile());
    }

    public function tearDown(): void
    {
        Session::getInstance()->open();
        $this->clearStatisticsSession();
        unset($_SESSION[DOKU_COOKIE]['statistics']);
        unset($_COOKIE[PrefCookie::COOKIENAME]);
        parent::tearDown();
    }

    protected function clearStatisticsSession(): void
    {
        $session = $this->helper->getSession();
        foreach (['time', 'user_agent', 'uid', 'id'] as $key) {
            $session->set($key, null);
        }
    }

    public function testInitSessionDoesNotTriggerSessionDeprecation(): void
    {
        $handler = new SessionDeprecationHandler();
        $this->setInaccessibleProperty($handler, 'stored', session_encode());
        @unlink(CoreLogger::getInstance(CoreLogger::LOG_DEPRECATED)->getLogfile());

        $this->action->initSession();

        $this->callInaccessibleMethod($handler, 'checkDirectChanges', []);

        $this->assertFileDoesNotExist(
            CoreLogger::getInstance(CoreLogger::LOG_DEPRECATED)->getLogfile(),
            'initSession() must write through dokuwiki\\Session without triggering deprecation logs'
        );
        $this->assertArrayNotHasKey('statistics', $_SESSION[DOKU_COOKIE] ?? []);
    }

    public function testInitSessionPopulatesPluginSessionAndLoggerReadsItAfterClose(): void
    {
        $this->action->initSession();

        $session = $this->helper->getSession();
        $uid = $session->get('uid');
        $id = $session->get('id');

        $this->assertIsString($uid);
        $this->assertNotSame('', $uid);
        $this->assertIsString($id);
        $this->assertNotSame('', $id);
        $this->assertSame(self::USER_AGENT, $session->get('user_agent'));

        // Simulate dispatch.php / doku.php closing the session before Logger runs
        Session::getInstance()->close();

        $logger = new Logger($this->helper);
        $logger->begin();
        $logger->end();

        $row = $this->helper->getDB()->queryRecord(
            'SELECT session, uid FROM sessions WHERE session = ?',
            [$id]
        );
        $this->assertNotNull($row);
        $this->assertSame($id, $row['session']);
        $this->assertSame($uid, $row['uid']);
    }

    public function testInitSessionPreservesIdWithinTimeoutAndSameUserAgent(): void
    {
        $this->action->initSession();

        $session = $this->helper->getSession();
        $firstId = $session->get('id');
        $firstUid = $session->get('uid');

        $this->assertIsString($firstId);
        $this->assertNotSame('', $firstId);
        $this->assertIsString($firstUid);
        $this->assertNotSame('', $firstUid);

        $this->action->initSession();

        $this->assertSame($firstId, $session->get('id'));
        $this->assertSame($firstUid, $session->get('uid'));
    }

    public function testInitSessionResetsIdWhenExpired(): void
    {
        $this->action->initSession();

        $session = $this->helper->getSession();
        $firstId = $session->get('id');
        $this->assertIsString($firstId);
        $this->assertNotSame('', $firstId);
        $session->set('time', time() - 60 * 15 - 1);

        $this->action->initSession();

        $newId = $session->get('id');
        $this->assertIsString($newId);
        $this->assertNotSame('', $newId);
        $this->assertNotSame($firstId, $newId);
        $this->assertGreaterThanOrEqual(time() - 5, $session->get('time'));
    }

    public function testInitSessionResetsIdWhenUserAgentChanges(): void
    {
        global $INPUT;

        $this->action->initSession();

        $session = $this->helper->getSession();
        $firstId = $session->get('id');
        $this->assertIsString($firstId);
        $this->assertNotSame('', $firstId);

        $_SERVER['HTTP_USER_AGENT'] = self::OTHER_USER_AGENT;
        $INPUT->server->set('HTTP_USER_AGENT', self::OTHER_USER_AGENT);

        $this->action->initSession();

        $newId = $session->get('id');
        $this->assertIsString($newId);
        $this->assertNotSame('', $newId);
        $this->assertNotSame($firstId, $newId);
        $this->assertSame(self::OTHER_USER_AGENT, $session->get('user_agent'));
    }

    public function testInitSessionWorksWhenSessionIsClosed(): void
    {
        if (defined('NOSESSION')) {
            $this->markTestSkipped('NOSESSION is defined, there is no PHP session');
        }

        Session::getInstance()->close();
        @unlink(CoreLogger::getInstance(CoreLogger::LOG_DEPRECATED)->getLogfile());

        $this->action->initSession();

        $this->assertSame(PHP_SESSION_NONE, session_status());
        $this->assertIsString($this->helper->getSession()->get('id'));
        $this->assertNotSame('', $this->helper->getSession()->get('id'));
        $this->assertIsString($this->helper->getSession()->get('uid'));
        $this->assertNotSame('', $this->helper->getSession()->get('uid'));
        $this->assertFileDoesNotExist(
            CoreLogger::getInstance(CoreLogger::LOG_DEPRECATED)->getLogfile()
        );
    }

    public function testLoggerThrowsWhenUidMissingFromSession(): void
    {
        $this->expectException(IgnoreException::class);
        $this->expectExceptionMessage('No user ID found');
        new Logger($this->helper);
    }

    public function testLoggerThrowsWhenSessionIdMissingFromSession(): void
    {
        $this->helper->getSession()->set('uid', 'test-uid');

        $this->expectException(IgnoreException::class);
        $this->expectExceptionMessage('No session ID found');
        new Logger($this->helper);
    }
}
