<?php

namespace dokuwiki\plugin\statistics;

use dokuwiki\Logger;
use dokuwiki\plugin\sqlite\SQLiteDB;
use helper_plugin_statistics;

/**
 * This class defines a bunch of SQL queries to fetch various statistics from the database
 */
class Query
{
    protected helper_plugin_statistics $hlp;
    protected SQLiteDB $db;
    protected string $from;
    protected string $to;
    protected string $limit = '';
    protected string $tz = 'localtime';
    /** @var string modifier that converts a local time back to how dt is stored (inverse of $tz) */
    protected string $tzInv = 'utc';

    /**
     * @param helper_plugin_statistics $hlp
     */
    public function __construct(helper_plugin_statistics $hlp)
    {
        $this->hlp = $hlp;
        $this->db = $hlp->getDB();
        $today = date('Y-m-d');
        $this->setTimeFrame($today, $today);
        $this->setPagination(0, 20);
    }

    /**
     * Set the time frame for all queries
     *
     * @param string $from The start date as YYYY-MM-DD
     * @param string $to The end date as YYYY-MM-DD
     */
    public function setTimeFrame(string $from, string $to): void
    {
        try {
            $from = new \DateTime($from);
            $to = new \DateTime($to);
        } catch (\Exception) {
            $from = new \DateTime();
            $to = new \DateTime();
        }
        $from->setTime(0, 0);
        $to->setTime(23, 59, 59);

        $this->from = $from->format('Y-m-d H:i:s');
        $this->to = $to->format('Y-m-d H:i:s');

        $this->setTimezone();
    }

    /**
     * Return the normalized start date (YYYY-MM-DD)
     */
    public function getFromDate(): string
    {
        return substr($this->from, 0, 10);
    }

    /**
     * Return the normalized end date (YYYY-MM-DD)
     */
    public function getToDate(): string
    {
        return substr($this->to, 0, 10);
    }

    /**
     * Force configured timezone.
     * This is useful if you cannot set localtime on the server.
     *
     * @return void
     */
    public function setTimezone()
    {
        $timezoneId = $this->hlp->getConf('timezone');
        if (!$timezoneId || !in_array($timezoneId, \DateTimeZone::listIdentifiers())) return;

        try {
            $dateTime = new \DateTime($this->from, new \DateTimeZone($timezoneId));
            $this->tz = $dateTime->format('P');
            $this->tzInv = ($this->tz[0] === '-' ? '+' : '-') . substr($this->tz, 1);
        } catch (\Exception $e) {
            Logger::error($e->getMessage());
        }
    }

    /**
     * Set the pagination settings for some queries
     *
     * @param int $start The start offset
     * @param int $limit The number of results. If one more is returned, there is another page
     * @return void
     */
    public function setPagination(int $start, int $limit)
    {
        // when a limit is set, one more is fetched to indicate when a next page exists
        if ($limit) $limit += 1;

        if ($limit) {
            $this->limit = " LIMIT $start,$limit";
        } elseif ($start) {
            $this->limit = " OFFSET $start";
        }
    }

    /**
     * Return some aggregated statistics
     */
    public function aggregate(): array
    {
        // init some values that might not be set
        $data = [
            'referers' => 0, // total number of (external) referrers
            'external' => 0, // external referrers
            'search' => 0, // search engine referrers
            'direct' => 0, // direct referrers
            'internal' => 0, // internal referrers
            'bouncerate' => 0,
            'newvisitors' => 0,
        ];

        // Count referrer types by joining with referers table
        $sql = "SELECT
                    CASE
                        WHEN R.engine IS NOT NULL THEN 'search'
                        WHEN R.url = '' THEN 'direct'
                        WHEN R.url IS NOT NULL THEN 'external'
                        ELSE 'internal'
                    END as ref_type,
                    COUNT(*) as cnt
                  FROM pageviews as P
                  LEFT JOIN referers as R ON P.ref_id = R.id
                  LEFT JOIN sessions as S ON P.session = S.session
                 WHERE P.dt >= DATETIME(?, ?) AND P.dt <= DATETIME(?, ?)
                   AND S.ua_type = 'browser'
              GROUP BY ref_type";
        $result = $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);

        foreach ($result as $row) {
            if ($row['ref_type'] == 'search') {
                $data['search'] = $row['cnt'];
                $data['referers'] += $row['cnt'];
            }
            if ($row['ref_type'] == 'direct') {
                $data['direct'] = $row['cnt'];
                $data['referers'] += $row['cnt'];
            }
            if ($row['ref_type'] == 'external') {
                $data['external'] = $row['cnt'];
                $data['referers'] += $row['cnt'];
            }
            if ($row['ref_type'] == 'internal') {
                $data['internal'] = $row['cnt'];
            }
        }

        // general user and session info
        $sql = "SELECT COUNT(DISTINCT P.session) as sessions,
                       COUNT(P.session) as views,
                       COUNT(DISTINCT S.user) as users,
                       COUNT(DISTINCT S.uid) as visitors,
                       DATETIME(MAX(P.dt), ?) as last
                  FROM pageviews as P
                  LEFT JOIN sessions as S ON P.session = S.session
                 WHERE P.dt >= DATETIME(?, ?) AND P.dt <= DATETIME(?, ?)
                   AND S.ua_type = 'browser'";
        $result = $this->db->queryRecord($sql, [$this->tz, $this->from, $this->tzInv, $this->to, $this->tzInv]);

        $data['users'] = $result['users'];
        $data['sessions'] = $result['sessions'];
        $data['pageviews'] = $result['views'];
        $data['visitors'] = $result['visitors'];
        $data['last'] = $result['last'];

        // calculate bounce rate (sessions with only 1 page view)
        if ($data['sessions']) {
            $sql = "SELECT COUNT(*) as cnt
                      FROM (
                          SELECT P.session, COUNT(*) as views
                            FROM pageviews as P
                            LEFT JOIN sessions as S ON P.session = S.session
                           WHERE P.dt >= DATETIME(?, ?) AND P.dt <= DATETIME(?, ?)
                             AND S.ua_type = 'browser'
                        GROUP BY P.session
                          HAVING views = 1
                      )";
            $count = $this->db->queryValue($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
            $data['bouncerate'] = $count * 100 / $data['sessions'];
            $data['newvisitors'] = $count * 100 / $data['sessions'];
        }

        // calculate avg. number of views per session
        $sql = "SELECT AVG(views) as cnt
                  FROM (
                      SELECT P.session, COUNT(*) as views
                        FROM pageviews as P
                        LEFT JOIN sessions as S ON P.session = S.session
                       WHERE P.dt >= DATETIME(?, ?) AND P.dt <= DATETIME(?, ?)
                         AND S.ua_type = 'browser'
                    GROUP BY P.session
                  )";
        $data['avgpages'] = $this->db->queryValue($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);

        // average time spent on the site
        $sql = "SELECT AVG((unixepoch(end) - unixepoch(dt)) / 60) as time
                  FROM sessions as S
                 WHERE S.dt != S.end
                   AND S.dt >= DATETIME(?, ?) AND S.dt <= DATETIME(?, ?)
                   AND S.ua_type = 'browser'";
        $data['timespent'] = $this->db->queryValue($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);

        // logins
        $sql = "SELECT COUNT(*) as logins
                  FROM logins as A
                 WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?)
                   AND (type = 'l' OR type = 'p')";
        $data['logins'] = $this->db->queryValue($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);

        // registrations
        $sql = "SELECT COUNT(*) as registrations
                  FROM logins as A
                 WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?)
                   AND type = 'C'";
        $data['registrations'] = $this->db->queryValue($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);

        // current users (based on recent sessions)
        $sql = "SELECT COUNT(DISTINCT uid) as current
                  FROM sessions
                 WHERE end >= datetime('now', '-10 minutes')";
        $data['current'] = $this->db->queryValue($sql);

        return $data;
    }


    /**
     * Return some trend data about visits and edits in the wiki
     *
     * @param bool $hours Use hour resolution rather than days
     * @return array
     */
    public function dashboardviews(bool $hours = false): array
    {
        if ($hours) {
            $TIME = "strftime('%H', DATETIME(P.dt, '$this->tz'))";
        } else {
            $TIME = "DATE(DATETIME(P.dt, '$this->tz'))";
        }

        $data = [];

        // access trends
        $sql = "SELECT $TIME as time,
                       COUNT(DISTINCT P.session) as sessions,
                       COUNT(P.session) as pageviews,
                       COUNT(DISTINCT S.uid) as visitors
                  FROM pageviews as P
                  LEFT JOIN sessions as S ON P.session = S.session
                 WHERE P.dt >= DATETIME(?, ?) AND P.dt <= DATETIME(?, ?)
                   AND S.ua_type = 'browser'
              GROUP BY $TIME
              ORDER BY time";
        $result = $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
        foreach ($result as $row) {
            $data[$row['time']]['sessions'] = $row['sessions'];
            $data[$row['time']]['pageviews'] = $row['pageviews'];
            $data[$row['time']]['visitors'] = $row['visitors'];
        }
        return $data;
    }

    /**
     * @param bool $hours Use hour resolution rather than days
     * @return array
     */
    public function dashboardwiki(bool $hours = false): array
    {
        if ($hours) {
            $TIME = "strftime('%H', DATETIME(dt, '$this->tz'))";
        } else {
            $TIME = "DATE(DATETIME(dt, '$this->tz'))";
        }

        $data = [];

        // edit trends
        foreach (['E', 'C', 'D'] as $type) {
            $sql = "SELECT $TIME as time,
                           COUNT(*) as cnt
                      FROM edits as A
                     WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?)
                       AND type = '$type'
                  GROUP BY $TIME
                  ORDER BY time";
            $result = $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
            foreach ($result as $row) {
                $data[$row['time']][$type] = $row['cnt'];
            }
        }
        ksort($data);
        return $data;
    }

    /**
     * @param string $info Which type of history to select (FIXME which ones are there?)
     * @param string $interval Group data by this interval (days, weeks, months)
     * @return array
     */
    public function history(string $info, string $interval = 'day'): array
    {
        if ($interval == 'weeks') {
            $TIME = "strftime('%Y', DATETIME(dt, '$this->tz')), strftime('%W', DATETIME(dt, '$this->tz'))";
        } elseif ($interval == 'months') {
            $TIME = "strftime('%Y-%m', DATETIME(dt, '$this->tz'))";
        } else {
            $TIME = "strftime('%d-%m', DATETIME(dt, '$this->tz'))";
        }

        $mod = 1;
        if ($info == 'media_size' || $info == 'page_size') {
            $mod = 1024 * 1024;
        }

        $sql = "SELECT $TIME as time,
                       AVG(value)/$mod as cnt
                  FROM history as A
                 WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?)
                   AND info = ?
                  GROUP BY $TIME
                  ORDER BY $TIME";

        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv, $info]);
    }

    /**
     * @return array
     */
    public function searchengines(): array
    {
        $sql = "SELECT COUNT(*) as cnt, R.engine
                  FROM pageviews as P,
                       referers as R
                 WHERE P.dt >= DATETIME(?, ?) AND P.dt <= DATETIME(?, ?)
                   AND P.ref_id = R.id
                   AND R.engine != ''
              GROUP BY R.engine
              ORDER BY cnt DESC, R.engine" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function internalsearchphrases(): array
    {
        $sql = "SELECT COUNT(*) as cnt, query, query as ilookup
                  FROM search
                 WHERE dt >= DATETIME(?, ?) AND dt <= DATETIME(?, ?)
              GROUP BY query
              ORDER BY cnt DESC, query" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function internalsearchwords(): array
    {
        $sql = "SELECT COUNT(*) as cnt, SW.word, SW.word as ilookup
                  FROM search as S,
                       searchwords as SW
                 WHERE S.dt >= DATETIME(?, ?) AND S.dt <= DATETIME(?, ?)
                   AND S.id = SW.sid
              GROUP BY SW.word
              ORDER BY cnt DESC, SW.word" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function outlinks(): array
    {
        $sql = "SELECT COUNT(*) as cnt, link as url
                  FROM outlinks as A
                 WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?)
              GROUP BY link
              ORDER BY cnt DESC, link" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function pages(): array
    {
        $sql = "SELECT COUNT(*) as cnt, P.page
                  FROM pageviews as P,
                       sessions as S
                 WHERE P.dt >= DATETIME(?, ?) AND P.dt <= DATETIME(?, ?)
                   AND P.session = S.session
                   AND S.ua_type = 'browser'
              GROUP BY P.page
              ORDER BY cnt DESC, P.page" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function edits(): array
    {
        $sql = "SELECT COUNT(*) as cnt, page
                  FROM edits as A
                 WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?)
              GROUP BY page
              ORDER BY cnt DESC, page" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function images(): array
    {
        $sql = "SELECT COUNT(*) as cnt, media, SUM(size) as filesize
                  FROM media as A
                 WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?)
                   AND mime1 = 'image'
              GROUP BY media
              ORDER BY cnt DESC, media" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function imagessum(): array
    {
        $sql = "SELECT COUNT(*) as cnt, SUM(size) as filesize
                  FROM media as A
                 WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?)
                   AND mime1 = 'image'";
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function downloads(): array
    {
        $sql = "SELECT COUNT(*) as cnt, media, SUM(size) as filesize
                  FROM media as A
                 WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?)
                   AND mime1 != 'image'
              GROUP BY media
              ORDER BY cnt DESC, media" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function downloadssum(): array
    {
        $sql = "SELECT COUNT(*) as cnt, SUM(size) as filesize
                  FROM media as A
                 WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?)
                   AND mime1 != 'image'";
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function referer(): array
    {
        $sql = "SELECT COUNT(*) as cnt, R.url
                  FROM pageviews as P
                  LEFT JOIN sessions as S ON P.session = S.session
                  LEFT JOIN referers as R ON P.ref_id = R.id
                 WHERE P.dt >= DATETIME(?, ?) AND P.dt <= DATETIME(?, ?)
                   AND S.ua_type = 'browser'
                   AND R.url IS NOT NULL
                   AND R.url != ''
                   AND R.engine IS NULL
              GROUP BY R.url
              ORDER BY cnt DESC, R.url" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function newreferer(): array
    {
        $sql = "SELECT COUNT(*) as cnt, R.url
                  FROM pageviews as P
                  LEFT JOIN sessions as S ON P.session = S.session
                  LEFT JOIN referers as R ON P.ref_id = R.id
                 WHERE P.dt >= DATETIME(?, ?) AND P.dt <= DATETIME(?, ?)
                   AND S.ua_type = 'browser'
                   AND R.url IS NOT NULL
                   AND R.url != ''
                   AND R.engine IS NULL
                   AND R.dt >= DATETIME(?, ?)
              GROUP BY R.url
              ORDER BY cnt DESC, R.url" .
            $this->limit;
        return $this->db->queryAll(
            $sql,
            [$this->from, $this->tzInv, $this->to, $this->tzInv, $this->from, $this->tzInv]
        );
    }

    /**
     * @return array
     */
    public function campaigns(): array
    {
        $sql = "SELECT COUNT(*) as cnt, C.campaign
                  FROM campaigns as C,
                       sessions as S
                 WHERE S.dt >= DATETIME(?, ?) AND S.dt <= DATETIME(?, ?)
                   AND S.session = C.session
              GROUP BY C.campaign
              ORDER BY cnt DESC, C.campaign" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function source(): array
    {
        $sql = "SELECT COUNT(*) as cnt, C.campaign || ' ' || C.source AS campaign
                  FROM campaigns as C,
                       sessions as S
                 WHERE S.dt >= DATETIME(?, ?) AND S.dt <= DATETIME(?, ?)
                   AND S.session = C.session
                   AND C.source IS NOT NULL
              GROUP BY C.campaign, C.source
              ORDER BY cnt DESC, C.campaign" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function medium(): array
    {
        $sql = "SELECT COUNT(*) as cnt, C.campaign || ' ' || C.medium AS campaign
                  FROM campaigns as C,
                       sessions as S
                 WHERE S.dt >= DATETIME(?, ?) AND S.dt <= DATETIME(?, ?)
                   AND S.session = C.session
                   AND C.medium IS NOT NULL
              GROUP BY C.campaign, C.medium
              ORDER BY cnt DESC, C.campaign" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }


    /**
     * @return array
     */
    public function countries(): array
    {
        $sql = "SELECT COUNT(DISTINCT P.session) as cnt, I.country
                  FROM pageviews as P,
                       iplocation as I
                 WHERE P.dt >= DATETIME(?, ?) AND P.dt <= DATETIME(?, ?)
                   AND P.ip = I.ip
                   AND I.country != ''
              GROUP BY I.code
              ORDER BY cnt DESC, I.country" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @param bool $ext return extended information
     * @return array
     */
    public function browsers(bool $ext = false): array
    {
        if ($ext) {
            $sel = 'S.ua_info as browser, S.ua_ver';
            $grp = 'S.ua_info, S.ua_ver';
        } else {
            $sel = 'S.ua_info as browser';
            $grp = 'S.ua_info';
        }

        $sql = "SELECT COUNT(DISTINCT S.session) as cnt, $sel
                  FROM sessions as S
                 WHERE S.dt >= DATETIME(?, ?) AND S.dt <= DATETIME(?, ?)
                   AND S.ua_type = 'browser'
              GROUP BY $grp
              ORDER BY cnt DESC, S.ua_info" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function os(): array
    {
        $sql = "SELECT COUNT(DISTINCT S.session) as cnt, S.os
                  FROM sessions as S
                 WHERE S.dt >= DATETIME(?, ?) AND S.dt <= DATETIME(?, ?)
                   AND S.ua_type = 'browser'
              GROUP BY S.os
              ORDER BY cnt DESC, S.os" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function topdomain(): array
    {
        $sql = "SELECT COUNT(*) as cnt, U.domain
                  FROM pageviews as P,
                       sessions as S,
                       users as U
                 WHERE P.dt >= DATETIME(?, ?) AND P.dt <= DATETIME(?, ?)
                   AND P.session = S.session
                   AND S.user = U.user
                   AND S.ua_type = 'browser'
                   AND S.user IS NOT NULL
              GROUP BY U.domain
              ORDER BY cnt DESC, U.domain" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function topuser(): array
    {
        $sql = "SELECT COUNT(*) as cnt, S.user
                  FROM pageviews as P,
                       sessions as S
                 WHERE P.dt >= DATETIME(?, ?) AND P.dt <= DATETIME(?, ?)
                   AND P.session = S.session
                   AND S.ua_type = 'browser'
                   AND S.user IS NOT NULL
              GROUP BY S.user
              ORDER BY cnt DESC, S.user" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function topeditor(): array
    {
        $sql = "SELECT COUNT(*) as cnt, user
                  FROM edits as E,
                       sessions as S
                 WHERE E.dt >= DATETIME(?, ?) AND E.dt <= DATETIME(?, ?)
                   AND E.session = S.session
                   AND S.user IS NOT NULL
              GROUP BY user
              ORDER BY cnt DESC, user" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function topgroup(): array
    {
        $sql = "SELECT COUNT(*) as cnt, G.`group`
                  FROM pageviews as P,
                       sessions as S,
                       groups as G
                 WHERE P.dt >= DATETIME(?, ?) AND P.dt <= DATETIME(?, ?)
                   AND P.session = S.session
                   AND S.user = G.user
                   AND S.ua_type = 'browser'
              GROUP BY G.`group`
              ORDER BY cnt DESC, G.`group`" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function topgroupedit(): array
    {
        $sql = "SELECT COUNT(*) as cnt, G.`group`
                  FROM edits as E,
                       sessions as S,
                       groups as G
                 WHERE E.dt >= DATETIME(?, ?) AND E.dt <= DATETIME(?, ?)
                   AND E.session = S.session
                   AND S.user = G.user
              GROUP BY G.`group`
              ORDER BY cnt DESC, G.`group`" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }


    /**
     * @return array
     */
    public function resolution(): array
    {
        $sql = "SELECT COUNT(DISTINCT S.uid) as cnt,
                       ROUND(P.screen_x/100)*100 as res_x,
                       ROUND(P.screen_y/100)*100 as res_y,
                       CAST(ROUND(P.screen_x/100)*100 AS int)
                           || 'x' ||
                       CAST(ROUND(P.screen_y/100)*100 AS int) as resolution
                  FROM pageviews as P,
                       sessions as S
                 WHERE P.dt >= DATETIME(?, ?) AND P.dt <= DATETIME(?, ?)
                   AND P.session = S.session
                   AND S.ua_type = 'browser'
                   AND P.screen_x != 0
                   AND P.screen_y != 0
              GROUP BY resolution
              ORDER BY cnt DESC" .
            $this->limit;
        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function viewport(): array
    {
        $sql = "SELECT COUNT(DISTINCT S.uid) as cnt,
                       ROUND(P.view_x/100)*100 as res_x,
                       ROUND(P.view_y/100)*100 as res_y,
                       CAST(ROUND(P.view_x/100)*100 AS int)
                           || 'x' ||
                       CAST(ROUND(P.view_y/100)*100 AS int) as resolution
                  FROM pageviews as P,
                       sessions as S
                 WHERE P.dt >= DATETIME(?, ?) AND P.dt <= DATETIME(?, ?)
                   AND P.session = S.session
                   AND S.ua_type = 'browser'
                   AND P.view_x != 0
                   AND P.view_y != 0
              GROUP BY resolution
              ORDER BY cnt DESC" .
            $this->limit;

        return $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * @return array
     */
    public function seenusers(): array
    {
        $sql = "SELECT `user`, MAX(`dt`) as dt
                  FROM users
                 WHERE `user` IS NOT NULL
                   AND `user` != ''
              GROUP BY `user`
              ORDER BY `dt` DESC" .
            $this->limit;

        return $this->db->queryAll($sql);
    }
    // region audit

    /** label used for events without a user */
    public const ANONYMOUS = '(anonymous)';

    /** series expressions for audittrend(): key => [SQL expression, extra WHERE] */
    protected const TREND_KEYS = [
        'facility' => ['A.facility', ''],
        'action' => ["A.facility || ':' || A.action", ''],
        'user' => ["CASE WHEN A.user = '' THEN '" . self::ANONYMOUS . "' ELSE A.user END", ''],
        'ip' => ['A.ip', "AND A.ip != ''"],
    ];

    /**
     * Audit events, newest first
     *
     * @param array $filters optional exact filters 'facility', 'user', 'action', 'ip'
     *                       and 'q' (substring in subject or message)
     */
    public function auditlog(array $filters = []): array
    {
        $where = ['A.dt >= DATETIME(?, ?)', 'A.dt <= DATETIME(?, ?)'];
        $params = [$this->tz, $this->from, $this->tzInv, $this->to, $this->tzInv];

        foreach (['facility', 'user', 'action', 'ip'] as $field) {
            if (isset($filters[$field]) && $filters[$field] !== '') {
                $where[] = "A.$field = ?";
                $params[] = $filters[$field];
            }
        }

        if (isset($filters['q']) && $filters['q'] !== '') {
            $like = '%' . addcslashes($filters['q'], '%_\\') . '%';
            $where[] = "(A.subject LIKE ? ESCAPE '\\' OR A.message LIKE ? ESCAPE '\\')";
            $params[] = $like;
            $params[] = $like;
        }

        $sql = "SELECT DATETIME(A.dt, ?) as time,
                       A.facility as facility,
                       A.user as user,
                       A.ip as ip,
                       A.action as action,
                       A.subject as subject,
                       A.message as message,
                       A.details as details
                  FROM audit as A
                 WHERE " . implode(' AND ', $where) . "
              ORDER BY A.dt DESC, A.id DESC" . $this->limit;
        return $this->db->queryAll($sql, $params);
    }

    /**
     * Audit events per facility and action, with who and when
     */
    public function auditactions(): array
    {
        $sql = "SELECT A.facility as facility,
                       A.action as auditaction,
                       COUNT(*) as cnt,
                       COUNT(DISTINCT NULLIF(A.user, '')) as users,
                       COUNT(DISTINCT NULLIF(A.ip, '')) as ips,
                       DATETIME(MIN(A.dt), ?) as first,
                       DATETIME(MAX(A.dt), ?) as last
                  FROM audit as A
                 WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?)
              GROUP BY A.facility, A.action
              ORDER BY cnt DESC, facility ASC, auditaction ASC" . $this->limit;
        return $this->db->queryAll($sql, [$this->tz, $this->tz, $this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * Audit events per user, with what, from where and when
     *
     * The topactions column lists the user's three most frequent actions as "action count".
     *
     * @param bool $withTopActions Include correlated top-3 actions breakdown per user
     */
    public function auditusers(bool $withTopActions = true): array
    {
        $anonymous = self::ANONYMOUS;
        $inner = "SELECT A.user as user,
                         CASE WHEN A.user = '' THEN '$anonymous' ELSE A.user END as audituser,
                         COUNT(*) as cnt,
                         COUNT(DISTINCT A.action) as actions,
                         COUNT(DISTINCT NULLIF(A.ip, '')) as ips,
                         COUNT(DISTINCT A.facility) as facilities,
                         DATETIME(MIN(A.dt), ?) as first,
                         DATETIME(MAX(A.dt), ?) as last
                    FROM audit as A
                   WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?)
                GROUP BY A.user
                ORDER BY cnt DESC, audituser ASC" . $this->limit;

        if (!$withTopActions) {
            $sql = "SELECT U.audituser as audituser,
                           U.cnt as cnt,
                           U.actions as actions,
                           U.ips as ips,
                           U.facilities as facilities,
                           U.first as first,
                           U.last as last
                      FROM ($inner) as U
                  ORDER BY U.cnt DESC, U.audituser ASC";
            return $this->db->queryAll($sql, [
                $this->tz, $this->tz, $this->from, $this->tzInv, $this->to, $this->tzInv,
            ]);
        }

        $sql = "SELECT U.audituser as audituser,
                       U.cnt as cnt,
                       U.actions as actions,
                       U.ips as ips,
                       U.facilities as facilities,
                       U.first as first,
                       U.last as last,
                       (SELECT GROUP_CONCAT(T.action || ' ' || T.c, ', ')
                          FROM (SELECT B.action as action, COUNT(*) as c
                                  FROM audit as B
                                 WHERE B.user = U.user
                                   AND B.dt >= DATETIME(?, ?) AND B.dt <= DATETIME(?, ?)
                              GROUP BY B.action
                              ORDER BY c DESC, B.action ASC
                                 LIMIT 3) as T) as topactions
                  FROM ($inner) as U
              ORDER BY U.cnt DESC, U.audituser ASC";
        return $this->db->queryAll($sql, [
            $this->from, $this->tzInv, $this->to, $this->tzInv,
            $this->tz, $this->tz, $this->from, $this->tzInv, $this->to, $this->tzInv,
        ]);
    }

    /**
     * Audit events per client IP, with who, what and when
     */
    public function auditips(): array
    {
        $sql = "SELECT A.ip as auditip,
                       COUNT(*) as cnt,
                       COUNT(DISTINCT NULLIF(A.user, '')) as users,
                       COUNT(DISTINCT A.action) as actions,
                       COUNT(DISTINCT A.facility) as facilities,
                       DATETIME(MIN(A.dt), ?) as first,
                       DATETIME(MAX(A.dt), ?) as last
                  FROM audit as A
                 WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?)
                   AND A.ip != ''
              GROUP BY A.ip
              ORDER BY cnt DESC, auditip ASC" . $this->limit;
        return $this->db->queryAll($sql, [$this->tz, $this->tz, $this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    /**
     * Who did what: event counts of the busiest users against the busiest actions
     *
     * @param int $max users and actions to include
     * @return array{users: string[], actions: string[], cells: array<string, array<string, int>>}
     *         users are raw ('' for anonymous), actions are "facility:action"
     */
    public function auditmatrix(int $max = 10): array
    {
        $range = [$this->from, $this->tzInv, $this->to, $this->tzInv];

        $sql = "SELECT A.user as user, COUNT(*) as cnt
                  FROM audit as A
                 WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?)
              GROUP BY A.user
              ORDER BY cnt DESC, user ASC
                 LIMIT " . $max;
        $users = array_column($this->db->queryAll($sql, $range), 'user');

        $sql = "SELECT A.facility || ':' || A.action as action, COUNT(*) as cnt
                  FROM audit as A
                 WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?)
              GROUP BY action
              ORDER BY cnt DESC, action ASC
                 LIMIT " . $max;
        $actions = array_column($this->db->queryAll($sql, $range), 'action');

        if (!$users || !$actions) {
            return ['users' => [], 'actions' => [], 'cells' => []];
        }

        $in = static fn(array $list) => implode(',', array_fill(0, count($list), '?'));
        $sql = "SELECT A.user as user,
                       A.facility || ':' || A.action as action,
                       COUNT(*) as cnt
                  FROM audit as A
                 WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?)
                   AND A.user IN (" . $in($users) . ")
                   AND A.facility || ':' || A.action IN (" . $in($actions) . ")
              GROUP BY A.user, action";
        $cells = [];
        foreach ($this->db->queryAll($sql, array_merge($range, $users, $actions)) as $row) {
            $cells[$row['user']][$row['action']] = (int)$row['cnt'];
        }

        return ['users' => $users, 'actions' => $actions, 'cells' => $cells];
    }

    /**
     * Facilities that have audit events in the time frame
     *
     * @return string[]
     */
    public function auditfacilities(): array
    {
        $sql = "SELECT DISTINCT A.facility as facility
                  FROM audit as A
                 WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?)
              ORDER BY A.facility";
        $rows = $this->db->queryAll($sql, [$this->from, $this->tzInv, $this->to, $this->tzInv]);
        return array_column($rows, 'facility');
    }

    /**
     * Aggregated audit numbers for the audit dashboard
     */
    public function auditaggregate(): array
    {
        $sql = "SELECT COUNT(*) as events,
                       COUNT(DISTINCT CASE WHEN A.user != '' THEN A.user END) as users,
                       COUNT(DISTINCT CASE WHEN A.ip != '' THEN A.ip END) as ips,
                       SUM(CASE WHEN A.user = '' THEN 1 ELSE 0 END) as anonymous,
                       COUNT(DISTINCT A.facility) as facilities,
                       DATETIME(MAX(A.dt), ?) as last
                  FROM audit as A
                 WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?)";
        $row = $this->db->queryRecord($sql, [$this->tz, $this->from, $this->tzInv, $this->to, $this->tzInv]);

        return [
            'events' => (int)($row['events'] ?? 0),
            'users' => (int)($row['users'] ?? 0),
            'ips' => (int)($row['ips'] ?? 0),
            'anonymous' => (int)($row['anonymous'] ?? 0),
            'facilities' => (int)($row['facilities'] ?? 0),
            'last' => (string)($row['last'] ?? ''),
        ];
    }

    /**
     * Audit events per time slot and facility, for the dashboard trend graph
     *
     * @param bool $hours Use hour resolution rather than days
     * @param int $max Facilities to show individually, the rest is summed as 'other'
     * @return array [time][facility] => count
     */
    public function auditdashboard(bool $hours = false, int $max = 5): array
    {
        return $this->audittrend('facility', $hours, $max);
    }

    /**
     * Audit events per time slot, split by facility, action, user or ip
     *
     * @param string $key one of facility, action ("facility:action"), user, ip
     * @param bool $hours Use hour resolution rather than days
     * @param int $max Series to show individually, the rest is summed as 'other'
     * @return array [time][series] => count
     */
    public function audittrend(string $key, bool $hours = false, int $max = 5): array
    {
        [$expr, $extra] = self::TREND_KEYS[$key] ?? self::TREND_KEYS['facility'];

        if ($hours) {
            $TIME = "strftime('%H', DATETIME(A.dt, '$this->tz'))";
        } else {
            $TIME = "DATE(DATETIME(A.dt, '$this->tz'))";
        }
        $params = [$this->from, $this->tzInv, $this->to, $this->tzInv];

        // the busiest series keep their own line
        $sql = "SELECT $expr as series, COUNT(*) as cnt
                  FROM audit as A
                 WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?) $extra
              GROUP BY series
              ORDER BY cnt DESC, series ASC
                 LIMIT " . $max;
        $top = array_column($this->db->queryAll($sql, $params), 'series');

        $sql = "SELECT $TIME as time,
                       $expr as series,
                       COUNT(*) as cnt
                  FROM audit as A
                 WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?) $extra
              GROUP BY time, series
              ORDER BY time";
        $data = [];
        foreach ($this->db->queryAll($sql, $params) as $row) {
            $series = in_array($row['series'], $top, true) ? $row['series'] : 'other';
            $data[$row['time']][$series] = ($data[$row['time']][$series] ?? 0) + (int)$row['cnt'];
        }
        ksort($data);
        return $data;
    }

    /**
     * The most recent audit events, in a compact column set for the dashboard
     */
    public function auditrecent(int $limit = 10): array
    {
        $sql = "SELECT DATETIME(A.dt, ?) as time,
                       A.facility as facility,
                       A.user as user,
                       A.action as action,
                       A.subject as subject
                  FROM audit as A
                 WHERE A.dt >= DATETIME(?, ?) AND A.dt <= DATETIME(?, ?)
              ORDER BY A.dt DESC, A.id DESC
                 LIMIT " . $limit;
        return $this->db->queryAll($sql, [$this->tz, $this->from, $this->tzInv, $this->to, $this->tzInv]);
    }

    // endregion
}
