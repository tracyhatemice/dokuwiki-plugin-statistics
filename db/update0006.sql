-- Add missing indexes for audit IP drill-down, active session scan, and iplocation retention

CREATE INDEX IF NOT EXISTS `idx_audit_ip` ON `audit` (`ip`, `dt`);
CREATE INDEX IF NOT EXISTS `idx_session_end` ON `sessions` (`end`, `uid`);
CREATE INDEX IF NOT EXISTS `idx_iplocation_dt` ON `iplocation` (`dt`);
