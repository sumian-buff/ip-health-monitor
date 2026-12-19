-- 由调用方在已验证 UTC 时间、已持 BEGIN IMMEDIATE 事务的连接上逐条绑定 :now_ms。
-- 错误、时间跳变或回拨时先暂停清理。90 天为 7,776,000,000 ms。
DELETE FROM observation WHERE captured_ms < :now_ms-7776000000;
DELETE FROM decision_snapshot WHERE at_ms < :now_ms-7776000000;
DELETE FROM manual_review WHERE at_ms < :now_ms-7776000000;
DELETE FROM activity WHERE at_ms < :now_ms-7776000000;
DELETE FROM notice_claim WHERE cleared_ms IS NOT NULL AND cleared_ms < :now_ms-7776000000;
DELETE FROM incident WHERE closed_ms IS NOT NULL AND closed_ms < :now_ms-7776000000;
DELETE FROM request_budget WHERE at_ms < :now_ms-86400000;
DELETE FROM baseline WHERE retired_ms IS NOT NULL AND retired_ms < :now_ms-7776000000
    AND NOT EXISTS(SELECT 1 FROM observation o WHERE o.revision=baseline.revision)
    AND NOT EXISTS(SELECT 1 FROM decision_snapshot s WHERE s.revision=baseline.revision);
DELETE FROM ip_identity WHERE last_ms < :now_ms-7776000000
    AND NOT EXISTS(SELECT 1 FROM baseline b WHERE b.ip_key=ip_identity.ip_key)
    AND NOT EXISTS(SELECT 1 FROM observation o WHERE o.ip_key=ip_identity.ip_key)
    AND NOT EXISTS(SELECT 1 FROM manual_review r WHERE r.ip_key=ip_identity.ip_key)
    AND NOT EXISTS(SELECT 1 FROM incident i WHERE i.ip_key=ip_identity.ip_key);
