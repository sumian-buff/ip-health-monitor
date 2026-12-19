-- IP 健康监测 v4 · 仅供新数据库建表。应用层先检查文件非现有业务库。
-- SQLite >= 3.37。所有 *_ms 时刻均为 UTC Unix 毫秒，*_seconds 为时长。
-- 跨进程不得持久化单调时钟。每个新连接仍须设置 foreign_keys 和 busy_timeout。
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 2000;
PRAGMA journal_mode = DELETE;
PRAGMA synchronous = FULL;
BEGIN IMMEDIATE;
PRAGMA application_id = 0x49504733;
PRAGMA user_version = 400;

-- ip_key 为本机密钥的 HMAC-SHA256。ip_box 仅允许写入当前用户的 DPAPI 密文。
CREATE TABLE ip_identity (
  ip_key BLOB PRIMARY KEY CHECK (length(ip_key)=32),
  family INTEGER NOT NULL CHECK (family IN (4,6)),
  ip_box BLOB NOT NULL CHECK (length(ip_box)>=32),
  alias TEXT NOT NULL UNIQUE CHECK (length(alias)=10 AND alias GLOB 'IP-*' AND substr(alias,4) NOT GLOB '*[^A-Z0-9]*'),
  first_ms INTEGER NOT NULL CHECK(first_ms>=0),
  last_ms INTEGER NOT NULL CHECK (last_ms>=first_ms)
) STRICT;

-- 线路键来自可比较的逻辑代理配置，不能加入每次变动的进程 PID 或本次运行 ID。
CREATE TABLE baseline (
  revision INTEGER PRIMARY KEY CHECK (revision>0),
  ip_key BLOB NOT NULL REFERENCES ip_identity,
  route_key BLOB NOT NULL CHECK (length(route_key)=32),
  config_hash BLOB NOT NULL CHECK (length(config_hash)=32),
  approval_set_hash BLOB NOT NULL CHECK(length(approval_set_hash)=32),
  proxy_port INTEGER NOT NULL CHECK (proxy_port BETWEEN 1 AND 65535),
  country TEXT NOT NULL CHECK (country GLOB '[A-Z][A-Z]' AND country NOT IN ('XX','ZZ')),
  expected_asn INTEGER CHECK(expected_asn BETWEEN 1 AND 4294967295),
  accepted_ms INTEGER NOT NULL CHECK(accepted_ms>=0),
  retired_ms INTEGER CHECK (retired_ms>=accepted_ms)
) STRICT;
CREATE UNIQUE INDEX only_current_baseline ON baseline((1)) WHERE retired_ms IS NULL;
CREATE TRIGGER retire_only BEFORE UPDATE ON baseline
WHEN OLD.retired_ms IS NOT NULL OR NEW.retired_ms IS NULL
  OR NEW.revision<>OLD.revision OR NEW.ip_key<>OLD.ip_key OR NEW.route_key<>OLD.route_key
  OR NEW.config_hash<>OLD.config_hash OR NEW.approval_set_hash<>OLD.approval_set_hash
  OR NEW.proxy_port<>OLD.proxy_port OR NEW.country<>OLD.country
  OR NEW.expected_asn IS NOT OLD.expected_asn OR NEW.accepted_ms<>OLD.accepted_ms
BEGIN SELECT RAISE(ABORT,'BASELINE_IMMUTABLE'); END;
CREATE TRIGGER no_active_delete BEFORE DELETE ON baseline WHEN OLD.retired_ms IS NULL
BEGIN SELECT RAISE(ABORT,'CURRENT_BASELINE_REQUIRED'); END;
CREATE TRIGGER baseline_sequence BEFORE INSERT ON baseline
WHEN NEW.retired_ms IS NOT NULL
 OR NEW.revision<>COALESCE((SELECT MAX(revision)+1 FROM baseline),1)
 OR (NEW.revision>1 AND NOT EXISTS (
     SELECT 1 FROM baseline WHERE revision=NEW.revision-1 AND retired_ms=NEW.accepted_ms))
BEGIN SELECT RAISE(ABORT,'INVALID_BASELINE_SEQUENCE'); END;

-- 仅记录低频观测和本地状态变化，非每秒快照。与发起时的基线和网络代次绑定。
CREATE TABLE observation (
  observation_id INTEGER PRIMARY KEY,
  revision INTEGER NOT NULL REFERENCES baseline,
  epoch BLOB NOT NULL CHECK (length(epoch)=16),
  sample_id BLOB NOT NULL UNIQUE CHECK(length(sample_id)=16),
  batch_id BLOB NOT NULL CHECK(length(batch_id)=16),
  captured_ms INTEGER NOT NULL CHECK(captured_ms>=0),
  source TEXT NOT NULL CHECK (source IN ('CLOUDFLARE','IPINFO_PUBLIC','IPINFO_LITE','PROXY_V6','GUARD','LOCAL')),
  outcome TEXT NOT NULL CHECK (outcome IN ('OK','TIMEOUT','FORMAT','HTTP_429','HTTP_OTHER','TLS_INVALID','REFUSED','OFFLINE','CONFIG','UNAVAILABLE','DENIED','CHANGED','FAULT')),
  ip_key BLOB REFERENCES ip_identity,
  country TEXT CHECK(country GLOB '[A-Z][A-Z]' AND country NOT IN ('XX','ZZ')),
  asn INTEGER CHECK(asn BETWEEN 1 AND 4294967295),
  colo TEXT CHECK(colo GLOB '[A-Z][A-Z][A-Z]'),
  warp TEXT CHECK(warp IN ('off','on','plus','unknown')),
  gateway TEXT CHECK(gateway IN ('off','on','unknown')),
  http_status INTEGER CHECK (http_status BETWEEN 100 AND 599),
  elapsed_ms INTEGER CHECK (elapsed_ms>=0),
  date_delta_ms INTEGER,
  CHECK (outcome IN ('OK','CHANGED') OR country IS NULL),
  CHECK (outcome<>'CHANGED' OR (ip_key IS NOT NULL
         AND source IN ('CLOUDFLARE','IPINFO_PUBLIC','IPINFO_LITE')
         AND http_status IS NOT NULL AND http_status=200)),
  CHECK (source IN ('CLOUDFLARE','IPINFO_PUBLIC','IPINFO_LITE') OR country IS NULL),
  CHECK (source='CLOUDFLARE' OR (colo IS NULL AND warp IS NULL AND gateway IS NULL)),
  CHECK (outcome<>'OK' OR source NOT IN ('CLOUDFLARE','IPINFO_PUBLIC','IPINFO_LITE') OR
         (country IS NOT NULL AND ip_key IS NOT NULL AND http_status IS NOT NULL AND http_status=200)),
  UNIQUE(batch_id,source)
) STRICT;
CREATE INDEX evidence_timeline ON observation(ip_key,source,captured_ms DESC);
CREATE INDEX age_observation ON observation(captured_ms);
CREATE TRIGGER validate_geo_binding BEFORE INSERT ON observation
WHEN NEW.source IN ('CLOUDFLARE','IPINFO_PUBLIC','IPINFO_LITE')
 AND NEW.outcome IN ('OK','CHANGED')
 AND NOT EXISTS(SELECT 1 FROM baseline b WHERE b.revision=NEW.revision
    AND b.retired_ms IS NULL AND NEW.captured_ms>=b.accepted_ms
    AND ((NEW.outcome='OK' AND NEW.ip_key=b.ip_key)
      OR (NEW.outcome='CHANGED' AND NEW.ip_key<>b.ip_key)))
BEGIN SELECT RAISE(ABORT,'INVALID_GEO_BINDING'); END;
CREATE TRIGGER immutable_observation BEFORE UPDATE ON observation
BEGIN SELECT RAISE(ABORT,'OBSERVATION_IMMUTABLE'); END;

-- 按批次完成与判定变化保留现场，不从今天的配置反推当时画面。
CREATE TABLE decision_snapshot (
  snapshot_id INTEGER PRIMARY KEY,
  at_ms INTEGER NOT NULL CHECK(at_ms>=0),
  revision INTEGER REFERENCES baseline,
  epoch BLOB NOT NULL CHECK(length(epoch)=16),
  batch_id BLOB CHECK(batch_id IS NULL OR length(batch_id)=16),
  policy TEXT NOT NULL CHECK(policy IN ('3.1','4.0')),
  route TEXT NOT NULL CHECK(route IN ('GREEN','GRAY','YELLOW','RED')),
  guard TEXT NOT NULL CHECK(guard IN ('GREEN','GRAY','RED','NA')),
  site TEXT NOT NULL CHECK(site IN ('GRAY','YELLOW','RED')),
  environment TEXT NOT NULL CHECK(environment IN ('GREEN','GRAY','YELLOW','RED')),
  topology TEXT NOT NULL CHECK(topology IN ('GREEN','GRAY','YELLOW')),
  pending_reviews INTEGER NOT NULL CHECK(pending_reviews>=0),
  tray TEXT NOT NULL CHECK(tray IN ('GREEN','GRAY','YELLOW','RED')),
  reason_codes TEXT NOT NULL CHECK(length(reason_codes) BETWEEN 1 AND 512
    AND reason_codes NOT GLOB '*[^A-Z0-9_,]*'),
  CHECK(revision IS NOT NULL OR route IN ('GRAY','RED')),
  CHECK(tray=CASE
    WHEN 'RED' IN (route,guard,site,environment) THEN 'RED'
    WHEN 'YELLOW' IN (route,site) THEN 'YELLOW'
    WHEN 'GRAY' IN (route,guard) THEN 'GRAY'
    ELSE 'GREEN' END)
) STRICT;
CREATE INDEX age_snapshot ON decision_snapshot(at_ms);

-- 只允许相同出口和已接受基线的成功结果进入地区时间线。
-- 这里包含历史记录。实时判定还必须在内存核对当前代次、最后一次尝试和剩余 TTL。
CREATE VIEW comparable_geo AS
SELECT o.observation_id,o.captured_ms,o.source,o.ip_key,b.route_key,o.revision,o.country,b.country AS target,
       o.batch_id,o.epoch,
       CASE WHEN o.source='CLOUDFLARE' THEN 'CF' ELSE 'IPINFO' END AS provider
FROM observation o JOIN baseline b ON o.revision=b.revision AND o.ip_key=b.ip_key
WHERE o.outcome='OK' AND o.country IS NOT NULL;

-- 换线记录只用别名呈现，不能进入 comparable_geo 或自动写回批准基线。
CREATE VIEW changed_exit AS
SELECT o.observation_id,o.revision,o.batch_id,o.source,o.captured_ms,
       old_ip.alias AS expected_alias,seen_ip.alias AS seen_alias,o.country AS seen_country
FROM observation o JOIN baseline b ON b.revision=o.revision
     JOIN ip_identity old_ip ON old_ip.ip_key=b.ip_key
     JOIN ip_identity seen_ip ON seen_ip.ip_key=o.ip_key
WHERE o.outcome='CHANGED' AND o.ip_key<>b.ip_key;

-- 自动与手动异常通用。scope_key 包含具体可比路径、IP 和服务等作用域的本地摘要。
CREATE TABLE incident (
  incident_id INTEGER PRIMARY KEY,
  scope_key BLOB NOT NULL CHECK (length(scope_key)=32),
  ip_key BLOB REFERENCES ip_identity,
  binding TEXT NOT NULL CHECK(binding IN ('SAME','OTHER','UNKNOWN')),
  subject TEXT NOT NULL CHECK(subject IN ('ROUTE','CLAUDE_GUARD','CLAUDE_WEB','CLAUDE_CODE','CHATGPT','CODEX_CLI','GEMINI','GOOGLE','MUSE','SPUR','PAYPAL','WEBRTC','OTHER','ENV','SYSTEM')),
  custom_site TEXT CHECK(custom_site IS NULL OR (length(custom_site)=22 AND substr(custom_site,1,6)='local_' AND substr(custom_site,7) NOT GLOB '*[^a-f0-9]*')),
  origin TEXT NOT NULL CHECK(origin IN ('AUTO','MANUAL')),
  reason TEXT NOT NULL CHECK (reason IN ('EXIT_CHANGED','GEO_SINGLE','GEO_MULTI','ASN_CHANGED','TLS_INVALID','CLOCK','PROXY_CHANGE','SPLIT','ROUTE_V6','GUARD_CLOSED','WARP_GATEWAY','SITE_REGION','SITE_DENIED','REPUTATION','SYSTEM_FAULT','V6_EXIT')),
  severity TEXT NOT NULL CHECK(severity IN ('RED','YELLOW')),
  opened_ms INTEGER NOT NULL CHECK(opened_ms>=0),
  last_seen_ms INTEGER NOT NULL CHECK(last_seen_ms>=opened_ms),
  ack_ms INTEGER CHECK(ack_ms>=opened_ms),
  resolution TEXT CHECK(resolution IN ('RECOVERED','OTHER_ROUTE','FALSE_POSITIVE','SUPERSEDED')),
  closed_ms INTEGER,
  CHECK((resolution IS NULL)=(closed_ms IS NULL)),
  CHECK(binding<>'SAME' OR ip_key IS NOT NULL),
  CHECK(binding<>'UNKNOWN' OR ip_key IS NULL),
  CHECK((subject='OTHER')=(custom_site IS NOT NULL)),
  CHECK(closed_ms IS NULL OR closed_ms>=last_seen_ms),
  CHECK(origin='MANUAL' OR resolution IS NULL OR resolution IN ('RECOVERED','SUPERSEDED')),
  CHECK(resolution IS NOT 'SUPERSEDED' OR (binding='SAME' AND ip_key IS NOT NULL))
) STRICT;
CREATE TRIGGER open_bound_incident BEFORE INSERT ON incident
WHEN NEW.resolution IS NOT NULL OR NEW.closed_ms IS NOT NULL
  OR (NEW.binding='SAME' AND NOT EXISTS(
      SELECT 1 FROM baseline b WHERE b.retired_ms IS NULL AND b.ip_key=NEW.ip_key
        AND b.accepted_ms<=NEW.opened_ms))
BEGIN SELECT RAISE(ABORT,'INCIDENT_BINDING'); END;
CREATE UNIQUE INDEX one_open_incident ON incident(scope_key,subject,origin,reason) WHERE closed_ms IS NULL;
CREATE INDEX active_by_subject ON incident(subject,closed_ms);
CREATE TRIGGER incident_lock BEFORE UPDATE ON incident
WHEN OLD.closed_ms IS NOT NULL OR NEW.incident_id<>OLD.incident_id
  OR NEW.scope_key<>OLD.scope_key OR NEW.ip_key IS NOT OLD.ip_key OR NEW.subject<>OLD.subject OR NEW.binding<>OLD.binding
  OR NEW.custom_site IS NOT OLD.custom_site
  OR NEW.origin<>OLD.origin OR NEW.reason<>OLD.reason OR NEW.opened_ms<>OLD.opened_ms
  OR NEW.last_seen_ms<OLD.last_seen_ms OR (OLD.ack_ms IS NOT NULL AND (NEW.ack_ms IS NULL OR NEW.ack_ms<OLD.ack_ms))
BEGIN SELECT RAISE(ABORT,'INCIDENT_LOCKED'); END;
CREATE TRIGGER keep_open_incident BEFORE DELETE ON incident WHEN OLD.closed_ms IS NULL
BEGIN SELECT RAISE(ABORT,'INCIDENT_OPEN'); END;

CREATE TABLE activity (
  event_id INTEGER PRIMARY KEY,
  at_ms INTEGER NOT NULL CHECK(at_ms>=0),
  incident_id INTEGER REFERENCES incident ON DELETE SET NULL,
  kind TEXT NOT NULL CHECK(kind IN ('OPEN','ACK','UPGRADE','RECOVERY_SAMPLE','CLOSE','BASELINE_ACCEPTED','CONFIG_CHANGED','NETWORK_EPOCH','CIRCUIT_OPEN','CIRCUIT_RESUME','EXPORT_MASKED','EXPORT_IP','CLOCK_JUMP','STORAGE_RECOVERED')),
  actor TEXT NOT NULL CHECK(actor IN ('USER','SYSTEM')),
  code TEXT NOT NULL CHECK(length(code) BETWEEN 1 AND 40 AND code NOT GLOB '*[^A-Z0-9_]*')
) STRICT;
CREATE INDEX age_activity ON activity(at_ms);

-- 只有可证明的旧基线 -> 不同新 IP 的相邻切换，才可标记 SUPERSEDED。
CREATE TRIGGER prove_supersession BEFORE UPDATE OF resolution ON incident
WHEN NEW.resolution='SUPERSEDED' AND NOT EXISTS (
  SELECT 1 FROM baseline old_b JOIN baseline new_b ON new_b.revision=old_b.revision+1
  WHERE old_b.retired_ms=new_b.accepted_ms AND NEW.closed_ms=new_b.accepted_ms
    AND new_b.retired_ms IS NULL AND old_b.ip_key<>new_b.ip_key
    AND OLD.binding='SAME' AND OLD.ip_key=old_b.ip_key AND OLD.closed_ms IS NULL)
BEGIN SELECT RAISE(ABORT,'SUPERSESSION_UNPROVEN'); END;
CREATE TRIGGER log_supersession AFTER UPDATE OF resolution ON incident
WHEN NEW.resolution='SUPERSEDED'
BEGIN
  INSERT INTO activity(at_ms,incident_id,kind,actor,code)
  VALUES(NEW.closed_ms,NEW.incident_id,'CLOSE','SYSTEM','SUPERSEDED');
END;
CREATE TRIGGER apply_new_baseline AFTER INSERT ON baseline
BEGIN
  INSERT INTO activity(at_ms,kind,actor,code)
  VALUES(NEW.accepted_ms,'BASELINE_ACCEPTED','USER','APPROVED');
  UPDATE incident SET resolution='SUPERSEDED',closed_ms=NEW.accepted_ms
   WHERE closed_ms IS NULL AND binding='SAME' AND ip_key<>NEW.ip_key
     AND ip_key=(SELECT ip_key FROM baseline WHERE revision=NEW.revision-1 AND retired_ms=NEW.accepted_ms);
END;

-- 不接收自由文本、网站正文或会话标识。未知出口不假定等于固定出口。
CREATE TABLE manual_review (
  review_id INTEGER PRIMARY KEY,
  at_ms INTEGER NOT NULL CHECK(at_ms>=0),
  subject TEXT NOT NULL CHECK(subject IN ('CLAUDE_WEB','CLAUDE_CODE','CHATGPT','CODEX_CLI','GEMINI','GOOGLE','MUSE','SPUR','PAYPAL','WEBRTC','OTHER')),
  custom_site TEXT CHECK(custom_site IS NULL OR (length(custom_site)=22 AND substr(custom_site,1,6)='local_' AND substr(custom_site,7) NOT GLOB '*[^a-f0-9]*')),
  scope_key BLOB NOT NULL CHECK(length(scope_key)=32),
  ip_key BLOB REFERENCES ip_identity,
  binding TEXT NOT NULL CHECK(binding IN ('SAME','OTHER','UNKNOWN')),
  kind TEXT NOT NULL CHECK(kind IN ('REGION','DENIAL','REPUTATION','SESSION','RESOLUTION')),
  result TEXT NOT NULL CHECK(result IN ('EXPECTED','UNEXPECTED','ANONYMOUS','NOT_ANONYMOUS','UNCERTAIN','DENIED','RECOVERED','OTHER_ROUTE','FALSE_POSITIVE')),
  country TEXT CHECK(country GLOB '[A-Z][A-Z]' AND country NOT IN ('XX','ZZ')),
  incident_id INTEGER REFERENCES incident ON DELETE SET NULL,
  CHECK(binding<>'SAME' OR ip_key IS NOT NULL),
  CHECK((subject='OTHER')=(custom_site IS NOT NULL)),
  CHECK(binding<>'UNKNOWN' OR ip_key IS NULL),
  CHECK(kind<>'REPUTATION' OR (subject='SPUR' AND country IS NULL)),
  CHECK((kind='RESOLUTION')=(result IN ('RECOVERED','OTHER_ROUTE','FALSE_POSITIVE'))),
  CHECK(kind='RESOLUTION' OR (kind='REGION' AND result IN ('EXPECTED','UNEXPECTED','UNCERTAIN'))
    OR (kind='DENIAL' AND result IN ('DENIED','UNCERTAIN'))
    OR (kind='SESSION' AND result IN ('EXPECTED','UNEXPECTED','UNCERTAIN'))
    OR (kind='REPUTATION' AND result IN ('ANONYMOUS','NOT_ANONYMOUS','UNCERTAIN')))
) STRICT;
CREATE INDEX review_due ON manual_review(subject,scope_key,at_ms DESC);
CREATE TRIGGER manual_scope BEFORE INSERT ON manual_review
WHEN (NEW.kind='RESOLUTION' AND NEW.incident_id IS NULL) OR
     (NEW.incident_id IS NOT NULL AND NOT EXISTS (
         SELECT 1 FROM incident i WHERE i.incident_id=NEW.incident_id
         AND i.subject=NEW.subject AND i.custom_site IS NEW.custom_site AND i.scope_key=NEW.scope_key AND i.origin='MANUAL'
         AND i.closed_ms IS NULL AND NEW.at_ms>=i.last_seen_ms
         AND (NEW.kind='RESOLUTION' OR (i.binding=NEW.binding AND i.ip_key IS NEW.ip_key))))
BEGIN SELECT RAISE(ABORT,'REVIEW_SCOPE_MISMATCH'); END;
CREATE TRIGGER close_manual BEFORE UPDATE OF resolution ON incident
WHEN OLD.origin='MANUAL' AND OLD.resolution IS NULL AND NEW.resolution IS NOT NULL
 AND NEW.resolution<>'SUPERSEDED'
 AND NOT EXISTS (SELECT 1 FROM manual_review r WHERE r.incident_id=NEW.incident_id
     AND r.kind='RESOLUTION' AND r.result=NEW.resolution AND r.at_ms=NEW.closed_ms
     AND (r.result<>'OTHER_ROUTE' OR (r.binding='OTHER' AND
          (NEW.ip_key IS NULL OR r.ip_key IS NULL OR r.ip_key<>NEW.ip_key)))
     AND (r.result<>'RECOVERED' OR (r.binding='SAME' AND r.ip_key=NEW.ip_key)
          OR (r.binding='UNKNOWN' AND r.ip_key IS NULL AND NEW.ip_key IS NULL)))
BEGIN SELECT RAISE(ABORT,'REVIEW_PROOF_REQUIRED'); END;

-- 限频按供应方保存。换出口、切套餐、切网、重启都不能清除服务端要求。
CREATE TABLE source_limit (
  bucket TEXT PRIMARY KEY CHECK(bucket IN ('CF','IPINFO','PROXY_V6','REPUTATION')),
  last_attempt_ms INTEGER NOT NULL CHECK (last_attempt_ms>=0),
  min_gap_seconds INTEGER NOT NULL CHECK(min_gap_seconds BETWEEN 300 AND 86400),
  server_until_ms INTEGER CHECK (server_until_ms>=0),
  failures INTEGER NOT NULL CHECK(failures BETWEEN 0 AND 2),
  state TEXT NOT NULL CHECK(state IN ('RUN','PAUSED','CLOCK_HOLD','SERVER_HOLD','SECURITY_HOLD')),
  CHECK(failures<2 OR state<>'RUN')
) STRICT;

-- 派发前在同一事务预留额度，避免进程异常退出清零计数。
CREATE TABLE request_budget (
  request_id BLOB PRIMARY KEY CHECK(length(request_id)=16),
  bucket TEXT NOT NULL REFERENCES source_limit,
  at_ms INTEGER NOT NULL CHECK(at_ms>=0)
) STRICT;
CREATE INDEX rolling_budget ON request_budget(bucket,at_ms);

-- 去重键不含公网地址。每个新到期周期只领取一次显示通知，计数独立计算。
CREATE TABLE notice_claim (
  notice_key BLOB PRIMARY KEY CHECK(length(notice_key)=32),
  topic TEXT NOT NULL CHECK(topic IN ('REVIEW_DUE','PROXY_V6')),
  claimed_ms INTEGER NOT NULL CHECK(claimed_ms>=0),
  cleared_ms INTEGER CHECK(cleared_ms>=claimed_ms)
) STRICT;
CREATE INDEX closed_notice ON notice_claim(cleared_ms);
CREATE TABLE preferences(
 id INTEGER PRIMARY KEY CHECK(id=1),revision INTEGER NOT NULL REFERENCES baseline,
 hash BLOB NOT NULL CHECK(length(hash)=32),payload BLOB NOT NULL,accepted_ms INTEGER NOT NULL) STRICT;
CREATE TABLE site_enrolled(sid TEXT PRIMARY KEY,since_ms INTEGER NOT NULL,removed_ms INTEGER) STRICT;
CREATE TABLE bucket_detail(bucket TEXT PRIMARY KEY REFERENCES source_limit,reason TEXT NOT NULL,
 clock_hold INTEGER NOT NULL CHECK(clock_hold IN (0,1)),max_delay INTEGER NOT NULL) STRICT;
CREATE TABLE source_extra(bucket TEXT PRIMARY KEY REFERENCES source_limit,
 retry_n INTEGER NOT NULL DEFAULT 0, retry_at INTEGER NOT NULL DEFAULT 0, jump_id INTEGER NOT NULL DEFAULT 0) STRICT;
CREATE TABLE first_proof(revision INTEGER PRIMARY KEY REFERENCES baseline,
 checked_ms INTEGER NOT NULL, approved_ms INTEGER NOT NULL, batch BLOB UNIQUE NOT NULL CHECK(length(batch)=16),
 cf BLOB NOT NULL UNIQUE, info BLOB NOT NULL UNIQUE, evidence BLOB NOT NULL,
 CHECK(approved_ms>=checked_ms AND approved_ms-checked_ms<=300000 AND cf<>info)) STRICT;
CREATE TABLE extra_state(name TEXT PRIMARY KEY,payload BLOB NOT NULL) STRICT;
COMMIT;
