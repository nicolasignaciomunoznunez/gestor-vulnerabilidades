CREATE TABLE users (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  email VARCHAR(254) NOT NULL,
  name VARCHAR(120) NOT NULL,
  role ENUM('admin', 'analyst', 'developer', 'auditor') NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  must_change_password BOOLEAN NOT NULL DEFAULT TRUE,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  failed_logins SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  locked_until DATETIME(3) NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  UNIQUE KEY uq_users_email (email)
);

-- Solo se guarda el SHA-256 del token: leer esta tabla no permite suplantar a nadie.
CREATE TABLE sessions (
  token_hash BINARY(32) NOT NULL PRIMARY KEY,
  user_id BIGINT UNSIGNED NOT NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  last_seen_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  expires_at DATETIME(3) NOT NULL,
  KEY ix_sessions_user (user_id),
  KEY ix_sessions_expires (expires_at),
  CONSTRAINT fk_sessions_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

CREATE TABLE assets (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(120) NOT NULL,
  type ENUM('web', 'api', 'mobile', 'server', 'database', 'network', 'other') NOT NULL,
  environment ENUM('production', 'staging', 'development') NOT NULL,
  criticality ENUM('low', 'medium', 'high', 'critical') NOT NULL,
  description VARCHAR(500) NOT NULL DEFAULT '',
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  UNIQUE KEY uq_assets_name_env (name, environment)
);

CREATE TABLE sla_policies (
  severity ENUM('low', 'medium', 'high', 'critical') NOT NULL PRIMARY KEY,
  days SMALLINT UNSIGNED NOT NULL,
  CONSTRAINT ck_sla_days CHECK (days BETWEEN 1 AND 365)
);

INSERT INTO sla_policies (severity, days) VALUES
  ('critical', 7), ('high', 30), ('medium', 90), ('low', 180);

CREATE TABLE findings (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  asset_id BIGINT UNSIGNED NOT NULL,
  title VARCHAR(200) NOT NULL,
  description TEXT NOT NULL,
  remediation TEXT NOT NULL,
  cve VARCHAR(20) NULL,
  cwe VARCHAR(10) NULL,
  -- Identificador del aviso en la herramienta de origen; evita duplicar al reimportar.
  external_ref VARCHAR(100) NULL,
  cvss_vector VARCHAR(60) NOT NULL,
  cvss_score DECIMAL(3, 1) NOT NULL,
  severity ENUM('none', 'low', 'medium', 'high', 'critical') NOT NULL,
  status ENUM('open', 'in_progress', 'fixed', 'closed', 'risk_accepted', 'false_positive')
    NOT NULL DEFAULT 'open',
  assignee_id BIGINT UNSIGNED NULL,
  created_by BIGINT UNSIGNED NOT NULL,
  fixed_by BIGINT UNSIGNED NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  -- Inicio del plazo: se renueva cuando el hallazgo se reabre.
  opened_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  due_at DATETIME(3) NULL,
  risk_accepted_until DATETIME(3) NULL,
  closed_at DATETIME(3) NULL,
  updated_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  version INT UNSIGNED NOT NULL DEFAULT 1,
  UNIQUE KEY uq_findings_external (asset_id, external_ref),
  KEY ix_findings_status_due (status, due_at),
  KEY ix_findings_assignee (assignee_id, status),
  KEY ix_findings_severity (severity, status),
  CONSTRAINT fk_findings_asset FOREIGN KEY (asset_id) REFERENCES assets (id),
  CONSTRAINT fk_findings_assignee FOREIGN KEY (assignee_id) REFERENCES users (id),
  CONSTRAINT fk_findings_creator FOREIGN KEY (created_by) REFERENCES users (id),
  CONSTRAINT fk_findings_fixer FOREIGN KEY (fixed_by) REFERENCES users (id)
);

CREATE TABLE finding_events (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  finding_id BIGINT UNSIGNED NOT NULL,
  author_id BIGINT UNSIGNED NOT NULL,
  kind ENUM('comment', 'status') NOT NULL,
  body TEXT NOT NULL,
  from_status VARCHAR(20) NULL,
  to_status VARCHAR(20) NULL,
  created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  KEY ix_events_finding (finding_id, id),
  CONSTRAINT fk_events_finding FOREIGN KEY (finding_id) REFERENCES findings (id),
  CONSTRAINT fk_events_author FOREIGN KEY (author_id) REFERENCES users (id)
);

-- Registro encadenado: cada fila incluye el HMAC de la anterior (ver src/lib/audit.js).
-- details es TEXT y no JSON porque MySQL reordena las claves de JSON y rompería el HMAC.
CREATE TABLE audit_log (
  id BIGINT UNSIGNED NOT NULL PRIMARY KEY,
  created_at DATETIME(3) NOT NULL,
  actor_id BIGINT UNSIGNED NULL,
  action VARCHAR(50) NOT NULL,
  entity VARCHAR(30) NOT NULL,
  entity_id BIGINT UNSIGNED NULL,
  details TEXT NOT NULL,
  ip VARCHAR(45) NULL,
  hash BINARY(32) NOT NULL,
  KEY ix_audit_entity (entity, entity_id),
  KEY ix_audit_action (action)
);

CREATE TABLE audit_head (
  singleton TINYINT NOT NULL PRIMARY KEY DEFAULT 1,
  last_id BIGINT UNSIGNED NOT NULL,
  last_hash BINARY(32) NOT NULL,
  mac BINARY(32) NOT NULL,
  CONSTRAINT ck_audit_singleton CHECK (singleton = 1)
);
