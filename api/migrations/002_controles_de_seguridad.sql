-- Intentos de ingreso por cuenta y dirección. Sustituye al bloqueo de la cuenta completa, que
-- permitía a un tercero dejar a alguien fuera con solo conocer su correo.
-- La cuenta se guarda como SHA-256 del correo para registrar igual las que no existen.
CREATE TABLE login_attempts (
  account_key BINARY(32) NOT NULL,
  -- Dirección IP, bloque de red en IPv6, o '*' para el total de la cuenta.
  source VARCHAR(50) NOT NULL,
  failures SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  window_start DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  last_success_at DATETIME(3) NULL,
  PRIMARY KEY (account_key, source),
  KEY ix_attempts_window (window_start)
);

ALTER TABLE users DROP COLUMN failed_logins, DROP COLUMN locked_until;

-- Descartar un hallazgo pasa a necesitar dos personas, igual que cerrarlo.
ALTER TABLE findings
  MODIFY status ENUM('open', 'in_progress', 'fixed', 'dismissal_review', 'closed', 'risk_accepted', 'false_positive')
    NOT NULL DEFAULT 'open',
  -- Baja de severidad a la espera de otra persona.
  ADD COLUMN proposed_vector VARCHAR(60) NULL,
  ADD COLUMN proposed_by BIGINT UNSIGNED NULL,
  ADD CONSTRAINT fk_findings_proposer FOREIGN KEY (proposed_by) REFERENCES users (id);

-- Aparte: MySQL no combina el cambio de nombre de una clave foránea con otros cambios.
ALTER TABLE findings RENAME COLUMN fixed_by TO submitted_by;

ALTER TABLE finding_events MODIFY kind ENUM('comment', 'status', 'severity') NOT NULL;

-- La cabecera solo avanza de a uno: la cuenta de la API no puede retrocederla ni saltar registros.
CREATE TRIGGER audit_head_advance BEFORE UPDATE ON audit_head FOR EACH ROW
IF NEW.last_id <> OLD.last_id + 1 THEN
  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'La cabecera de auditoria solo avanza de a uno';
END IF;
