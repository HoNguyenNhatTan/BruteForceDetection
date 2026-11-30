-- Schema database cho dự án BruteForceDetection
-- Sinh tự động bằng: flask --app run export-schema  (từ app/models.py)
-- Import vào database TRỐNG bằng phpMyAdmin (tab Import) hoặc dùng: flask --app run init-db

CREATE DATABASE IF NOT EXISTS `bruteforce_db` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE `bruteforce_db`;

CREATE TABLE IF NOT EXISTS users (
	id INTEGER NOT NULL AUTO_INCREMENT, 
	username VARCHAR(32) NOT NULL, 
	email VARCHAR(120) NOT NULL, 
	password_hash VARCHAR(128) NOT NULL, 
	`role` VARCHAR(10) NOT NULL, 
	is_active BOOL NOT NULL, 
	failed_attempts INTEGER NOT NULL, 
	lock_count INTEGER NOT NULL, 
	locked_until DATETIME, 
	session_version INTEGER NOT NULL, 
	last_login_at DATETIME, 
	last_login_ip VARCHAR(45), 
	created_at DATETIME NOT NULL, 
	updated_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT ck_users_role CHECK (role IN ('user', 'admin')), 
	CONSTRAINT ck_users_failed_attempts CHECK (failed_attempts >= 0), 
	UNIQUE (username), 
	UNIQUE (email)
)ENGINE=InnoDB CHARSET=utf8mb4;
CREATE INDEX ix_users_locked_until ON users (locked_until);
CREATE INDEX ix_users_role ON users (`role`);

CREATE TABLE IF NOT EXISTS blocked_ips (
	id INTEGER NOT NULL AUTO_INCREMENT, 
	ip_address VARCHAR(45) NOT NULL, 
	reason VARCHAR(255) NOT NULL, 
	status VARCHAR(10) NOT NULL, 
	blocked_at DATETIME NOT NULL, 
	expires_at DATETIME, 
	block_count INTEGER NOT NULL, 
	blocked_by_id INTEGER, 
	unblocked_at DATETIME, 
	unblocked_by_id INTEGER, 
	PRIMARY KEY (id), 
	CONSTRAINT ck_blocked_ips_status CHECK (status IN ('ACTIVE', 'EXPIRED', 'REMOVED')), 
	UNIQUE (ip_address), 
	FOREIGN KEY(blocked_by_id) REFERENCES users (id) ON DELETE SET NULL, 
	FOREIGN KEY(unblocked_by_id) REFERENCES users (id) ON DELETE SET NULL
)ENGINE=InnoDB CHARSET=utf8mb4;
CREATE INDEX ix_blocked_ips_status_expires ON blocked_ips (status, expires_at);

CREATE TABLE IF NOT EXISTS login_attempts (
	id BIGINT NOT NULL AUTO_INCREMENT, 
	user_id INTEGER, 
	username VARCHAR(64) NOT NULL, 
	source_ip VARCHAR(45) NOT NULL, 
	user_agent VARCHAR(255), 
	status VARCHAR(10) NOT NULL, 
	failure_reason VARCHAR(32), 
	risk_score SMALLINT NOT NULL, 
	attempted_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT ck_login_attempts_status CHECK (status IN ('SUCCESS', 'FAILED', 'BLOCKED')), 
	FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE SET NULL
)ENGINE=InnoDB CHARSET=utf8mb4;
CREATE INDEX ix_login_attempts_ip_time ON login_attempts (source_ip, attempted_at);
CREATE INDEX ix_login_attempts_status_time ON login_attempts (status, attempted_at);
CREATE INDEX ix_login_attempts_user_id ON login_attempts (user_id);
CREATE INDEX ix_login_attempts_username_time ON login_attempts (username, attempted_at);

CREATE TABLE IF NOT EXISTS security_logs (
	id BIGINT NOT NULL AUTO_INCREMENT, 
	event_id VARCHAR(32) NOT NULL, 
	event_type VARCHAR(40) NOT NULL, 
	severity VARCHAR(10) NOT NULL, 
	source_ip VARCHAR(45), 
	username VARCHAR(64), 
	user_id INTEGER, 
	user_agent VARCHAR(255), 
	risk_score SMALLINT NOT NULL, 
	attack_type VARCHAR(40), 
	description VARCHAR(500) NOT NULL, 
	action_taken VARCHAR(255), 
	created_at DATETIME NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (event_id), 
	FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE SET NULL
)ENGINE=InnoDB CHARSET=utf8mb4;
CREATE INDEX ix_security_logs_created_at ON security_logs (created_at);
CREATE INDEX ix_security_logs_ip_time ON security_logs (source_ip, created_at);
CREATE INDEX ix_security_logs_severity_time ON security_logs (severity, created_at);
CREATE INDEX ix_security_logs_type_time ON security_logs (event_type, created_at);
CREATE INDEX ix_security_logs_user_id ON security_logs (user_id);
