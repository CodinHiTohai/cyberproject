-- ============================================================
-- AI-Based Insider Threat Detection & Prevention System
-- Database Schema
-- ============================================================

CREATE DATABASE IF NOT EXISTS threatdetection
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE threatdetection;

-- ------------------------------------------------------------
-- Users Table
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    username        VARCHAR(80)  NOT NULL UNIQUE,
    email           VARCHAR(120) NOT NULL UNIQUE,
    password_hash   VARCHAR(255) NOT NULL,
    full_name       VARCHAR(120),
    department      VARCHAR(100),
    role            ENUM('admin', 'user') NOT NULL DEFAULT 'user',
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    is_locked       BOOLEAN NOT NULL DEFAULT FALSE,
    risk_score      FLOAT NOT NULL DEFAULT 0.0,
    risk_level      ENUM('low', 'medium', 'high', 'critical') NOT NULL DEFAULT 'low',
    last_login      DATETIME,
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_username  (username),
    INDEX idx_email     (email),
    INDEX idx_risk_level (risk_level)
) ENGINE=InnoDB;

-- ------------------------------------------------------------
-- Login Activity Table
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS login_activity (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    user_id         INT NOT NULL,
    ip_address      VARCHAR(45),
    user_agent      VARCHAR(255),
    status          ENUM('success', 'failed', 'locked') NOT NULL,
    failure_reason  VARCHAR(200),
    login_time      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    logout_time     DATETIME,
    session_duration INT COMMENT 'Session duration in seconds',
    is_off_hours    BOOLEAN NOT NULL DEFAULT FALSE,
    is_anomalous    BOOLEAN NOT NULL DEFAULT FALSE,
    anomaly_score   FLOAT,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user_login    (user_id, login_time),
    INDEX idx_status        (status),
    INDEX idx_anomalous     (is_anomalous)
) ENGINE=InnoDB;

-- ------------------------------------------------------------
-- File Access Activity Table
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS file_activity (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    user_id         INT NOT NULL,
    file_path       VARCHAR(500) NOT NULL,
    file_name       VARCHAR(255) NOT NULL,
    operation       ENUM('read', 'write', 'delete', 'copy', 'move', 'execute') NOT NULL,
    file_size       BIGINT COMMENT 'File size in bytes',
    is_sensitive    BOOLEAN NOT NULL DEFAULT FALSE,
    access_time     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    is_off_hours    BOOLEAN NOT NULL DEFAULT FALSE,
    is_anomalous    BOOLEAN NOT NULL DEFAULT FALSE,
    anomaly_score   FLOAT,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user_file     (user_id, access_time),
    INDEX idx_sensitive     (is_sensitive),
    INDEX idx_anomalous     (is_anomalous)
) ENGINE=InnoDB;

-- ------------------------------------------------------------
-- System Activity Table (general events)
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS system_activity (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    user_id         INT NOT NULL,
    activity_type   VARCHAR(100) NOT NULL,
    description     TEXT,
    source_ip       VARCHAR(45),
    resource        VARCHAR(300),
    action          VARCHAR(100),
    result          ENUM('success', 'failure', 'blocked') NOT NULL DEFAULT 'success',
    activity_time   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    is_anomalous    BOOLEAN NOT NULL DEFAULT FALSE,
    anomaly_score   FLOAT,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user_activity (user_id, activity_time),
    INDEX idx_activity_type (activity_type),
    INDEX idx_anomalous     (is_anomalous)
) ENGINE=InnoDB;

-- ------------------------------------------------------------
-- Security Alerts Table
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS security_alerts (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    user_id         INT NOT NULL,
    alert_type      VARCHAR(100) NOT NULL,
    severity        ENUM('low', 'medium', 'high', 'critical') NOT NULL DEFAULT 'medium',
    title           VARCHAR(255) NOT NULL,
    description     TEXT NOT NULL,
    evidence        TEXT COMMENT 'JSON evidence details',
    status          ENUM('open', 'investigating', 'resolved', 'false_positive') NOT NULL DEFAULT 'open',
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    resolved_at     DATETIME,
    resolved_by     INT,
    resolution_note TEXT,
    FOREIGN KEY (user_id)      REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (resolved_by)  REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_user_alerts   (user_id, created_at),
    INDEX idx_severity      (severity),
    INDEX idx_status        (status)
) ENGINE=InnoDB;

-- ------------------------------------------------------------
-- Risk Score History Table
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS risk_score_history (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    user_id         INT NOT NULL,
    risk_score      FLOAT NOT NULL,
    risk_level      ENUM('low', 'medium', 'high', 'critical') NOT NULL,
    contributing_factors TEXT COMMENT 'JSON list of risk factors',
    calculated_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user_risk (user_id, calculated_at)
) ENGINE=InnoDB;

-- ------------------------------------------------------------
-- ML Model Metadata Table
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ml_models (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    model_name      VARCHAR(100) NOT NULL,
    model_version   VARCHAR(20)  NOT NULL,
    algorithm       VARCHAR(100) NOT NULL DEFAULT 'IsolationForest',
    trained_on      DATETIME NOT NULL,
    accuracy        FLOAT,
    parameters      TEXT COMMENT 'JSON model parameters',
    model_path      VARCHAR(500),
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- ------------------------------------------------------------
-- Audit Log Table
-- ------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_log (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    user_id         INT,
    action          VARCHAR(200) NOT NULL,
    target_type     VARCHAR(100),
    target_id       INT,
    details         TEXT,
    ip_address      VARCHAR(45),
    timestamp       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_user_audit    (user_id, timestamp),
    INDEX idx_action        (action)
) ENGINE=InnoDB;

-- ============================================================
-- Seed Data
-- ============================================================

-- Admin user (password: Admin@1234)
INSERT INTO users (username, email, password_hash, full_name, department, role, is_active, risk_score, risk_level)
VALUES (
    'admin',
    'admin@threatdetection.local',
    '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TsCkH7c3LpWhQzHiCVkk0Ls7Uy5a',
    'System Administrator',
    'IT Security',
    'admin',
    TRUE,
    5.0,
    'low'
);

-- Sample regular users
INSERT INTO users (username, email, password_hash, full_name, department, role, is_active, risk_score, risk_level) VALUES
('john.doe',    'john.doe@company.local',    '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TsCkH7c3LpWhQzHiCVkk0Ls7Uy5a', 'John Doe',    'Finance',    'user', TRUE, 12.5, 'low'),
('jane.smith',  'jane.smith@company.local',  '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TsCkH7c3LpWhQzHiCVkk0Ls7Uy5a', 'Jane Smith',  'HR',         'user', TRUE, 45.0, 'medium'),
('bob.wilson',  'bob.wilson@company.local',  '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TsCkH7c3LpWhQzHiCVkk0Ls7Uy5a', 'Bob Wilson',  'Engineering','user', TRUE, 78.5, 'high'),
('alice.jones', 'alice.jones@company.local', '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TsCkH7c3LpWhQzHiCVkk0Ls7Uy5a', 'Alice Jones', 'Sales',      'user', TRUE, 25.0, 'low'),
('charlie.b',   'charlie.b@company.local',   '$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TsCkH7c3LpWhQzHiCVkk0Ls7Uy5a', 'Charlie Brown','Legal',    'user', TRUE, 92.0, 'critical');
