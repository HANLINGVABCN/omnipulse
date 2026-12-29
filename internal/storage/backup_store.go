package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type BackupJobRecord struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Enabled         bool       `json:"enabled"`
	SourceKind      string     `json:"source_kind"`      // master_full | node_paths
	SourceNodeID    string     `json:"source_node_id"`   // required when source_kind == node_paths
	SourcePaths     []string   `json:"source_paths"`     // absolute paths on target node
	TargetMountID   string     `json:"target_mount_id"`  // drive_mounts.id
	TargetDir       string     `json:"target_dir"`       // relative folder inside mount, e.g. /omnipulse-backups
	ScheduleKind    string     `json:"schedule_kind"`    // daily | weekly | interval | manual
	ScheduleTime    string     `json:"schedule_time"`    // HH:MM
	ScheduleWeekday int        `json:"schedule_weekday"` // 0 (Sun) .. 6 (Sat)
	IntervalHours   int        `json:"interval_hours"`   // 1..168
	RetentionCount  int        `json:"retention_count"`  // keep newest N archives
	NotifyOnFail    bool       `json:"notify_on_fail"`
	NotifyOnOK      bool       `json:"notify_on_ok"`
	LastRunAt       *time.Time `json:"last_run_at,omitempty"`
	LastStatus      string     `json:"last_status"`
	LastError       string     `json:"last_error"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

type BackupRunRecord struct {
	ID            string     `json:"id"`
	JobID         string     `json:"job_id"`
	JobName       string     `json:"job_name"`
	Status        string     `json:"status"` // running | ok | failed
	FilePath      string     `json:"file_path"`
	TargetMountID string     `json:"target_mount_id"`
	SizeBytes     int64      `json:"size_bytes"`
	DurationMs    int64      `json:"duration_ms"`
	ErrorMsg      string     `json:"error_msg"`
	StartedAt     time.Time  `json:"started_at"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
}

func (s *Store) initBackupSchema() error {
	schema := `
CREATE TABLE IF NOT EXISTS backup_jobs (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	source_kind TEXT NOT NULL DEFAULT 'master_full',
	source_node_id TEXT NOT NULL DEFAULT '',
	source_paths_json TEXT NOT NULL DEFAULT '[]',
	target_mount_id TEXT NOT NULL,
	target_dir TEXT NOT NULL DEFAULT '/omnipulse-backups',
	schedule_kind TEXT NOT NULL DEFAULT 'daily',
	schedule_time TEXT NOT NULL DEFAULT '03:00',
	schedule_weekday INTEGER NOT NULL DEFAULT 0,
	interval_hours INTEGER NOT NULL DEFAULT 24,
	retention_count INTEGER NOT NULL DEFAULT 7,
	notify_on_fail INTEGER NOT NULL DEFAULT 1,
	notify_on_ok INTEGER NOT NULL DEFAULT 0,
	last_run_at DATETIME,
	last_status TEXT NOT NULL DEFAULT '',
	last_error TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_runs (
	id TEXT PRIMARY KEY,
	job_id TEXT NOT NULL,
	job_name TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'running',
	file_path TEXT NOT NULL DEFAULT '',
	target_mount_id TEXT NOT NULL DEFAULT '',
	size_bytes INTEGER NOT NULL DEFAULT 0,
	duration_ms INTEGER NOT NULL DEFAULT 0,
	error_msg TEXT NOT NULL DEFAULT '',
	started_at DATETIME NOT NULL,
	finished_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_backup_runs_job_time ON backup_runs(job_id, started_at DESC);
`
	_, err := s.db.Exec(schema)
	return err
}

func (s *Store) ListBackupJobs() ([]BackupJobRecord, error) {
	rows, err := s.db.Query(`
		SELECT id, name, enabled, source_kind, source_node_id, source_paths_json,
		       target_mount_id, target_dir, schedule_kind, schedule_time, schedule_weekday,
		       interval_hours, retention_count, notify_on_fail, notify_on_ok,
		       last_run_at, last_status, last_error, created_at, updated_at
		FROM backup_jobs ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]BackupJobRecord, 0)
	for rows.Next() {
		j, err := scanBackupJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, nil
}

func (s *Store) GetBackupJob(id string) (*BackupJobRecord, error) {
	row := s.db.QueryRow(`
		SELECT id, name, enabled, source_kind, source_node_id, source_paths_json,
		       target_mount_id, target_dir, schedule_kind, schedule_time, schedule_weekday,
		       interval_hours, retention_count, notify_on_fail, notify_on_ok,
		       last_run_at, last_status, last_error, created_at, updated_at
		FROM backup_jobs WHERE id=?`, id)
	j, err := scanBackupJob(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &j, nil
}

func scanBackupJob(sc interface{ Scan(...any) error }) (BackupJobRecord, error) {
	var j BackupJobRecord
	var enabled, notifyFail, notifyOK int
	var pathsRaw string
	var lastRun sql.NullTime
	err := sc.Scan(
		&j.ID, &j.Name, &enabled, &j.SourceKind, &j.SourceNodeID, &pathsRaw,
		&j.TargetMountID, &j.TargetDir, &j.ScheduleKind, &j.ScheduleTime, &j.ScheduleWeekday,
		&j.IntervalHours, &j.RetentionCount, &notifyFail, &notifyOK,
		&lastRun, &j.LastStatus, &j.LastError, &j.CreatedAt, &j.UpdatedAt,
	)
	if err != nil {
		return j, err
	}
	j.Enabled = enabled == 1
	j.NotifyOnFail = notifyFail == 1
	j.NotifyOnOK = notifyOK == 1
	_ = json.Unmarshal([]byte(pathsRaw), &j.SourcePaths)
	if j.SourcePaths == nil {
		j.SourcePaths = []string{}
	}
	if lastRun.Valid {
		t := lastRun.Time
		j.LastRunAt = &t
	}
	return j, nil
}

func (s *Store) UpsertBackupJob(j BackupJobRecord) error {
	j.ID = strings.TrimSpace(j.ID)
	j.Name = strings.TrimSpace(j.Name)
	j.TargetMountID = strings.TrimSpace(j.TargetMountID)
	if j.ID == "" || j.Name == "" || j.TargetMountID == "" {
		return fmt.Errorf("备份任务名称与目标存储挂载不能为空")
	}
	switch j.SourceKind {
	case "master_full", "node_paths":
	default:
		j.SourceKind = "master_full"
	}
	if j.SourceKind == "node_paths" {
		if strings.TrimSpace(j.SourceNodeID) == "" || len(j.SourcePaths) == 0 {
			return fmt.Errorf("节点目录备份需要选择源节点并填写至少一个绝对路径")
		}
	}
	if strings.TrimSpace(j.TargetDir) == "" {
		j.TargetDir = "/omnipulse-backups"
	}
	if !strings.HasPrefix(j.TargetDir, "/") {
		j.TargetDir = "/" + j.TargetDir
	}
	switch j.ScheduleKind {
	case "daily", "weekly", "interval", "manual":
	default:
		j.ScheduleKind = "daily"
	}
	if strings.TrimSpace(j.ScheduleTime) == "" {
		j.ScheduleTime = "03:00"
	}
	if j.ScheduleWeekday < 0 || j.ScheduleWeekday > 6 {
		j.ScheduleWeekday = 0
	}
	if j.IntervalHours < 1 {
		j.IntervalHours = 24
	}
	if j.RetentionCount < 1 {
		j.RetentionCount = 7
	}
	if j.RetentionCount > 90 {
		j.RetentionCount = 90
	}
	if j.SourcePaths == nil {
		j.SourcePaths = []string{}
	}
	pathsJSON, _ := json.Marshal(j.SourcePaths)
	enabled, notifyFail, notifyOK := 0, 0, 0
	if j.Enabled {
		enabled = 1
	}
	if j.NotifyOnFail {
		notifyFail = 1
	}
	if j.NotifyOnOK {
		notifyOK = 1
	}
	now := time.Now().UTC()
	if j.CreatedAt.IsZero() {
		j.CreatedAt = now
	}
	_, err := s.db.Exec(`
		INSERT INTO backup_jobs (
			id, name, enabled, source_kind, source_node_id, source_paths_json,
			target_mount_id, target_dir, schedule_kind, schedule_time, schedule_weekday,
			interval_hours, retention_count, notify_on_fail, notify_on_ok,
			last_run_at, last_status, last_error, created_at, updated_at
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
			name=excluded.name,
			enabled=excluded.enabled,
			source_kind=excluded.source_kind,
			source_node_id=excluded.source_node_id,
			source_paths_json=excluded.source_paths_json,
			target_mount_id=excluded.target_mount_id,
			target_dir=excluded.target_dir,
			schedule_kind=excluded.schedule_kind,
			schedule_time=excluded.schedule_time,
			schedule_weekday=excluded.schedule_weekday,
			interval_hours=excluded.interval_hours,
			retention_count=excluded.retention_count,
			notify_on_fail=excluded.notify_on_fail,
			notify_on_ok=excluded.notify_on_ok,
			last_run_at=excluded.last_run_at,
			last_status=excluded.last_status,
			last_error=excluded.last_error,
			updated_at=excluded.updated_at`,
		j.ID, j.Name, enabled, j.SourceKind, j.SourceNodeID, string(pathsJSON),
		j.TargetMountID, j.TargetDir, j.ScheduleKind, j.ScheduleTime, j.ScheduleWeekday,
		j.IntervalHours, j.RetentionCount, notifyFail, notifyOK,
		j.LastRunAt, j.LastStatus, j.LastError, j.CreatedAt, now,
	)
	return err
}

func (s *Store) UpdateBackupJobLastRun(jobID, status, errMsg string, runAt time.Time) error {
	_, err := s.db.Exec(`
		UPDATE backup_jobs SET last_run_at=?, last_status=?, last_error=?, updated_at=? WHERE id=?`,
		runAt.UTC(), status, errMsg, time.Now().UTC(), jobID)
	return err
}

func (s *Store) DeleteBackupJob(id string) error {
	_, err := s.db.Exec(`DELETE FROM backup_jobs WHERE id=?`, id)
	return err
}

func (s *Store) InsertBackupRun(r BackupRunRecord) error {
	_, err := s.db.Exec(`
		INSERT INTO backup_runs (
			id, job_id, job_name, status, file_path, target_mount_id, size_bytes, duration_ms, error_msg, started_at, finished_at
		) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.JobID, r.JobName, r.Status, r.FilePath, r.TargetMountID, r.SizeBytes, r.DurationMs, r.ErrorMsg, r.StartedAt.UTC(), r.FinishedAt,
	)
	return err
}

func (s *Store) UpdateBackupRun(r BackupRunRecord) error {
	_, err := s.db.Exec(`
		UPDATE backup_runs
		SET status=?, file_path=?, size_bytes=?, duration_ms=?, error_msg=?, finished_at=?
		WHERE id=?`,
		r.Status, r.FilePath, r.SizeBytes, r.DurationMs, r.ErrorMsg, r.FinishedAt, r.ID,
	)
	return err
}

func (s *Store) ListBackupRuns(jobID string, limit int) ([]BackupRunRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 60
	}
	var rows *sql.Rows
	var err error
	if strings.TrimSpace(jobID) != "" {
		rows, err = s.db.Query(`
			SELECT id, job_id, job_name, status, file_path, target_mount_id, size_bytes, duration_ms, error_msg, started_at, finished_at
			FROM backup_runs WHERE job_id=? ORDER BY started_at DESC LIMIT ?`, jobID, limit)
	} else {
		rows, err = s.db.Query(`
			SELECT id, job_id, job_name, status, file_path, target_mount_id, size_bytes, duration_ms, error_msg, started_at, finished_at
			FROM backup_runs ORDER BY started_at DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]BackupRunRecord, 0)
	for rows.Next() {
		var r BackupRunRecord
		var fin sql.NullTime
		if err := rows.Scan(&r.ID, &r.JobID, &r.JobName, &r.Status, &r.FilePath, &r.TargetMountID,
			&r.SizeBytes, &r.DurationMs, &r.ErrorMsg, &r.StartedAt, &fin); err != nil {
			return nil, err
		}
		if fin.Valid {
			t := fin.Time
			r.FinishedAt = &t
		}
		out = append(out, r)
	}
	return out, nil
}

func (s *Store) GetBackupRun(id string) (*BackupRunRecord, error) {
	row := s.db.QueryRow(`
		SELECT id, job_id, job_name, status, file_path, target_mount_id, size_bytes, duration_ms, error_msg, started_at, finished_at
		FROM backup_runs WHERE id=?`, id)
	var r BackupRunRecord
	var fin sql.NullTime
	if err := row.Scan(&r.ID, &r.JobID, &r.JobName, &r.Status, &r.FilePath, &r.TargetMountID,
		&r.SizeBytes, &r.DurationMs, &r.ErrorMsg, &r.StartedAt, &fin); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	if fin.Valid {
		t := fin.Time
		r.FinishedAt = &t
	}
	return &r, nil
}

func (s *Store) DeleteBackupRun(id string) error {
	_, err := s.db.Exec(`DELETE FROM backup_runs WHERE id=?`, id)
	return err
}
