package master

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/security"
	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func (s *Server) handleBackupsOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	jobs, err := s.store.ListBackupJobs()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	runs, _ := s.store.ListBackupRuns("", 60)
	mounts, _ := s.buildDriveMountDTOs(r)
	nodes, _ := s.store.ListNodes(s.cfg.TenantID, "")
	nodeList := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		if n.NodeType == "proxy" {
			continue
		}
		nodeList = append(nodeList, map[string]any{
			"node_id": n.ID,
			"alias":   n.Alias,
			"online":  s.hub.IsNodeOnline(n.ID),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"jobs":   jobs,
		"runs":   runs,
		"mounts": mounts,
		"nodes":  nodeList,
	})
}

func (s *Server) handleBackupJobs(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		jobs, err := s.store.ListBackupJobs()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})

	case http.MethodPost:
		var job storage.BackupJobRecord
		if err := json.NewDecoder(r.Body).Decode(&job); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(job.ID) == "" {
			hexID, _ := security.GenerateSecretHex(6)
			job.ID = "bkj_" + hexID
		}
		if err := s.store.UpsertBackupJob(job); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		saved, _ := s.store.GetBackupJob(job.ID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": saved})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleBackupJobByID(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/backups/jobs/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	id := parts[0]

	if len(parts) == 2 && parts[1] == "run" {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		runCtx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
		defer cancel()
		run, err := s.backupCenter.RunJobNow(runCtx, id)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error(), "run": run})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "run": run})
		return
	}

	switch r.Method {
	case http.MethodPut, http.MethodPost:
		existing, err := s.store.GetBackupJob(id)
		if err != nil || existing == nil {
			http.Error(w, "backup job not found", http.StatusNotFound)
			return
		}
		var job storage.BackupJobRecord
		if err := json.NewDecoder(r.Body).Decode(&job); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		job.ID = id
		job.CreatedAt = existing.CreatedAt
		job.LastRunAt = existing.LastRunAt
		job.LastStatus = existing.LastStatus
		job.LastError = existing.LastError
		if err := s.store.UpsertBackupJob(job); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		saved, _ := s.store.GetBackupJob(id)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": saved})

	case http.MethodDelete:
		if err := s.store.DeleteBackupJob(id); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleBackupRuns(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	jobID := strings.TrimSpace(r.URL.Query().Get("job_id"))
	runs, err := s.store.ListBackupRuns(jobID, 100)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
}

func (s *Server) handleBackupRunByID(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/backups/runs/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	id := parts[0]
	run, err := s.store.GetBackupRun(id)
	if err != nil || run == nil {
		http.Error(w, "backup run not found", http.StatusNotFound)
		return
	}

	if len(parts) == 2 && parts[1] == "download" {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if run.FilePath == "" || run.TargetMountID == "" {
			http.Error(w, "no backup archive available", http.StatusNotFound)
			return
		}
		mount, err := s.store.GetDriveMountByID(run.TargetMountID)
		if err != nil || mount == nil {
			http.Error(w, "target storage mount not found", http.StatusNotFound)
			return
		}
		fs, err := s.openCrossDriveFS(mount)
		if err != nil {
			http.Error(w, "open storage failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		rc, _, err := fs.OpenRead(r.Context(), run.FilePath)
		if err != nil {
			http.Error(w, "read archive failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = rc.Close() }()
		fname := path.Base(run.FilePath)
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(fname, `"`, "")+`"`)
		_, _ = io.Copy(w, rc)
		return
	}

	if len(parts) == 1 && r.Method == http.MethodDelete {
		if r.URL.Query().Get("delete_file") == "1" && run.FilePath != "" && run.TargetMountID != "" {
			if mount, err := s.store.GetDriveMountByID(run.TargetMountID); err == nil && mount != nil {
				if fs, err := s.openCrossDriveFS(mount); err == nil {
					_ = fs.Delete(r.Context(), run.FilePath)
				}
			}
		}
		if err := s.store.DeleteBackupRun(id); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}

	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}
