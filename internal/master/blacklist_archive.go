package master

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/HANLINGVABCN/omnipulse/internal/storage"
)

func (s *Server) handleFirewallBlacklistArchive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	group := strings.TrimSpace(r.URL.Query().Get("group"))
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	reason := strings.TrimSpace(r.URL.Query().Get("reason"))
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	pageSize, _ := strconv.Atoi(r.URL.Query().Get("page_size"))
	if page < 1 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 60
	}

	items, total, err := s.store.QueryFirewallBlacklistArchive(q, group, status, reason, page, pageSize)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	st, _ := s.store.FirewallBlacklistArchiveStats()
	if st == nil {
		st = &storage.BlacklistArchiveStats{
			ByReason: map[string]int{},
			Auto:     storage.BlacklistGroupStats{ByReason: map[string]int{}},
			Manual:   storage.BlacklistGroupStats{ByReason: map[string]int{}},
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"total":     total,
		"page":      page,
		"page_size": pageSize,
		"group":     group,
		"status":    status,
		"items":     items,
		"stats":     st,
	})
}

func (s *Server) handleFirewallBlacklistArchiveBatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<20)
	var req struct {
		Mode      string   `json:"mode"`
		CIDRs     []string `json:"cidrs"`
		Query     string   `json:"q"`
		Group     string   `json:"group"`
		Status    string   `json:"status"`
		Reason    string   `json:"reason"`
		NewReason string   `json:"new_reason"`
		TTLHours  int      `json:"ttl_hours"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}

	switch strings.ToLower(strings.TrimSpace(req.Mode)) {
	case "reban_cidrs", "reban_filter":
		var rawCIDRs []string
		if strings.ToLower(strings.TrimSpace(req.Mode)) == "reban_cidrs" {
			rawCIDRs = req.CIDRs
		} else {
			list, err := s.store.ListFirewallBlacklistArchiveCIDRsByFilter(req.Query, req.Group, req.Status, req.Reason, 100000)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			rawCIDRs = list
		}
		prot := s.allProtectedCIDRs()
		isProt := func(c string) bool {
			if s.hub != nil && s.hub.correlator != nil {
				return s.hub.correlator.IsProtected(c, prot)
			}
			return false
		}
		valid, skippedProt, skippedInv := parseBulkCIDRText(strings.Join(rawCIDRs, "\n"), isProt)
		if len(valid) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok": true, "reban_count": 0, "skipped_protected": skippedProt, "skipped_invalid": skippedInv,
			})
			return
		}
		var exp *time.Time
		if req.TTLHours > 0 {
			t := time.Now().UTC().Add(time.Duration(req.TTLHours) * time.Hour)
			exp = &t
		}
		rsn := strings.TrimSpace(req.NewReason)
		if rsn == "" {
			rsn = "manual"
		}
		rebanCnt, ver, err := s.store.BatchUpsertFirewallBlacklist(valid, rsn, "master", exp)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if s.hub != nil {
			s.hub.PushAllFirewallNodes()
		}
		s.refreshGuardFirewallMemory()
		activeTotal, _, _ := s.store.CountFirewallBlacklist(true)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":                true,
			"reban_count":       rebanCnt,
			"skipped_protected": skippedProt,
			"skipped_invalid":   skippedInv,
			"active_total":      activeTotal,
			"version":           ver,
		})
		return

	case "delete_cidrs":
		n, err := s.store.DeleteFirewallBlacklistArchiveByCIDRs(req.CIDRs)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		archTotal, _ := s.store.CountFirewallBlacklistArchive()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": n, "archive_total": archTotal})
		return

	case "delete_filter":
		n, err := s.store.DeleteFirewallBlacklistArchiveByFilter(req.Query, req.Group, req.Status, req.Reason)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		archTotal, _ := s.store.CountFirewallBlacklistArchive()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": n, "archive_total": archTotal})
		return

	default:
		http.Error(w, "unsupported archive batch mode", http.StatusBadRequest)
		return
	}
}

func (s *Server) handleFirewallBlacklistArchiveExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	group := strings.TrimSpace(r.URL.Query().Get("group"))
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	reason := strings.TrimSpace(r.URL.Query().Get("reason"))

	fname := "omnipulse-blacklist-archive.txt"
	if group == "auto" {
		fname = "omnipulse-blacklist-archive-auto.txt"
	} else if group == "manual" {
		fname = "omnipulse-blacklist-archive-manual.txt"
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+fname+`"`)

	_ = s.store.StreamFirewallBlacklistArchiveCIDRs(q, group, status, reason, func(cidr string) error {
		_, err := io.WriteString(w, cidr+"\n")
		return err
	})
}
