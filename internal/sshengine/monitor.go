package sshengine

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"
)

const linuxMetricsCollectCmd = `awk '/^cpu /{print "CPU",$2,$3,$4,$5,$6,$7,$8,$9}' /proc/stat 2>/dev/null
awk '/^(MemTotal|MemAvailable|MemFree|Buffers|Cached):/{print $1,$2}' /proc/meminfo 2>/dev/null
cat /proc/loadavg 2>/dev/null | awk '{print "LOAD",$1}'
cat /proc/uptime 2>/dev/null | awk '{print "UP",$1}'
df -kP / 2>/dev/null | awk 'NR==2{print "DISK",$2,$3,$5}'
awk 'NR>2 && $1 !~ /^lo:/{gsub(/:/," ",$0); rx+=$2; tx+=$10} END{print "NET",rx+0,tx+0}' /proc/net/dev 2>/dev/null`

type hostProbeState struct {
	hostID  string
	name    string
	state   string // "ok" | "offline" | "connecting" | "error"
	errMsg  string
	last    *ProbeSample
	samples []ProbeSample
}

type probeHub struct {
	engine *Engine

	mu     sync.RWMutex
	states map[string]*hostProbeState
}

func newProbeHub(engine *Engine) *probeHub {
	return &probeHub{
		engine: engine,
		states: make(map[string]*hostProbeState),
	}
}

func (p *probeHub) Snapshot() []map[string]any {
	hosts := p.engine.ListHosts()
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]map[string]any, 0, len(hosts))
	for _, h := range hosts {
		st := p.states[h.ID]
		item := map[string]any{
			"hostId": h.ID,
			"name":   h.Name,
			"state":  "idle",
			"error":  nil,
			"sample": nil,
		}
		if st != nil {
			item["state"] = st.state
			if st.errMsg != "" {
				item["error"] = st.errMsg
			}
			if st.last != nil {
				item["sample"] = st.last
			}
		} else if h.Online != nil {
			if *h.Online {
				item["state"] = "online"
			} else {
				item["state"] = "offline"
			}
		}
		out = append(out, item)
	}
	return out
}

func (p *probeHub) Last(hostID string) *ProbeSample {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if st := p.states[hostID]; st != nil && st.last != nil {
		cp := *st.last
		return &cp
	}
	return nil
}

func (p *probeHub) HistoryTail(hostID string, n int) []ProbeSample {
	p.mu.RLock()
	defer p.mu.RUnlock()
	st := p.states[hostID]
	if st == nil || len(st.samples) == 0 {
		return []ProbeSample{}
	}
	if n <= 0 || n >= len(st.samples) {
		cp := make([]ProbeSample, len(st.samples))
		copy(cp, st.samples)
		return cp
	}
	cp := make([]ProbeSample, n)
	copy(cp, st.samples[len(st.samples)-n:])
	return cp
}

func (p *probeHub) recordLocked(hostID, name, state, errMsg string, sample *ProbeSample) map[string]any {
	st := p.states[hostID]
	if st == nil {
		st = &hostProbeState{hostID: hostID}
		p.states[hostID] = st
	}
	st.name = name
	st.state = state
	st.errMsg = errMsg
	if sample != nil {
		cp := *sample
		st.last = &cp
		st.samples = append(st.samples, cp)
		if len(st.samples) > 300 {
			st.samples = st.samples[len(st.samples)-300:]
		}
	}

	ev := map[string]any{
		"type":   "probe",
		"hostId": hostID,
		"name":   name,
		"state":  state,
		"error":  nil,
		"sample": sample,
	}
	if errMsg != "" {
		ev["error"] = errMsg
	}
	return ev
}

func (p *probeHub) record(hostID, name, state, errMsg string, sample *ProbeSample) {
	p.mu.Lock()
	ev := p.recordLocked(hostID, name, state, errMsg, sample)
	p.mu.Unlock()

	if p.engine.HasWSClients() {
		p.engine.BroadcastAll(ev)
	}
}

func (p *probeHub) RunLoop(ctx context.Context) {
	p.syncManagedNodesFromMaster()
	ticker := time.NewTicker(4 * time.Second)
	defer ticker.Stop()
	var manualTick int
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.syncManagedNodesFromMaster()
			manualTick++
			// Poll manual (non-managed) hosts gently every ~16s when UI has active WS viewers
			if manualTick%4 == 0 && p.engine.HasWSClients() {
				p.pollManualHosts(ctx)
			}
		}
	}
}

func (p *probeHub) syncManagedNodesFromMaster() {
	if p.engine.hooks.ListNodes == nil {
		return
	}
	now := time.Now()
	nowSec := now.Unix()
	nowMs := now.UnixMilli()
	nodes := p.engine.hooks.ListNodes()
	manuals := p.engine.listManualHosts()
	validIDs := make(map[string]bool, len(nodes)+len(manuals))
	for _, h := range manuals {
		validIDs[h.ID] = true
	}
	hasClients := p.engine.HasWSClients()
	var batch []map[string]any
	if hasClients && len(nodes) > 0 {
		batch = make([]map[string]any, 0, len(nodes))
	}

	p.mu.Lock()
	for _, n := range nodes {
		hostID := p.engine.managedHostID(n.NodeID)
		validIDs[hostID] = true
		var ev map[string]any
		if !n.AgentOnline && n.Status != "online" {
			ev = p.recordLocked(hostID, n.Alias, "offline", "节点离线", nil)
		} else if n.SysMetrics == nil {
			ev = p.recordLocked(hostID, n.Alias, "online", "", nil)
		} else {
			m := n.SysMetrics
			memTotalKB := float64(m.MemTotal) / 1024.0
			memUsedKB := float64(m.MemUsed) / 1024.0
			memPct := 0.0
			if memTotalKB > 0 {
				memPct = math.Round((memUsedKB/memTotalKB)*1000) / 10
			}
			diskTotalKB := float64(m.DiskTotal) / 1024.0
			diskUsedKB := float64(m.DiskUsed) / 1024.0
			diskPct := 0.0
			if diskTotalKB > 0 {
				diskPct = math.Round((diskUsedKB/diskTotalKB)*1000) / 10
			}
			sample := &ProbeSample{
				T:           nowSec,
				tMs:         nowMs,
				CPU:         math.Round(m.CPUPercent*10) / 10,
				MemTotal:    memTotalKB,
				MemUsed:     memUsedKB,
				MemPct:      memPct,
				Load1:       math.Round(m.Load1*100) / 100,
				Rx:          float64(m.NetRxBytes),
				Tx:          float64(m.NetTxBytes),
				RxSum:       float64(m.NetRxBytes),
				TxSum:       float64(m.NetTxBytes),
				RxS:         float64(m.NetRxRate),
				TxS:         float64(m.NetTxRate),
				DiskPct:     diskPct,
				DiskTotalKB: diskTotalKB,
				DiskUsedKB:  diskUsedKB,
				Uptime:      float64(m.BootUptimeSec),
				OS:          m.OS,
				Platform:    m.PlatformEnv,
			}
			ev = p.recordLocked(hostID, n.Alias, "online", "", sample)
		}
		if hasClients {
			batch = append(batch, ev)
		}
	}
	for id := range p.states {
		if !validIDs[id] {
			delete(p.states, id)
		}
	}
	p.mu.Unlock()

	if len(batch) > 0 {
		p.engine.BroadcastAll(map[string]any{
			"type":  "probe-batch",
			"items": batch,
		})
	}
}

func (p *probeHub) pollManualHosts(ctx context.Context) {
	manuals := p.engine.listManualHosts()
	for _, h := range manuals {
		host := h
		go func() {
			pctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			prev := p.Last(host.ID)
			out, err := p.engine.pool.ExecString(pctx, host.ID, linuxMetricsCollectCmd, 8*time.Second)
			if err != nil {
				var se *SSHError
				if errors.As(err, &se) && se.HostKey != nil {
					p.record(host.ID, host.Name, "host-key-required", se.Message, nil)
					p.engine.BroadcastAll(map[string]any{
						"type":        "ssh-host-key-required",
						"key":         se.HostKey,
						"retryHostId": host.ID,
					})
					return
				}
				p.record(host.ID, host.Name, "error", err.Error(), nil)
				return
			}
			sample := parseLinuxMetrics(out, prev)
			if sample == nil {
				p.record(host.ID, host.Name, "error", "指标解析失败", nil)
				return
			}
			p.record(host.ID, host.Name, "online", "", sample)
		}()
	}
}

func parseLinuxMetrics(raw string, prev *ProbeSample) *ProbeSample {
	var cpuTotal, cpuIdle float64
	var memTotal, memAvail, memFree, buffers, cached float64
	var load1, uptime, diskTotal, diskUsed, diskPct, rxSum, txSum float64
	var hasMem bool

	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "CPU":
			var sum float64
			for i := 1; i < len(fields); i++ {
				v, _ := strconv.ParseFloat(fields[i], 64)
				sum += v
				if i == 4 || i == 5 { // idle + iowait
					cpuIdle += v
				}
			}
			cpuTotal = sum
		case "MemTotal:":
			memTotal, _ = strconv.ParseFloat(fields[1], 64)
			hasMem = true
		case "MemAvailable:":
			memAvail, _ = strconv.ParseFloat(fields[1], 64)
		case "MemFree:":
			memFree, _ = strconv.ParseFloat(fields[1], 64)
		case "Buffers:":
			buffers, _ = strconv.ParseFloat(fields[1], 64)
		case "Cached:":
			cached, _ = strconv.ParseFloat(fields[1], 64)
		case "LOAD":
			load1, _ = strconv.ParseFloat(fields[1], 64)
		case "UP":
			uptime, _ = strconv.ParseFloat(fields[1], 64)
		case "DISK":
			if len(fields) >= 4 {
				diskTotal, _ = strconv.ParseFloat(fields[1], 64)
				diskUsed, _ = strconv.ParseFloat(fields[2], 64)
				diskPct, _ = strconv.ParseFloat(strings.TrimSuffix(fields[3], "%"), 64)
			}
		case "NET":
			if len(fields) >= 3 {
				rxSum, _ = strconv.ParseFloat(fields[1], 64)
				txSum, _ = strconv.ParseFloat(fields[2], 64)
			}
		}
	}
	if !hasMem || memTotal <= 0 {
		return nil
	}
	if memAvail <= 0 {
		memAvail = memFree + buffers + cached
	}
	memUsed := math.Max(0, memTotal-memAvail)
	memPct := math.Round((memUsed/memTotal)*1000) / 10

	now := time.Now()
	nowSec := now.Unix()
	nowMs := now.UnixMilli()
	var cpuPct, rxS, txS float64
	if prev != nil && prev.CPUTotal > 0 && cpuTotal > prev.CPUTotal {
		dt := cpuTotal - prev.CPUTotal
		di := math.Max(0, cpuIdle-prev.CPUIdle)
		cpuPct = math.Round(((dt-di)/dt)*1000) / 10
		if cpuPct < 0 {
			cpuPct = 0
		}
		if cpuPct > 100 {
			cpuPct = 100
		}
	}
	prevMs := int64(0)
	if prev != nil {
		prevMs = prev.tMs
		if prevMs == 0 && prev.T > 0 {
			prevMs = prev.T * 1000
		}
	}
	if prev != nil && nowMs > prevMs {
		elapsed := float64(nowMs-prevMs) / 1000.0
		if elapsed > 0 {
			if rxSum >= prev.RxSum {
				rxS = (rxSum - prev.RxSum) / elapsed
			}
			if txSum >= prev.TxSum {
				txS = (txSum - prev.TxSum) / elapsed
			}
		}
	}

	return &ProbeSample{
		T:           nowSec,
		tMs:         nowMs,
		CPU:         cpuPct,
		CPUTotal:    cpuTotal,
		CPUIdle:     cpuIdle,
		MemTotal:    memTotal,
		MemUsed:     memUsed,
		MemPct:      memPct,
		Load1:       load1,
		Rx:          rxSum,
		Tx:          txSum,
		RxSum:       rxSum,
		TxSum:       txSum,
		RxS:         rxS,
		TxS:         txS,
		DiskPct:     diskPct,
		DiskTotalKB: diskTotal,
		DiskUsedKB:  diskUsed,
		Uptime:      uptime,
	}
}

func (e *Engine) CollectFreshMetrics(ctx context.Context, hostID string) (*ProbeSample, bool, error) {
	if cached := e.probes.Last(hostID); cached != nil && time.Now().Unix()-cached.T < 10 {
		return cached, true, nil
	}
	cmd := fmt.Sprintf("%s; printf '\\n===SECOND_SAMPLE===\\n'; sleep 0.25; %s", linuxMetricsCollectCmd, linuxMetricsCollectCmd)
	res, err := e.pool.ExecResult(ctx, hostID, cmd, 15*time.Second, maxOutputLimit)
	if err != nil {
		return nil, false, err
	}
	first, second, ok := strings.Cut(res.Stdout, "===SECOND_SAMPLE===")
	if !ok {
		return nil, false, fmt.Errorf("指标采样不完整")
	}
	s1 := parseLinuxMetrics(first, nil)
	if s1 == nil {
		return nil, false, fmt.Errorf("指标解析失败")
	}
	s1.tMs -= 250
	s2 := parseLinuxMetrics(second, s1)
	if s2 == nil {
		return nil, false, fmt.Errorf("指标解析失败")
	}
	return s2, false, nil
}

func formatMetricsSummary(m *ProbeSample) string {
	if m == nil {
		return "暂无性能数据"
	}
	disk := fmt.Sprintf("根分区使用 %.0f%%", m.DiskPct)
	if m.DiskTotalKB > 0 {
		disk = fmt.Sprintf("根分区已用 %.1f/%.0fGB (%.0f%%)", m.DiskUsedKB/1048576.0, m.DiskTotalKB/1048576.0, m.DiskPct)
	}
	return strings.Join([]string{
		fmt.Sprintf("CPU 使用率 %.1f%%", m.CPU),
		fmt.Sprintf("内存 %.0f/%.0fMB (%.0f%%)", m.MemUsed/1024.0, m.MemTotal/1024.0, m.MemPct),
		fmt.Sprintf("负载 %.2f", m.Load1),
		fmt.Sprintf("网络 收%.1fKB/s 发%.1fKB/s", m.RxS/1024.0, m.TxS/1024.0),
		disk,
	}, " | ")
}
