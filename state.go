package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"math/rand"
	"sort"
	"strings"
	"sync"
	"time"
)

const repoPollInterval = 3 * time.Second

type Device struct {
	ID     string            `json:"id"`
	Name   string            `json:"name"`
	Owner  string            `json:"owner"`
	OS     string            `json:"os"`
	Group  string            `json:"group"`
	Facts  map[string]string `json:"facts"`
	Report *Report           `json:"report"`
	Flip   string            `json:"flip"`

	flipUntil time.Time
}

type Event struct {
	Seq  int    `json:"seq"`
	Kind string `json:"kind"`
	Text string `json:"text"`
	At   string `json:"at"`
}

type World struct {
	mu       sync.Mutex
	now      time.Time
	rnd      *rand.Rand
	chartDir string

	git   *GitRepo
	argo  *ArgoApp
	pods  []*Pod
	redis *RedisSim
	helm  *HelmRender

	devices    []*Device
	livePolicy Policy
	draft      Policy

	desiredRev    int
	desiredSHA    string
	desiredPolicy Policy

	events []Event
	evSeq  int

	rr          int
	devIdx      int
	checkAcc    float64
	CheckInRate float64
	evalTotal   int
	evalErrors  int
	degraded    int
	latEWMA     float64

	narrative *Narrative

	subsMu sync.Mutex
	subs   map[chan []byte]struct{}
}

func (w *World) logf(kind, format string, args ...interface{}) {
	w.evSeq++
	w.events = append(w.events, Event{
		Seq:  w.evSeq,
		Kind: kind,
		Text: fmt.Sprintf(format, args...),
		At:   w.now.Format("15:04:05.000"),
	})
	if len(w.events) > 160 {
		w.events = w.events[len(w.events)-160:]
	}
}

func factDigest(facts map[string]string) string {
	keys := make([]string, 0, len(facts))
	for k := range facts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteString("=")
		b.WriteString(facts[k])
		b.WriteString(";")
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])[:6]
}

func seedDevices() []*Device {
	type row struct {
		id, name, owner, os, group string
		disk                       string
		lock, patch                int
		fw                         string
	}
	rows := []row{
		{"LAP-0142", "MacBook Pro 16", "Ana Reyes", "macOS 14.5", "Engineering", "true", 300, 6, "true"},
		{"LAP-0177", "MacBook Air M3", "Devin Okafor", "macOS 14.4", "Engineering", "true", 600, 12, "true"},
		{"LAP-0203", "ThinkPad X1", "Priya Nair", "Windows 11", "Finance", "true", 180, 21, "true"},
		{"LAP-0219", "Dell Latitude", "Marco Silva", "Windows 11", "Sales", "false", 300, 9, "true"},
		{"LAP-0244", "MacBook Pro 14", "Yuki Tanaka", "macOS 15.0", "Engineering", "true", 120, 3, "true"},
		{"LAP-0258", "System76 Lemur", "Hannah Cole", "Ubuntu 22.04", "Engineering", "true", 240, 26, "false"},
		{"LAP-0261", "Surface Laptop 5", "Omar Haddad", "Windows 11", "Support", "true", 900, 41, "true"},
		{"LAP-0275", "MacBook Pro 16", "Elena Petrova", "macOS 14.6", "Design", "true", 300, 17, "true"},
		{"LAP-0288", "HP EliteBook", "Tom Becker", "Windows 10", "Finance", "true", 600, 55, "true"},
		{"LAP-0294", "MacBook Air M2", "Sofia Marino", "macOS 15.0", "Sales", "true", 180, 29, "true"},
		{"LAP-0301", "Framework 13", "Liam Walsh", "Ubuntu 24.04", "Engineering", "true", 300, 8, "true"},
		{"LAP-0312", "ThinkPad T14", "Grace Kim", "Windows 11", "Exec", "true", 300, 19, "true"},
	}
	out := make([]*Device, 0, len(rows))
	for _, r := range rows {
		out = append(out, &Device{
			ID: r.id, Name: r.name, Owner: r.owner, OS: r.os, Group: r.group,
			Facts: map[string]string{
				"disk_encrypted":           r.disk,
				"screen_lock_timeout_secs": fmt.Sprint(r.lock),
				"os_patch_age_days":        fmt.Sprint(r.patch),
				"firewall_enabled":         r.fw,
			},
		})
	}
	return out
}

func NewWorld(chartDir, rulesPath string) (*World, error) {
	basePolicy, err := loadPolicyFile(rulesPath)
	if err != nil {
		return nil, err
	}

	w := &World{
		now:         time.Now(),
		rnd:         rand.New(rand.NewSource(7)),
		chartDir:    chartDir,
		redis:       NewRedisSim("redis-master.compliance.svc.cluster.local:6379"),
		devices:     seedDevices(),
		CheckInRate: 6,
		subs:        map[chan []byte]struct{}{},
		narrative:   NewNarrative(),
		git: &GitRepo{
			Branch:  "main",
			RepoURL: "https://github.com/swif-demo/compliance-policy.git",
		},
	}

	// Seed a short history so the git log and the diff panel tell a story the
	// moment the page loads.
	loose := ClonePolicy(basePolicy)
	for i := range loose.Rules {
		if loose.Rules[i].ID == "os_patch_age" {
			loose.Rules[i].Value = "60"
		}
	}
	w.git.Commit("ana@swif.ai", "Add baseline endpoint hardening policy (SOC2 CC6.1/CC7.1, CIS)", loose)
	head := w.git.Commit("devin@swif.ai", "Tighten OS patch SLA to 30 days for CC7.1", basePolicy)

	w.livePolicy = ClonePolicy(basePolicy)
	w.draft = ClonePolicy(basePolicy)
	w.desiredRev = 1
	w.desiredSHA = head.SHA
	w.desiredPolicy = ClonePolicy(basePolicy)

	w.argo = &ArgoApp{
		Name: "compliance-policy", Project: "default",
		RepoURL: w.git.RepoURL, Path: "chart", TargetRev: "main",
		Namespace:  namespace,
		SyncStatus: "Synced", Health: "Healthy", AutoSync: true,
		LiveSHA: head.SHA, Revision: 1, SyncCount: 1,
		LastSyncAt: w.now.Format("15:04:05"),
		// Shown as the completed bootstrap sync, so the pipeline panel is
		// populated the instant the page loads.
		Steps: []*SyncStep{
			{Name: "PreSync hook: policy-lint", Kind: "hook", State: "succeeded", Note: "4 rules, 7 control mappings valid"},
			{Name: "helm template chart/", Kind: "render", State: "succeeded"},
			{Name: "Apply ConfigMap/policy-engine-policy-rules", Kind: "apply", State: "succeeded", Note: "generation 1"},
			{Name: "Rollout Deployment/policy-engine", Kind: "rollout", State: "succeeded", Note: "3/3 replicas updated"},
			{Name: "PostSync hook: control-mapping-verify", Kind: "hook", State: "succeeded", Note: "SOC2 + CIS mappings resolved"},
		},
	}

	for i := 0; i < 3; i++ {
		w.pods = append(w.pods, w.newPod(1, head.SHA, basePolicy))
	}

	render := RenderChart(chartDir, head.YAML)
	w.helm = &render
	w.argo.Steps[1].Note = render.Renderer

	w.logf("argocd", "application compliance-policy created, synced at %s", head.SHA)
	w.logf("helm", "rendered chart via %s (policy digest %s)", render.Renderer, render.Digest)
	w.logf("k8s", "deployment/policy-engine 3/3 replicas ready at policy rev 1")

	// Warm the cache so the hit/miss counters are meaningful on first paint.
	for pass := 0; pass < 2; pass++ {
		for _, d := range w.devices {
			w.evaluateDevice(d)
		}
	}
	w.logf("policy", "initial fleet evaluation complete: %d/%d devices compliant", w.compliantCount(), len(w.devices))
	return w, nil
}

func (w *World) compliantCount() int {
	n := 0
	for _, d := range w.devices {
		if d.Report != nil && d.Report.Compliant {
			n++
		}
	}
	return n
}

// evaluateDevice is the request path: pick a ready pod, try Redis, compute on
// miss, cache the result. The cache key carries both the policy revision and a
// digest of the device facts, so either one changing is a natural miss.
func (w *World) evaluateDevice(dev *Device) {
	pod := w.pickPod()
	if pod == nil {
		w.evalErrors++
		w.logf("http", "POST /evaluate %s -> 503: no ready endpoints for service/policy-engine", dev.ID)
		return
	}
	pod.Evals++
	w.evalTotal++

	key := fmt.Sprintf("compliance:v%d:%s:%s", pod.Rev, dev.ID, factDigest(dev.Facts))
	var rep *Report
	source := "computed"
	lat := 0.0

	cached, err := w.redis.GetReport(key)
	switch {
	case err != nil:
		source = "degraded"
		w.degraded++
	case cached != nil:
		rep = cached
		source = "redis-hit"
		lat = 0.5 + w.rnd.Float64()*0.6
	}

	if rep == nil {
		rep = EvaluatePolicy(pod.policy, dev)
		lat = 6 + w.rnd.Float64()*7
		if err := w.redis.SetReport(key, rep, w.now); err != nil {
			source = "degraded"
		}
	}

	rep.ServedBy = pod.Name
	rep.Source = source
	rep.PolicyRev = pod.Rev
	rep.PolicySHA = pod.SHA
	rep.EvaluatedAt = w.now.Format("15:04:05")
	rep.LatencyMS = math.Round(lat*10) / 10
	w.latEWMA = w.latEWMA*0.9 + lat*0.1

	prev := dev.Report
	dev.Report = rep
	if prev != nil && prev.Compliant != rep.Compliant {
		dev.flipUntil = w.now.Add(4 * time.Second)
		if rep.Compliant {
			dev.Flip = "to-pass"
			w.logf("policy", "%s (%s) now COMPLIANT under policy rev %d", dev.ID, dev.Owner, rep.PolicyRev)
		} else {
			dev.Flip = "to-fail"
			w.logf("policy", "%s (%s) FAILED %s under policy rev %d", dev.ID, dev.Owner, strings.Join(failedControls(rep), ", "), rep.PolicyRev)
		}
	}
}

func failedControls(rep *Report) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range rep.Checks {
		if c.Pass {
			continue
		}
		for _, ctl := range c.Controls {
			if !seen[ctl] {
				seen[ctl] = true
				out = append(out, ctl)
			}
		}
	}
	return out
}

func (w *World) runCheckIns(dt time.Duration) {
	w.checkAcc += w.CheckInRate * dt.Seconds()
	for w.checkAcc >= 1 {
		w.checkAcc--
		if len(w.devices) == 0 {
			return
		}
		w.devIdx = (w.devIdx + 1) % len(w.devices)
		w.evaluateDevice(w.devices[w.devIdx])
	}
}

func (w *World) tick(dt time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.now = time.Now()
	w.redis.Tick(w.now)
	w.advanceSync(dt)
	w.advancePods(dt)
	w.runCheckIns(dt)
	w.narrative.advance(dt)
	for _, d := range w.devices {
		if d.Flip != "" && w.now.After(d.flipUntil) {
			d.Flip = ""
		}
	}
	if w.argo.Health == "Degraded" && !w.argo.syncing && w.allPodsReady() {
		w.argo.Health = "Healthy"
		w.logf("k8s", "deployment/policy-engine back to 3/3 ready, health Healthy")
	}
}

func (w *World) allPodsReady() bool {
	for _, p := range w.pods {
		if !p.Ready {
			return false
		}
	}
	return true
}

type ControlStat struct {
	Control   string   `json:"control"`
	Framework string   `json:"framework"`
	Pass      int      `json:"pass"`
	Fail      int      `json:"fail"`
	Pct       float64  `json:"pct"`
	Rules     []string `json:"rules"`
}

func (w *World) controlStats() []ControlStat {
	type agg struct {
		pass, fail int
		rules      map[string]bool
	}
	m := map[string]*agg{}
	for _, d := range w.devices {
		if d.Report == nil {
			continue
		}
		for _, c := range d.Report.Checks {
			for _, ctl := range c.Controls {
				a, ok := m[ctl]
				if !ok {
					a = &agg{rules: map[string]bool{}}
					m[ctl] = a
				}
				a.rules[c.RuleID] = true
				if c.Pass {
					a.pass++
				} else {
					a.fail++
				}
			}
		}
	}
	out := make([]ControlStat, 0, len(m))
	for ctl, a := range m {
		total := a.pass + a.fail
		pct := 0.0
		if total > 0 {
			pct = float64(a.pass) / float64(total) * 100
		}
		var rules []string
		for r := range a.rules {
			rules = append(rules, r)
		}
		sort.Strings(rules)
		out = append(out, ControlStat{
			Control:   ctl,
			Framework: strings.SplitN(ctl, "-", 2)[0],
			Pass:      a.pass, Fail: a.fail,
			Pct:   math.Round(pct),
			Rules: rules,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Control < out[j].Control })
	return out
}

type Snapshot struct {
	Now       string        `json:"now"`
	Argo      *ArgoApp      `json:"argo"`
	Pods      []*Pod        `json:"pods"`
	Redis     RedisView     `json:"redis"`
	Helm      *HelmRender   `json:"helm"`
	Commits   []*Commit     `json:"commits"`
	Branch    string        `json:"branch"`
	Devices   []*Device     `json:"devices"`
	Controls  []ControlStat `json:"controls"`
	Draft     []Rule        `json:"draft"`
	Dirty     bool          `json:"dirty"`
	DraftDiff []DiffLine    `json:"draftDiff"`
	HeadYAML  string        `json:"headYaml"`
	DraftYAML string        `json:"draftYaml"`
	Events    []Event       `json:"events"`
	Stats     Stats         `json:"stats"`
	Narrative NarrativeView `json:"narrative"`
}

type Stats struct {
	Devices      int     `json:"devices"`
	Compliant    int     `json:"compliant"`
	CompliantPct float64 `json:"compliantPct"`
	Evals        int     `json:"evals"`
	EvalErrors   int     `json:"evalErrors"`
	Degraded     int     `json:"degraded"`
	AvgLatency   float64 `json:"avgLatency"`
	CheckInRate  float64 `json:"checkInRate"`
	ReadyPods    int     `json:"readyPods"`
}

// snapshot must be called with w.mu held.
func (w *World) snapshot() *Snapshot {
	headYAML := w.git.Head().YAML
	draftYAML := MarshalPolicy(w.draft)
	dirty := headYAML != draftYAML
	var diff []DiffLine
	if dirty {
		diff = ChangedDiff(DiffYAML(headYAML, draftYAML), 2)
	}
	ready := 0
	for _, p := range w.pods {
		if p.Ready {
			ready++
		}
	}
	compliant := w.compliantCount()
	return &Snapshot{
		Now:       w.now.Format("15:04:05"),
		Argo:      w.argo,
		Pods:      w.pods,
		Redis:     w.redis.View(),
		Helm:      w.helm,
		Commits:   w.git.Commits,
		Branch:    w.git.Branch,
		Devices:   w.devices,
		Controls:  w.controlStats(),
		Draft:     w.draft.Rules,
		Dirty:     dirty,
		DraftDiff: diff,
		HeadYAML:  headYAML,
		DraftYAML: draftYAML,
		Events:    w.events,
		Narrative: w.narrative.View(),
		Stats: Stats{
			Devices:      len(w.devices),
			Compliant:    compliant,
			CompliantPct: math.Round(float64(compliant) / float64(len(w.devices)) * 100),
			Evals:        w.evalTotal,
			EvalErrors:   w.evalErrors,
			Degraded:     w.degraded,
			AvgLatency:   math.Round(w.latEWMA*100) / 100,
			CheckInRate:  w.CheckInRate,
			ReadyPods:    ready,
		},
	}
}
