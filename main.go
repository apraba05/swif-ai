package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	tickInterval  = 50 * time.Millisecond
	framesPerPush = 3
)

func loadPolicyFile(path string) (Policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, err
	}
	return ParsePolicy(string(raw))
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8000"
	}

	world, err := NewWorld("chart", "rules.yaml")
	if err != nil {
		log.Fatalf("failed to load policy: %v", err)
	}
	go world.run()

	mux := http.NewServeMux()
	mux.HandleFunc("/api/stream", world.handleStream)
	mux.HandleFunc("/api/state", world.handleState)
	mux.HandleFunc("/api/policy/rule", world.handleRuleEdit)
	mux.HandleFunc("/api/policy/reset", world.handleDraftReset)
	mux.HandleFunc("/api/git/commit", world.handleCommit)
	mux.HandleFunc("/api/git/revert", world.handleRevert)
	mux.HandleFunc("/api/argo/autosync", world.handleAutoSync)
	mux.HandleFunc("/api/argo/sync", world.handleManualSync)
	mux.HandleFunc("/api/redis/toggle", world.handleRedisToggle)
	mux.HandleFunc("/api/k8s/crash", world.handleCrashPod)
	mux.HandleFunc("/api/fleet/rate", world.handleRate)
	mux.HandleFunc("/api/fleet/drift", world.handleDrift)
	mux.HandleFunc("/api/device/remediate", world.handleRemediate)
	mux.HandleFunc("/api/device/narrate", world.handleNarrate)
	mux.HandleFunc("/evaluate", world.handleEvaluateAPI)

	fs := http.FileServer(http.Dir("static"))
	mux.Handle("/", noCache(fs))

	addr := ":" + port
	log.Printf("compliance policy engine listening on http://localhost:%s", port)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatal(err)
	}
}

func noCache(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		h.ServeHTTP(w, r)
	})
}

// run is the single goroutine that advances the whole simulation and pushes
// state to every connected browser.
func (w *World) run() {
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	frame := 0
	for range ticker.C {
		w.tick(tickInterval)
		frame++
		if frame%framesPerPush == 0 {
			w.broadcast()
		}
	}
}

func (w *World) broadcast() {
	w.mu.Lock()
	data, err := json.Marshal(w.snapshot())
	w.mu.Unlock()
	if err != nil {
		return
	}
	w.subsMu.Lock()
	for ch := range w.subs {
		select {
		case ch <- data:
		default: // slow client: drop this frame rather than block the tick
		}
	}
	w.subsMu.Unlock()
}

func (w *World) handleStream(rw http.ResponseWriter, r *http.Request) {
	flusher, ok := rw.(http.Flusher)
	if !ok {
		http.Error(rw, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	rw.Header().Set("Content-Type", "text/event-stream")
	rw.Header().Set("Cache-Control", "no-cache")
	rw.Header().Set("Connection", "keep-alive")
	rw.Header().Set("X-Accel-Buffering", "no")

	ch := make(chan []byte, 4)
	w.subsMu.Lock()
	w.subs[ch] = struct{}{}
	w.subsMu.Unlock()
	defer func() {
		w.subsMu.Lock()
		delete(w.subs, ch)
		w.subsMu.Unlock()
	}()

	w.mu.Lock()
	first, _ := json.Marshal(w.snapshot())
	w.mu.Unlock()
	fmt.Fprintf(rw, "data: %s\n\n", first)
	flusher.Flush()

	for {
		select {
		case data := <-ch:
			fmt.Fprintf(rw, "data: %s\n\n", data)
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

func (w *World) handleState(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	snap := w.snapshot()
	data, _ := json.Marshal(snap)
	w.mu.Unlock()
	rw.Header().Set("Content-Type", "application/json")
	rw.Write(data)
}

func decode(r *http.Request) map[string]interface{} {
	out := map[string]interface{}{}
	json.NewDecoder(r.Body).Decode(&out)
	return out
}

func str(m map[string]interface{}, k string) string {
	if v, ok := m[k].(string); ok {
		return v
	}
	return ""
}

func num(m map[string]interface{}, k string) (float64, bool) {
	v, ok := m[k].(float64)
	return v, ok
}

func (w *World) ok(rw http.ResponseWriter) {
	rw.Header().Set("Content-Type", "application/json")
	rw.Write([]byte(`{"ok":true}`))
}

// handleRuleEdit changes the working copy only. Nothing reaches the cluster
// until it is committed, which is the point of the demo.
func (w *World) handleRuleEdit(rw http.ResponseWriter, r *http.Request) {
	body := decode(r)
	id := str(body, "id")
	w.mu.Lock()
	defer w.mu.Unlock()
	for i := range w.draft.Rules {
		if w.draft.Rules[i].ID != id {
			continue
		}
		if v, ok := num(body, "value"); ok {
			w.draft.Rules[i].Value = strconv.Itoa(int(v))
		}
		if v, ok := body["enabled"].(bool); ok {
			w.draft.Rules[i].Enabled = v
		}
		if v := str(body, "severity"); v != "" {
			w.draft.Rules[i].Severity = v
		}
		if v := str(body, "value"); v != "" {
			w.draft.Rules[i].Value = v
		}
	}
	w.ok(rw)
}

func (w *World) handleDraftReset(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	w.draft = ClonePolicy(w.git.Head().Policy)
	w.logf("git", "git checkout -- rules.yaml (working copy discarded)")
	w.mu.Unlock()
	w.ok(rw)
}

func suggestMessage(old, next Policy) string {
	byID := map[string]Rule{}
	for _, r := range old.Rules {
		byID[r.ID] = r
	}
	for _, r := range next.Rules {
		o, ok := byID[r.ID]
		if !ok {
			continue
		}
		ctl := strings.Join(r.Controls, "/")
		if o.Enabled != r.Enabled {
			state := "Disable"
			if r.Enabled {
				state = "Enable"
			}
			return fmt.Sprintf("%s %s check (%s)", state, r.ID, ctl)
		}
		if o.Value != r.Value {
			verb := "Loosen"
			ov, err1 := strconv.ParseFloat(o.Value, 64)
			nv, err2 := strconv.ParseFloat(r.Value, 64)
			if err1 == nil && err2 == nil && nv < ov {
				verb = "Tighten"
			}
			return fmt.Sprintf("%s %s from %s to %s (%s)", verb, r.ID, o.Value, r.Value, ctl)
		}
		if o.Severity != r.Severity {
			return fmt.Sprintf("Set %s severity to %s (%s)", r.ID, r.Severity, ctl)
		}
	}
	return "Update compliance policy"
}

func (w *World) handleCommit(rw http.ResponseWriter, r *http.Request) {
	body := decode(r)
	w.mu.Lock()
	defer w.mu.Unlock()
	if MarshalPolicy(w.draft) == w.git.Head().YAML {
		w.logf("git", "nothing to commit, working tree clean")
		w.ok(rw)
		return
	}
	msg := strings.TrimSpace(str(body, "message"))
	if msg == "" {
		msg = suggestMessage(w.git.Head().Policy, w.draft)
	}
	c := w.git.Commit("you@swif.ai", msg, w.draft)
	w.logf("git", "commit %s pushed to origin/%s: %s", c.SHA, w.git.Branch, msg)
	if w.argo.AutoSync {
		w.logf("argocd", "waiting for repo poll (auto-sync is on, interval %ds)", int(repoPollInterval.Seconds()))
	} else {
		w.argo.SyncStatus = "OutOfSync"
		w.logf("argocd", "auto-sync disabled: application will stay OutOfSync until synced by hand")
	}
	w.ok(rw)
}

func (w *World) handleRevert(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.git.Commits) < 2 {
		w.ok(rw)
		return
	}
	head := w.git.Head()
	prev := w.git.Commits[1]
	w.draft = ClonePolicy(prev.Policy)
	c := w.git.Commit("you@swif.ai", fmt.Sprintf("Revert \"%s\"", head.Message), prev.Policy)
	w.logf("git", "commit %s pushed: revert of %s", c.SHA, head.SHA)
	w.ok(rw)
}

func (w *World) handleAutoSync(rw http.ResponseWriter, r *http.Request) {
	body := decode(r)
	w.mu.Lock()
	defer w.mu.Unlock()
	if v, ok := body["enabled"].(bool); ok {
		w.argo.AutoSync = v
		state := "disabled"
		if v {
			state = "enabled"
		}
		w.logf("argocd", "syncPolicy.automated %s", state)
	}
	w.ok(rw)
}

func (w *World) handleManualSync(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	w.beginSync("manual: argocd app sync compliance-policy")
	w.mu.Unlock()
	w.ok(rw)
}

func (w *World) handleRedisToggle(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	w.redis.Up = !w.redis.Up
	if w.redis.Up {
		w.logf("redis", "%s reachable again, cache warming from cold", w.redis.Addr)
	} else {
		w.logf("redis", "%s unreachable: connection refused, engine falls back to computing every request", w.redis.Addr)
	}
	w.mu.Unlock()
	w.ok(rw)
}

func (w *World) handleCrashPod(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	w.crashPod()
	w.mu.Unlock()
	w.ok(rw)
}

func (w *World) handleRate(rw http.ResponseWriter, r *http.Request) {
	body := decode(r)
	w.mu.Lock()
	if v, ok := num(body, "rate"); ok {
		if v < 0 {
			v = 0
		}
		if v > 40 {
			v = 40
		}
		w.CheckInRate = v
	}
	w.mu.Unlock()
	w.ok(rw)
}

// handleDrift makes a healthy device stop being healthy, so the fleet is never
// static and the viewer can see a failure appear without editing policy.
func (w *World) handleDrift(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	defer w.mu.Unlock()
	var candidates []*Device
	for _, d := range w.devices {
		if d.Report != nil && d.Report.Compliant {
			candidates = append(candidates, d)
		}
	}
	if len(candidates) == 0 {
		w.logf("policy", "no compliant devices left to drift")
		w.ok(rw)
		return
	}
	dev := candidates[w.rnd.Intn(len(candidates))]
	switch w.rnd.Intn(3) {
	case 0:
		dev.Facts["disk_encrypted"] = "false"
		w.logf("policy", "agent reported drift on %s: disk_encrypted -> false", dev.ID)
	case 1:
		dev.Facts["firewall_enabled"] = "false"
		w.logf("policy", "agent reported drift on %s: firewall_enabled -> false", dev.ID)
	default:
		dev.Facts["screen_lock_timeout_secs"] = "900"
		w.logf("policy", "agent reported drift on %s: screen_lock_timeout_secs -> 900", dev.ID)
	}
	w.evaluateDevice(dev)
	w.ok(rw)
}

func (w *World) handleRemediate(rw http.ResponseWriter, r *http.Request) {
	body := decode(r)
	id := str(body, "id")
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, d := range w.devices {
		if d.ID != id || d.Report == nil {
			continue
		}
		fixed := 0
		for _, c := range d.Report.Checks {
			if c.Pass {
				continue
			}
			fact := ruleFact(c.RuleID)
			if fact == "os_patch_age_days" {
				d.Facts[fact] = "1"
			} else {
				d.Facts[fact] = c.Expected
			}
			fixed++
		}
		if fixed > 0 {
			w.logf("policy", "MDM remediation pushed to %s: %d control(s) corrected", d.ID, fixed)
		}
		w.evaluateDevice(d)
	}
	w.ok(rw)
}

func (w *World) handleNarrate(rw http.ResponseWriter, r *http.Request) {
	body := decode(r)
	id := str(body, "id")
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, d := range w.devices {
		if d.ID != id || d.Report == nil {
			continue
		}
		w.narrative.Start(d, d.Report, w.livePolicy.Name, d.Report.PolicySHA)
		w.logf("bedrock", "InvokeModelWithResponseStream %s for %s (local stub, no AWS credentials)", w.narrative.Model, d.ID)
	}
	w.ok(rw)
}

// handleEvaluateAPI is the service's real contract from the build plan:
// POST /evaluate with device facts, get a control-mapped report back.
func (w *World) handleEvaluateAPI(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, "POST a device fact document", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		DeviceID string            `json:"deviceId"`
		Facts    map[string]string `json:"facts"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(rw, err.Error(), http.StatusBadRequest)
		return
	}
	if req.DeviceID == "" {
		req.DeviceID = "adhoc-device"
	}

	w.mu.Lock()
	pod := w.pickPod()
	if pod == nil {
		w.evalErrors++
		w.logf("http", "POST /evaluate %s -> 503: no ready endpoints", req.DeviceID)
		w.mu.Unlock()
		http.Error(rw, `{"error":"no ready policy-engine endpoints"}`, http.StatusServiceUnavailable)
		return
	}
	pod.Evals++
	w.evalTotal++
	dev := &Device{ID: req.DeviceID, Facts: req.Facts}
	rep := EvaluatePolicy(pod.policy, dev)
	rep.ServedBy = pod.Name
	rep.Source = "computed"
	rep.PolicyRev = pod.Rev
	rep.PolicySHA = pod.SHA
	rep.EvaluatedAt = w.now.Format("15:04:05")
	key := fmt.Sprintf("compliance:v%d:%s:%s", pod.Rev, dev.ID, factDigest(dev.Facts))
	w.redis.SetReport(key, rep, w.now)
	w.logf("http", "POST /evaluate %s -> %s (rev %d, served by %s)", req.DeviceID, verdict(rep.Compliant), pod.Rev, pod.Name)
	w.mu.Unlock()

	rw.Header().Set("Content-Type", "application/json")
	json.NewEncoder(rw).Encode(rep)
}

func verdict(ok bool) string {
	if ok {
		return "compliant"
	}
	return "non-compliant"
}
