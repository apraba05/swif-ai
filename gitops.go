package main

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"math/rand"
	"time"
)

type Commit struct {
	SHA     string     `json:"sha"`
	Author  string     `json:"author"`
	Message string     `json:"message"`
	At      string     `json:"at"`
	Diff    []DiffLine `json:"diff"`
	YAML    string     `json:"-"`
	Policy  Policy     `json:"-"`
}

// GitRepo is the source of truth. Commits are newest-first.
type GitRepo struct {
	Branch  string
	RepoURL string
	Commits []*Commit
}

func (g *GitRepo) Head() *Commit { return g.Commits[0] }

func (g *GitRepo) Commit(author, msg string, p Policy) *Commit {
	yamlText := MarshalPolicy(p)
	var diff []DiffLine
	if len(g.Commits) > 0 {
		diff = ChangedDiff(DiffYAML(g.Commits[0].YAML, yamlText), 2)
	}
	h := sha1.Sum([]byte(yamlText + time.Now().String()))
	c := &Commit{
		SHA:     hex.EncodeToString(h[:])[:7],
		Author:  author,
		Message: msg,
		At:      time.Now().Format("15:04:05"),
		Diff:    diff,
		YAML:    yamlText,
		Policy:  ClonePolicy(p),
	}
	g.Commits = append([]*Commit{c}, g.Commits...)
	if len(g.Commits) > 12 {
		g.Commits = g.Commits[:12]
	}
	return c
}

type SyncStep struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"`
	State string `json:"state"` // pending | running | succeeded
	Note  string `json:"note"`
	dur   time.Duration
	spent time.Duration
}

// ArgoApp mirrors the Application manifest in argocd/application.yaml.
type ArgoApp struct {
	Name       string      `json:"name"`
	Project    string      `json:"project"`
	RepoURL    string      `json:"repoUrl"`
	Path       string      `json:"path"`
	TargetRev  string      `json:"targetRevision"`
	Namespace  string      `json:"namespace"`
	SyncStatus string      `json:"syncStatus"` // Synced | OutOfSync | Syncing
	Health     string      `json:"health"`     // Healthy | Progressing | Degraded
	AutoSync   bool        `json:"autoSync"`
	LiveSHA    string      `json:"liveSha"`
	Steps      []*SyncStep `json:"steps"`
	Revision   int         `json:"revision"`
	SyncCount  int         `json:"syncCount"`
	LastSyncAt string      `json:"lastSyncAt"`
	PollIn     float64     `json:"pollIn"`

	syncing   bool
	rolling   bool
	stepIdx   int
	pollAcc   time.Duration
	pendingC  *Commit
	render    *HelmRender
	renderCh  chan HelmRender
	waitingOn string
}

type Pod struct {
	Name     string `json:"name"`
	Phase    string `json:"phase"`
	Ready    bool   `json:"ready"`
	Rev      int    `json:"rev"`
	SHA      string `json:"sha"`
	Restarts int    `json:"restarts"`
	Evals    int    `json:"evals"`
	AgeSecs  int    `json:"ageSecs"`

	policy       Policy
	timer        time.Duration
	after        string
	targetRev    int
	targetSHA    string
	targetPolicy Policy
	born         time.Time
}

func replicaHash(sha string) string {
	h := sha1.Sum([]byte(sha))
	return hex.EncodeToString(h[:])[:9]
}

var podSuffixChars = []rune("abcdefghijklmnopqrstuvwxyz0123456789")

func podSuffix(rnd *rand.Rand) string {
	out := make([]rune, 5)
	for i := range out {
		out[i] = podSuffixChars[rnd.Intn(len(podSuffixChars))]
	}
	return string(out)
}

func (w *World) newPod(rev int, sha string, p Policy) *Pod {
	return &Pod{
		Name:   fmt.Sprintf("%s-%s-%s", releaseName, replicaHash(sha), podSuffix(w.rnd)),
		Phase:  "Running",
		Ready:  true,
		Rev:    rev,
		SHA:    sha,
		policy: ClonePolicy(p),
		born:   w.now,
	}
}

// beginSync starts an ArgoCD sync operation for the current git HEAD.
func (w *World) beginSync(trigger string) {
	if w.argo.syncing {
		return
	}
	head := w.git.Head()
	if head.SHA == w.argo.LiveSHA {
		w.logf("argocd", "already synced to %s, nothing to do", head.SHA)
		return
	}
	w.argo.syncing = true
	w.argo.pendingC = head
	w.argo.SyncStatus = "Syncing"
	w.argo.Health = "Progressing"
	w.argo.stepIdx = 0
	w.argo.render = nil
	w.argo.Steps = []*SyncStep{
		{Name: "PreSync hook: policy-lint", Kind: "hook", State: "running", dur: 500 * time.Millisecond},
		{Name: "helm template chart/", Kind: "render", State: "pending", dur: 600 * time.Millisecond},
		{Name: "Apply ConfigMap/policy-engine-policy-rules", Kind: "apply", State: "pending", dur: 450 * time.Millisecond},
		{Name: "Rollout Deployment/policy-engine", Kind: "rollout", State: "pending", dur: 0},
		{Name: "PostSync hook: control-mapping-verify", Kind: "hook", State: "pending", dur: 450 * time.Millisecond},
	}
	w.logf("argocd", "sync started for revision %s (%s)", head.SHA, trigger)
}

// startRender kicks helm off the tick goroutine so a slow binary cannot stall
// the simulation or the event stream.
func (w *World) startRender(rulesYAML string) {
	ch := make(chan HelmRender, 1)
	w.argo.renderCh = ch
	go func() {
		ch <- RenderChart(w.chartDir, rulesYAML)
	}()
}

func (w *World) advanceSync(dt time.Duration) {
	a := w.argo

	if !a.syncing {
		// ArgoCD polls the repo on an interval; that interval is why a commit
		// takes a moment to land instead of appearing instantly.
		a.pollAcc += dt
		a.PollIn = (repoPollInterval - a.pollAcc).Seconds()
		if a.pollAcc >= repoPollInterval {
			a.pollAcc = 0
			head := w.git.Head()
			if head.SHA != a.LiveSHA {
				if a.SyncStatus != "OutOfSync" {
					a.SyncStatus = "OutOfSync"
					w.logf("argocd", "drift detected: live=%s desired=%s", short(a.LiveSHA), head.SHA)
				}
				if a.AutoSync {
					w.beginSync("auto-sync")
				}
			}
		}
		return
	}

	step := a.Steps[a.stepIdx]
	step.spent += dt

	switch step.Kind {
	case "render":
		if a.renderCh == nil {
			w.startRender(a.pendingC.YAML)
			step.Note = "rendering chart with policy from " + a.pendingC.SHA
		}
		select {
		case r := <-a.renderCh:
			a.render = &r
			a.renderCh = nil
			w.helm = &r
			w.logf("helm", "rendered ConfigMap + Deployment via %s in %dms (policy digest %s)", r.Renderer, r.TookMS, r.Digest)
		default:
		}
		if a.render == nil {
			return // hold the step open until helm answers
		}
		step.Note = a.render.Renderer

	case "apply":
		if step.spent >= step.dur && a.pendingC != nil && w.desiredRev != a.Revision+1 {
			w.desiredRev = a.Revision + 1
			w.desiredSHA = a.pendingC.SHA
			w.desiredPolicy = ClonePolicy(a.pendingC.Policy)
			w.logf("k8s", "configmap/policy-engine-policy-rules configured (generation %d)", w.desiredRev)
		}

	case "rollout":
		if !a.rolling {
			a.rolling = true
			w.logf("k8s", "deployment/policy-engine rolling update started (3 replicas, maxUnavailable=1)")
		}
		if w.rolloutComplete() {
			a.rolling = false
			step.Note = "3/3 replicas updated"
		} else {
			step.Note = fmt.Sprintf("%d/3 replicas updated", w.podsAtDesired())
			return
		}
	}

	if step.spent >= step.dur {
		step.State = "succeeded"
		a.stepIdx++
		if a.stepIdx >= len(a.Steps) {
			w.finishSync()
			return
		}
		a.Steps[a.stepIdx].State = "running"
	}
}

func (w *World) finishSync() {
	a := w.argo
	a.syncing = false
	a.SyncStatus = "Synced"
	a.Health = "Healthy"
	a.LiveSHA = a.pendingC.SHA
	a.Revision = w.desiredRev
	a.SyncCount++
	a.LastSyncAt = w.now.Format("15:04:05")
	a.pollAcc = 0
	w.livePolicy = ClonePolicy(a.pendingC.Policy)

	// Every cached report was computed against the previous ruleset, so it is
	// invalid now. This is why the hit rate collapses right after a sync.
	if n := w.redis.FlushOtherRevs(a.Revision); n > 0 {
		w.logf("redis", "invalidated %d cached reports from superseded policy revisions", n)
	}
	w.logf("argocd", "sync completed: app now Synced at %s, health Healthy", a.LiveSHA)
	a.pendingC = nil
}

func (w *World) podsAtDesired() int {
	n := 0
	for _, p := range w.pods {
		if p.Rev == w.desiredRev && p.Ready {
			n++
		}
	}
	return n
}

func (w *World) rolloutComplete() bool { return w.podsAtDesired() == len(w.pods) }

func (w *World) advancePods(dt time.Duration) {
	transitioning := false
	for _, p := range w.pods {
		if p.timer > 0 {
			transitioning = true
			p.timer -= dt
			if p.timer <= 0 {
				p.timer = 0
				w.applyPodPhase(p)
			}
		}
	}

	// One pod at a time, and only while ArgoCD is actually rolling.
	if w.argo.rolling && !transitioning {
		for _, p := range w.pods {
			if p.Rev != w.desiredRev {
				p.Phase = "Terminating"
				p.Ready = false
				p.timer = 600 * time.Millisecond
				p.after = "ContainerCreating"
				p.targetRev = w.desiredRev
				p.targetSHA = w.desiredSHA
				p.targetPolicy = ClonePolicy(w.desiredPolicy)
				w.logf("k8s", "pod/%s terminating (mounting policy %s)", p.Name, w.desiredSHA)
				break
			}
		}
	}

	for _, p := range w.pods {
		p.AgeSecs = int(w.now.Sub(p.born).Seconds())
	}
}

func (w *World) applyPodPhase(p *Pod) {
	switch p.after {
	case "ContainerCreating":
		p.Phase = "ContainerCreating"
		p.Ready = false
		p.timer = 700 * time.Millisecond
		p.after = "Running"
		if p.targetSHA != "" && p.targetSHA != p.SHA {
			p.Name = fmt.Sprintf("%s-%s-%s", releaseName, replicaHash(p.targetSHA), podSuffix(w.rnd))
		}
	case "Running":
		p.Phase = "Running"
		p.Ready = true
		p.after = ""
		p.born = w.now
		if p.targetSHA != "" {
			p.Rev = p.targetRev
			p.SHA = p.targetSHA
			p.policy = ClonePolicy(p.targetPolicy)
			p.targetSHA = ""
		}
		w.logf("k8s", "pod/%s running and ready (policy rev %d)", p.Name, p.Rev)
	}
}

// crashPod is the break-it button: one replica dies, routing skips it, and the
// remaining pods keep serving until the kubelet backs it off and restarts it.
func (w *World) crashPod() string {
	for _, p := range w.pods {
		if p.Phase == "Running" && p.Ready {
			p.Phase = "CrashLoopBackOff"
			p.Ready = false
			p.Restarts++
			p.timer = 4200 * time.Millisecond
			p.after = "ContainerCreating"
			p.targetRev = p.Rev
			p.targetSHA = p.SHA
			p.targetPolicy = ClonePolicy(p.policy)
			w.argo.Health = "Degraded"
			w.logf("k8s", "pod/%s CrashLoopBackOff: liveness probe failed, restart #%d", p.Name, p.Restarts)
			return p.Name
		}
	}
	return ""
}

// pickPod is the service load balancer: round-robin over ready endpoints.
func (w *World) pickPod() *Pod {
	n := len(w.pods)
	for i := 0; i < n; i++ {
		w.rr = (w.rr + 1) % n
		if p := w.pods[w.rr]; p.Ready && p.Phase == "Running" {
			return p
		}
	}
	return nil
}

func short(s string) string {
	if len(s) > 7 {
		return s[:7]
	}
	return s
}
