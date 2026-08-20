package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Narrative is the LangChain -> Bedrock leg: the JSON compliance report becomes
// a paragraph an auditor can read. The model call is a local stub so the demo
// needs no AWS credentials, but the chain shape and the streaming are real.
type Narrative struct {
	DeviceID   string
	DeviceName string
	Model      string
	Region     string
	Prompt     string
	Full       string
	Text       string
	Streaming  bool
	Done       bool
	InTokens   int
	OutTokens  int
	StartedAt  string
	Chain      []ChainStep

	tokens []string
	idx    int
	acc    time.Duration
}

type ChainStep struct {
	Name  string `json:"name"`
	State string `json:"state"`
	Note  string `json:"note"`
}

func NewNarrative() *Narrative {
	return &Narrative{
		Model:  "anthropic.claude-3-5-sonnet-20240620-v1:0",
		Region: "us-east-1",
	}
}

const tokenInterval = 28 * time.Millisecond

func (n *Narrative) Start(dev *Device, rep *Report, policyName string, commitSHA string) {
	n.DeviceID = dev.ID
	n.DeviceName = dev.Name
	n.Prompt = buildPrompt(dev, rep)
	n.Full = generateNarrative(dev, rep, policyName, commitSHA)
	n.Text = ""
	n.tokens = tokenise(n.Full)
	n.idx = 0
	n.acc = 0
	n.Streaming = true
	n.Done = false
	n.InTokens = len(n.Prompt) / 4
	n.OutTokens = 0
	n.StartedAt = time.Now().Format("15:04:05")
	n.Chain = []ChainStep{
		{"ChatPromptTemplate.format_messages", "succeeded", "system + human message built from report JSON"},
		{"ChatBedrock.stream", "running", "bedrock-runtime:InvokeModelWithResponseStream"},
		{"StrOutputParser", "pending", ""},
	}
}

// advance is driven by the world tick so the paragraph streams in like a real
// model response instead of appearing all at once.
func (n *Narrative) advance(dt time.Duration) {
	if !n.Streaming {
		return
	}
	n.acc += dt
	for n.acc >= tokenInterval && n.idx < len(n.tokens) {
		n.acc -= tokenInterval
		n.Text += n.tokens[n.idx]
		n.idx++
		n.OutTokens++
	}
	if n.idx >= len(n.tokens) {
		n.Streaming = false
		n.Done = true
		if len(n.Chain) == 3 {
			n.Chain[1].State = "succeeded"
			n.Chain[1].Note = fmt.Sprintf("%d output tokens streamed", n.OutTokens)
			n.Chain[2].State = "succeeded"
			n.Chain[2].Note = "paragraph returned to caller"
		}
	}
}

func tokenise(s string) []string {
	parts := strings.Split(s, " ")
	out := make([]string, 0, len(parts))
	for i, p := range parts {
		if i < len(parts)-1 {
			out = append(out, p+" ")
		} else {
			out = append(out, p)
		}
	}
	return out
}

func buildPrompt(dev *Device, rep *Report) string {
	trimmed := struct {
		Device    string        `json:"device"`
		Owner     string        `json:"owner"`
		OS        string        `json:"os"`
		PolicyRev int           `json:"policyRev"`
		Compliant bool          `json:"compliant"`
		Checks    []CheckResult `json:"checks"`
	}{dev.ID, dev.Owner, dev.OS, rep.PolicyRev, rep.Compliant, rep.Checks}
	raw, _ := json.MarshalIndent(trimmed, "", "  ")
	return "SYSTEM: You are a SOC 2 audit assistant. Given a device compliance report, " +
		"write one paragraph an auditor can paste into an exception log. Name the failing " +
		"control IDs, the observed value against the required value, and the remediation. " +
		"No bullet points, no preamble.\n\nHUMAN: Compliance report:\n" + string(raw)
}

var factPhrase = map[string]string{
	"disk_encrypted":           "full-disk encryption",
	"screen_lock_timeout_secs": "the screen-lock idle timeout",
	"os_patch_age_days":        "the OS patch age",
	"firewall_enabled":         "the host firewall",
}

var factUnit = map[string]string{
	"screen_lock_timeout_secs": " seconds",
	"os_patch_age_days":        " days",
}

func phraseFor(c CheckResult, fact string) string {
	name := factPhrase[fact]
	if name == "" {
		name = strings.ReplaceAll(fact, "_", " ")
	}
	unit := factUnit[fact]
	controls := strings.Join(c.Controls, " / ")
	switch c.Operator {
	case "lte":
		return fmt.Sprintf("%s is %s%s, above the %s%s ceiling required by %s (severity: %s).",
			capitalise(name), c.Actual, unit, c.Expected, unit, controls, c.Severity)
	case "gte":
		return fmt.Sprintf("%s is %s%s, below the %s%s floor required by %s (severity: %s).",
			capitalise(name), c.Actual, unit, c.Expected, unit, controls, c.Severity)
	default:
		return fmt.Sprintf("%s is reported as %s where the policy requires %s, breaching %s (severity: %s).",
			capitalise(name), c.Actual, c.Expected, controls, c.Severity)
	}
}

func capitalise(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// generateNarrative is the stub's "inference": deterministic prose assembled
// from the report so every sentence is traceable to a field in the JSON.
func generateNarrative(dev *Device, rep *Report, policyName, commitSHA string) string {
	var failed []CheckResult
	factByRule := map[string]string{}
	for _, c := range rep.Checks {
		if !c.Pass {
			failed = append(failed, c)
		}
	}
	for _, c := range rep.Checks {
		factByRule[c.RuleID] = ruleFact(c.RuleID)
	}

	if len(failed) == 0 {
		return fmt.Sprintf(
			"Endpoint %s (%s, %s) assigned to %s in %s was evaluated against policy revision %d "+
				"at commit %s and returned no exceptions. All %d enabled controls in the %s baseline "+
				"passed, including full-disk encryption and the OS patch SLA, so the device requires "+
				"no remediation and can be excluded from the current audit exception log. Evidence for "+
				"this verdict is the evaluation record cached under the policy revision that produced it, "+
				"which means the result can be re-derived from the same ruleset if an auditor asks.",
			dev.ID, dev.Name, dev.OS, dev.Owner, dev.Group, rep.PolicyRev, commitSHA, len(rep.Checks), policyName)
	}

	var controls []string
	seen := map[string]bool{}
	frameworks := map[string]bool{}
	var remediations []string
	var sentences []string
	worst := "low"
	for _, c := range failed {
		sentences = append(sentences, phraseFor(c, factByRule[c.RuleID]))
		for _, ctl := range c.Controls {
			if !seen[ctl] {
				seen[ctl] = true
				controls = append(controls, ctl)
				frameworks[strings.SplitN(ctl, "-", 2)[0]] = true
			}
		}
		if c.Remediation != "" {
			remediations = append(remediations, strings.ToLower(c.Remediation[:1])+c.Remediation[1:])
		}
		if severityRank(c.Severity) > severityRank(worst) {
			worst = c.Severity
		}
	}

	fw := make([]string, 0, len(frameworks))
	for _, k := range []string{"SOC2", "CIS"} {
		if frameworks[k] {
			fw = append(fw, k)
		}
	}

	plural := "control"
	if len(failed) > 1 {
		plural = "controls"
	}

	return fmt.Sprintf(
		"Endpoint %s (%s, %s) assigned to %s in %s failed %d %s when evaluated against policy "+
			"revision %d at commit %s. %s Because the affected %s (%s) fall under %s, the device sits "+
			"outside the %s baseline and should be logged as an open audit exception at %s severity "+
			"until it is remediated. Recommended remediation is to %s. This finding was generated "+
			"automatically the moment the ruleset at commit %s reached the cluster, so no reviewer had "+
			"to notice the drift and no dashboard toggle was involved.",
		dev.ID, dev.Name, dev.OS, dev.Owner, dev.Group, len(failed), plural,
		rep.PolicyRev, commitSHA,
		strings.Join(sentences, " "),
		plural, strings.Join(controls, ", "),
		strings.Join(fw, " and "),
		policyName, worst,
		joinClauses(remediations),
		commitSHA)
}

func ruleFact(ruleID string) string {
	switch ruleID {
	case "disk_encryption":
		return "disk_encrypted"
	case "screen_lock_timeout":
		return "screen_lock_timeout_secs"
	case "os_patch_age":
		return "os_patch_age_days"
	case "firewall_enabled":
		return "firewall_enabled"
	}
	return ruleID
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

func joinClauses(items []string) string {
	switch len(items) {
	case 0:
		return "apply the matching MDM configuration profile"
	case 1:
		return items[0]
	case 2:
		return items[0] + " and " + items[1]
	}
	return strings.Join(items[:len(items)-1], ", ") + ", and " + items[len(items)-1]
}

type NarrativeView struct {
	DeviceID   string      `json:"deviceId"`
	DeviceName string      `json:"deviceName"`
	Model      string      `json:"model"`
	Region     string      `json:"region"`
	Prompt     string      `json:"prompt"`
	Text       string      `json:"text"`
	Streaming  bool        `json:"streaming"`
	Done       bool        `json:"done"`
	InTokens   int         `json:"inTokens"`
	OutTokens  int         `json:"outTokens"`
	StartedAt  string      `json:"startedAt"`
	Chain      []ChainStep `json:"chain"`
}

func (n *Narrative) View() NarrativeView {
	return NarrativeView{
		DeviceID: n.DeviceID, DeviceName: n.DeviceName,
		Model: n.Model, Region: n.Region,
		Prompt: n.Prompt, Text: n.Text,
		Streaming: n.Streaming, Done: n.Done,
		InTokens: n.InTokens, OutTokens: n.OutTokens,
		StartedAt: n.StartedAt, Chain: n.Chain,
	}
}
