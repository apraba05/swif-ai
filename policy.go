package main

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Rule is one compliance check, mapped to the auditor-facing control IDs it
// satisfies. Values are strings because this file becomes a ConfigMap, and a
// ConfigMap has no other type.
type Rule struct {
	ID          string   `yaml:"id" json:"id"`
	Description string   `yaml:"description" json:"description"`
	Fact        string   `yaml:"fact" json:"fact"`
	Operator    string   `yaml:"operator" json:"operator"`
	Value       string   `yaml:"value" json:"value"`
	Severity    string   `yaml:"severity" json:"severity"`
	Remediation string   `yaml:"remediation" json:"remediation"`
	Controls    []string `yaml:"controls" json:"controls"`
	Enabled     bool     `yaml:"enabled" json:"enabled"`
}

type Policy struct {
	APIVersion string `yaml:"apiVersion" json:"apiVersion"`
	Name       string `yaml:"policy" json:"name"`
	Rules      []Rule `yaml:"rules" json:"rules"`
}

// CheckResult is the per-rule verdict that ends up in the audit report.
type CheckResult struct {
	RuleID      string   `json:"ruleId"`
	Description string   `json:"description"`
	Severity    string   `json:"severity"`
	Remediation string   `json:"remediation"`
	Controls    []string `json:"controls"`
	Operator    string   `json:"operator"`
	Expected    string   `json:"expected"`
	Actual      string   `json:"actual"`
	Pass        bool     `json:"pass"`
}

// Report is exactly what POST /evaluate returns and what gets cached in Redis.
type Report struct {
	DeviceID    string        `json:"deviceId"`
	Compliant   bool          `json:"compliant"`
	PolicyName  string        `json:"policyName"`
	PolicyRev   int           `json:"policyRev"`
	PolicySHA   string        `json:"policySha"`
	Checks      []CheckResult `json:"checks"`
	EvaluatedAt string        `json:"evaluatedAt"`
	ServedBy    string        `json:"servedBy"`
	Source      string        `json:"source"`
	LatencyMS   float64       `json:"latencyMs"`
}

// Evaluate applies one rule to a device's reported facts.
func (r Rule) Evaluate(facts map[string]string) (string, bool) {
	actual, ok := facts[r.Fact]
	if !ok {
		return "<fact not reported>", false
	}
	switch r.Operator {
	case "eq":
		return actual, actual == r.Value
	case "lte", "gte":
		a, err1 := strconv.ParseFloat(actual, 64)
		want, err2 := strconv.ParseFloat(r.Value, 64)
		if err1 != nil || err2 != nil {
			return actual, false
		}
		if r.Operator == "lte" {
			return actual, a <= want
		}
		return actual, a >= want
	}
	return actual, false
}

// EvaluatePolicy is the whole engine: facts in, control-mapped report out.
func EvaluatePolicy(p Policy, dev *Device) *Report {
	rep := &Report{
		DeviceID:   dev.ID,
		PolicyName: p.Name,
		Compliant:  true,
	}
	for _, rule := range p.Rules {
		if !rule.Enabled {
			continue
		}
		actual, pass := rule.Evaluate(dev.Facts)
		if !pass {
			rep.Compliant = false
		}
		rep.Checks = append(rep.Checks, CheckResult{
			RuleID:      rule.ID,
			Description: rule.Description,
			Severity:    rule.Severity,
			Remediation: rule.Remediation,
			Controls:    rule.Controls,
			Operator:    rule.Operator,
			Expected:    rule.Value,
			Actual:      actual,
			Pass:        pass,
		})
	}
	return rep
}

// policyHeader is re-attached on every marshal so the committed file keeps its
// documentation and the commit diffs stay down to the line that really changed.
const policyHeader = `# Compliance policy as code. This file is the ONLY place a control changes.
# ArgoCD watches its commit history; Helm mounts it into the cluster as a
# ConfigMap; the policy-engine pods evaluate device facts against it.
`

func MarshalPolicy(p Policy) string {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(4)
	if err := enc.Encode(p); err != nil {
		return policyHeader
	}
	enc.Close()
	return policyHeader + buf.String()
}

func ParsePolicy(text string) (Policy, error) {
	var p Policy
	err := yaml.Unmarshal([]byte(text), &p)
	if err != nil {
		return p, err
	}
	if len(p.Rules) == 0 {
		return p, fmt.Errorf("policy has no rules")
	}
	return p, nil
}

// ClonePolicy keeps each pod's mounted ruleset independent, so a pod that has
// not rolled yet genuinely keeps serving the old policy.
func ClonePolicy(p Policy) Policy {
	out := p
	out.Rules = make([]Rule, len(p.Rules))
	for i, r := range p.Rules {
		out.Rules[i] = r
		out.Rules[i].Controls = append([]string(nil), r.Controls...)
	}
	return out
}

type DiffLine struct {
	Kind string `json:"kind"` // ctx | add | del
	Text string `json:"text"`
}

// DiffYAML is a positional line compare. That is exact here because the policy
// is always re-marshalled from the same struct, so line count never drifts.
func DiffYAML(oldText, newText string) []DiffLine {
	oldLines := strings.Split(strings.TrimRight(oldText, "\n"), "\n")
	newLines := strings.Split(strings.TrimRight(newText, "\n"), "\n")
	var out []DiffLine
	n := len(oldLines)
	if len(newLines) > n {
		n = len(newLines)
	}
	for i := 0; i < n; i++ {
		var o, nw string
		if i < len(oldLines) {
			o = oldLines[i]
		}
		if i < len(newLines) {
			nw = newLines[i]
		}
		switch {
		case i >= len(oldLines):
			out = append(out, DiffLine{"add", nw})
		case i >= len(newLines):
			out = append(out, DiffLine{"del", o})
		case o == nw:
			out = append(out, DiffLine{"ctx", o})
		default:
			out = append(out, DiffLine{"del", o})
			out = append(out, DiffLine{"add", nw})
		}
	}
	return out
}

// ChangedDiff trims unchanged context down to a few lines either side, the way
// `git diff` does, so the UI shows the edit and not the whole file.
func ChangedDiff(lines []DiffLine, context int) []DiffLine {
	keep := make([]bool, len(lines))
	for i, l := range lines {
		if l.Kind == "ctx" {
			continue
		}
		for j := i - context; j <= i+context; j++ {
			if j >= 0 && j < len(lines) {
				keep[j] = true
			}
		}
	}
	var out []DiffLine
	gap := false
	for i, l := range lines {
		if keep[i] {
			if gap && len(out) > 0 {
				out = append(out, DiffLine{"ctx", "@@ ..."})
			}
			gap = false
			out = append(out, l)
		} else {
			gap = true
		}
	}
	return out
}
