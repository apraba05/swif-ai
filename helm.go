package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"text/template"
	"time"

	"gopkg.in/yaml.v3"
)

// HelmRender is what ArgoCD hands to the cluster: the chart plus the policy file
// turned into concrete manifests.
type HelmRender struct {
	Manifest string `json:"manifest"`
	Renderer string `json:"renderer"`
	Digest   string `json:"digest"`
	TookMS   int64  `json:"tookMs"`
}

const (
	releaseName = "policy-engine"
	namespace   = "compliance"
)

func sha256hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// RenderChart prefers the real helm binary so what you see on screen is what
// helm actually produces. Without helm installed it falls back to text/template,
// which is the same engine helm uses underneath.
func RenderChart(chartDir, rulesYAML string) HelmRender {
	start := time.Now()
	if out, err := renderWithHelm(chartDir, rulesYAML); err == nil {
		return HelmRender{
			Manifest: out,
			Renderer: "helm template (real binary)",
			Digest:   sha256hex(rulesYAML)[:12],
			TookMS:   time.Since(start).Milliseconds(),
		}
	}
	out, err := renderWithGoTemplate(chartDir, rulesYAML)
	if err != nil {
		out = "# render failed: " + err.Error()
	}
	return HelmRender{
		Manifest: out,
		Renderer: "text/template (helm-compatible fallback)",
		Digest:   sha256hex(rulesYAML)[:12],
		TookMS:   time.Since(start).Milliseconds(),
	}
}

func renderWithHelm(chartDir, rulesYAML string) (string, error) {
	bin, err := exec.LookPath("helm")
	if err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp("", "rules-*.yaml")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(rulesYAML); err != nil {
		tmp.Close()
		return "", err
	}
	tmp.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "template", releaseName, chartDir,
		"--namespace", namespace,
		"--set-file", "policy.rulesYaml="+tmp.Name())
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("helm template: %v: %s", err, stderr.String())
	}
	return strings.TrimSpace(stdout.String()), nil
}

// helmFuncs covers the handful of sprig helpers the chart templates use.
var helmFuncs = template.FuncMap{
	"sha256sum": sha256hex,
	"trunc": func(n int, s string) string {
		if n < len(s) {
			return s[:n]
		}
		return s
	},
	"quote": func(v interface{}) string { return fmt.Sprintf("%q", fmt.Sprint(v)) },
	"indent": func(n int, s string) string {
		pad := strings.Repeat(" ", n)
		return pad + strings.ReplaceAll(s, "\n", "\n"+pad)
	},
	"nindent": func(n int, s string) string {
		pad := strings.Repeat(" ", n)
		return "\n" + pad + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n"+pad)
	},
	"default": func(def, v interface{}) interface{} {
		if v == nil || v == "" {
			return def
		}
		return v
	},
}

func renderWithGoTemplate(chartDir, rulesYAML string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(chartDir, "values.yaml"))
	if err != nil {
		return "", err
	}
	values := map[string]interface{}{}
	if err := yaml.Unmarshal(raw, &values); err != nil {
		return "", err
	}
	if pol, ok := values["policy"].(map[string]interface{}); ok {
		pol["rulesYaml"] = rulesYAML
	} else {
		values["policy"] = map[string]interface{}{"rulesYaml": rulesYAML}
	}
	ctx := map[string]interface{}{
		"Values":  values,
		"Release": map[string]interface{}{"Name": releaseName, "Namespace": namespace},
		"Chart":   map[string]interface{}{"Name": "policy-engine", "Version": "0.1.0"},
	}

	files, err := filepath.Glob(filepath.Join(chartDir, "templates", "*.yaml"))
	if err != nil {
		return "", err
	}
	sort.Strings(files)
	var out strings.Builder
	for _, f := range files {
		body, err := os.ReadFile(f)
		if err != nil {
			return "", err
		}
		tpl, err := template.New(filepath.Base(f)).Funcs(helmFuncs).Parse(string(body))
		if err != nil {
			return "", err
		}
		var buf bytes.Buffer
		if err := tpl.Execute(&buf, ctx); err != nil {
			return "", err
		}
		fmt.Fprintf(&out, "---\n# Source: policy-engine/templates/%s\n%s\n", filepath.Base(f), strings.TrimSpace(buf.String()))
	}
	return strings.TrimSpace(out.String()), nil
}
