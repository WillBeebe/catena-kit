package legatus

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"strings"
)

//go:embed templates/dashboard.html
var rawDashboardTemplate string

var (
	dashboardTmpl *template.Template
	dashboardCSP  string
)

func init() {
	// Verify raw template source contains zero template interpolations inside <style> or <script>.
	if _, err := computeStaticTagSHA256(rawDashboardTemplate, "<style>", "</style>"); err != nil {
		panic("legatus: invalid embedded dashboard style block: " + err.Error())
	}
	if _, err := computeStaticTagSHA256(rawDashboardTemplate, "<script>", "</script>"); err != nil {
		panic("legatus: invalid embedded dashboard script block: " + err.Error())
	}

	dashboardTmpl = template.Must(template.New("dashboard.html").Parse(rawDashboardTemplate))

	// Compute CSP hashes from the exact bytes emitted by html/template (which strips
	// CSS/HTML comments at parse time) so the CSP meta header matches the rendered DOM byte-for-byte.
	var probe bytes.Buffer
	if err := dashboardTmpl.Execute(&probe, DashboardData{
		Title:        DefaultTitle,
		Generator:    GeneratorID,
		Schema:       SchemaVersion,
		DedupePolicy: DedupeKeep,
		FleetStatus:  FleetEmpty,
	}); err != nil {
		panic("legatus: failed to probe dashboard template for CSP hashes: " + err.Error())
	}
	rendered := probe.String()

	styleHash, err := computeStaticTagSHA256(rendered, "<style>", "</style>")
	if err != nil {
		panic("legatus: invalid rendered dashboard style block: " + err.Error())
	}
	scriptHash, err := computeStaticTagSHA256(rendered, "<script>", "</script>")
	if err != nil {
		panic("legatus: invalid rendered dashboard script block: " + err.Error())
	}
	dashboardCSP = fmt.Sprintf(
		"default-src 'none'; style-src 'sha256-%s'; script-src 'sha256-%s'; base-uri 'none'; form-action 'none'",
		styleHash,
		scriptHash,
	)
}

func computeStaticTagSHA256(doc, openTag, closeTag string) (string, error) {
	start := strings.Index(doc, openTag)
	if start < 0 {
		return "", fmt.Errorf("missing %s", openTag)
	}
	contentStart := start + len(openTag)
	end := strings.Index(doc[contentStart:], closeTag)
	if end < 0 {
		return "", fmt.Errorf("missing %s", closeTag)
	}
	body := doc[contentStart : contentStart+end]
	if strings.Contains(body, "{{") || strings.Contains(body, "}}") {
		return "", fmt.Errorf("template interpolation is forbidden inside %s block", openTag)
	}
	sum := sha256.Sum256([]byte(body))
	return base64.StdEncoding.EncodeToString(sum[:]), nil
}

// RenderHTML renders DashboardData as a standalone HTML document using Go's
// html/template package with strict contextual escaping and zero raw HTML interpolation.
func RenderHTML(w io.Writer, data DashboardData) error {
	if data.CSP == "" {
		data.CSP = dashboardCSP
	}
	if data.Title == "" {
		data.Title = DefaultTitle
	}
	if data.Generator == "" {
		data.Generator = GeneratorID
	}
	if data.Schema == "" {
		data.Schema = SchemaVersion
	}
	if data.DedupePolicy == "" {
		data.DedupePolicy = DedupeKeep
	}
	var buf bytes.Buffer
	if err := dashboardTmpl.Execute(&buf, data); err != nil {
		return fmt.Errorf("execute dashboard template: %w", err)
	}
	if _, err := w.Write(buf.Bytes()); err != nil {
		return fmt.Errorf("write dashboard HTML: %w", err)
	}
	return nil
}

// RenderHTMLBytes renders DashboardData to an in-memory HTML byte slice.
func RenderHTMLBytes(data DashboardData) ([]byte, error) {
	var buf bytes.Buffer
	if err := RenderHTML(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// RenderHTMLFile renders DashboardData to a user-specified file path atomically
// with owner-only permissions (0600, preserving os.CreateTemp defaults).
// The destination directory must already exist, symlinks and directories are
// refused as output targets, and partial files are not left behind on error.
func RenderHTMLFile(path string, data DashboardData) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("output path must not be empty")
	}
	if err := checkOutputTargetSafe(path); err != nil {
		return nil, err
	}
	htmlBytes, err := RenderHTMLBytes(data)
	if err != nil {
		return nil, err
	}

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".legatus-render-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(htmlBytes); err != nil {
		_ = tmp.Close()
		return nil, fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return nil, fmt.Errorf("move rendered dashboard to %q: %w", path, err)
	}
	cleanup = false
	return htmlBytes, nil
}

func checkOutputTargetSafe(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("inspect output path %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write output to symlink %q", path)
	}
	if info.IsDir() {
		return fmt.Errorf("output path %q is a directory", path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to write output to non-regular file %q", path)
	}
	return nil
}
