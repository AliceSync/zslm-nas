// Package testapp builds the local SDK example for application package tests.
package testapp

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Wordcount produces the same static Linux executable for normal and race
// tests. The test runner itself may be dynamically linked. Never ship a
// precompiled fixture or use the runner as an installable application.
func Wordcount(t *testing.T) string {
	t.Helper()
	return build(t, "wordcount")
}

// Notebook builds the current signed-package example without network access.
func Notebook(t *testing.T) string {
	t.Helper()
	return build(t, "notebook")
}
func build(t *testing.T, name string) string {
	t.Helper()
	program := filepath.Join(t.TempDir(), name)
	cmd := exec.CommandContext(t.Context(), "go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
		"-o", program, "github.com/AliceSync/zslm-nas/examples/"+name)
	cmd.Env = append(os.Environ(),
		"GOENV=off", "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off", "GOWORK=off",
		"GOFLAGS=", "GOPRIVATE=", "GONOPROXY=none",
		"GOOS=linux", "GOARCH=amd64", "GOAMD64=v1", "CGO_ENABLED=0")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build local example: %v\n%s", err, output)
	}
	return program
}
