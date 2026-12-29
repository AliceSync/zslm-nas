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
	program := filepath.Join(t.TempDir(), "wordcount")
	cmd := exec.CommandContext(t.Context(), "go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
		"-o", program, "github.com/AliceSync/zslm-nas/examples/wordcount")
	cmd.Env = append(os.Environ(),
		"GOENV=off", "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off", "GOWORK=off",
		"GOFLAGS=", "GOPRIVATE=", "GONOPROXY=none",
		"GOOS=linux", "GOARCH=amd64", "GOAMD64=v1", "CGO_ENABLED=0")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build local wordcount example: %v\n%s", err, output)
	}
	return program
}
