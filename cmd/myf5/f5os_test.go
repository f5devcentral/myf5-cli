package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"
)

func captureF5OSStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe failed: %v", err)
	}
	os.Stdout = w
	fn()
	_ = w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	return buf.String()
}

func TestF5OSUsageAndCompletion(t *testing.T) {
	out := captureF5OSStdout(t, func() {
		printCommandHelp("f5os")
	})
	for _, want := range []string{"myf5 f5os", "ready", "info", "serial", "qkview", "push", "pull", "ls", "--tls-pin", "--ca-cert"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in f5os usage output", want)
		}
	}

	repl, _, ok := completeLine("f5o", 3)
	if !ok || strings.TrimSpace(repl) != "f5os" {
		t.Fatalf("expected 'f5os' tab completion, got %q (ok=%v)", repl, ok)
	}
	repl2, _, ok2 := completeLine("f5os qk", 7)
	if !ok2 || strings.TrimSpace(repl2) != "f5os qkview" {
		t.Fatalf("expected 'f5os qkview' tab completion, got %q (ok=%v)", repl2, ok2)
	}
}

func TestF5OSRejectsSecretFlags(t *testing.T) {
	origExit := exitFunc
	defer func() { exitFunc = origExit }()
	exitCode := 0
	exitFunc = func(code int) {
		exitCode = code
		panic(exitPanic{code: code})
	}

	func() {
		defer func() { _ = recover() }()
		runMain([]string{"myf5", "f5os", "ready", "10.0.0.1", "--password", "secret"})
	}()
	if exitCode != 2 {
		t.Fatalf("expected zero-secret exit code 2, got %d", exitCode)
	}
}

func TestF5OSHelpDispatchExitsZero(t *testing.T) {
	origExit := exitFunc
	defer func() { exitFunc = origExit }()
	exitCode := -1
	exitFunc = func(code int) {
		exitCode = code
		panic(exitPanic{code: code})
	}

	_ = captureF5OSStdout(t, func() {
		defer func() { _ = recover() }()
		executeSubcommand(context.Background(), "f5os", []string{"--help"})
	})
	if exitCode != 0 {
		t.Fatalf("expected exit code 0 for 'f5os --help', got %d", exitCode)
	}
}
