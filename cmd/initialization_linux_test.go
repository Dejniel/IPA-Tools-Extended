//go:build linux

package cmd

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

func isolateInitialization(t *testing.T) {
	t.Helper()
	previous := dependencies
	t.Cleanup(func() { dependencies = previous })
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+filepath.Join(t.TempDir(), "no-host-bus"))
}

func privateInitProfile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "profile")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRootConfigurationsDoNotShareProfileFlags(t *testing.T) {
	isolateInitialization(t)
	firstProfile, secondProfile := privateInitProfile(t), privateInitProfile(t)
	first := rootCmd()
	if err := first.PersistentFlags().Set("state-directory", firstProfile); err != nil {
		t.Fatal(err)
	}
	second := rootCmd()
	if err := second.PersistentFlags().Set("state-directory", secondProfile); err != nil {
		t.Fatal(err)
	}
	cookieURL, err := url.Parse("https://example.invalid/")
	if err != nil {
		t.Fatal(err)
	}
	for i, command := range []*cobra.Command{first, second} {
		command.AddCommand(&cobra.Command{Use: "config-probe", RunE: func(cmd *cobra.Command, _ []string) error {
			if interactive, _ := cmd.Context().Value(interactiveKey).(bool); !interactive {
				t.Fatal("normal command unexpectedly disabled interactive prompts")
			}
			if _, ok := dependencies.Keychain.(keychainPreflight); !ok {
				t.Fatal("explicit profile lost its no-GUI backend")
			}
			if dependencies.AppStore == nil || dependencies.CookieJar == nil {
				t.Fatal("profile clients were not initialized together")
			}
			dependencies.CookieJar.SetCookies(cookieURL, []*http.Cookie{{Name: "profile", Value: "synthetic", Expires: time.Now().Add(time.Hour)}})
			return dependencies.CookieJar.Save()
		}})
		command.SetArgs([]string{"config-probe"})
		if err := command.Execute(); err != nil {
			t.Fatal(err)
		}
		expected := []string{firstProfile, secondProfile}[i]
		if _, err := os.Stat(filepath.Join(expected, CookieJarFileName)); err != nil {
			t.Fatalf("root used another root's profile: %v", err)
		}
	}
}

func TestFailedInitializationDiscardsPreviousClients(t *testing.T) {
	isolateInitialization(t)
	good := &cobra.Command{Use: "probe"}
	good.SetContext(context.Background())
	if err := initWithCommand(good, commandConfig{stateDirectory: privateInitProfile(t)}); err != nil {
		t.Fatal(err)
	}
	if dependencies.AppStore == nil || dependencies.Keychain == nil {
		t.Fatal("initial profile was not initialized")
	}
	brokenProfile := privateInitProfile(t)
	if err := os.WriteFile(filepath.Join(brokenProfile, CookieJarFileName), []byte("not cookie JSON"), 0600); err != nil {
		t.Fatal(err)
	}
	bad := &cobra.Command{Use: "probe"}
	bad.SetContext(context.Background())
	if err := initWithCommand(bad, commandConfig{stateDirectory: brokenProfile}); err == nil {
		t.Fatal("corrupt cookies were accepted")
	}
	if dependencies.CookieJar != nil || dependencies.Keychain != nil || dependencies.AppStore != nil {
		t.Fatal("failed initialization retained clients from another profile")
	}
	if dependencies.Logger == nil {
		t.Fatal("failed initialization lost its error logger")
	}
}

func TestSharedInitializationHonorsNoninteractive(t *testing.T) {
	isolateInitialization(t)
	command := &cobra.Command{Use: "probe"}
	command.SetContext(context.Background())
	if err := initWithCommand(command, commandConfig{stateDirectory: privateInitProfile(t), nonInteractive: true}); err != nil {
		t.Fatal(err)
	}
	if interactive, _ := command.Context().Value(interactiveKey).(bool); interactive {
		t.Fatal("shared initialization enabled interactive prompts")
	}
}

func TestMCPInheritsInitializationWithoutPromptsOrStdoutLogs(t *testing.T) {
	isolateInitialization(t)
	root := rootCmd()
	command, _, err := root.Find([]string{"mcp"})
	if err != nil {
		t.Fatal(err)
	}
	if command.PersistentPreRunE != nil {
		t.Fatal("MCP overrides the shared initializer")
	}
	out, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = out.Close() })
	errout, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = errout.Close() })
	previousOut, previousErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = out, errout
	t.Cleanup(func() { os.Stdout, os.Stderr = previousOut, previousErr })
	called := false
	command.RunE = func(cmd *cobra.Command, _ []string) error {
		called = true
		if interactive, _ := cmd.Context().Value(interactiveKey).(bool); interactive {
			t.Fatal("MCP enabled interactive prompts")
		}
		if dependencies.AppStore == nil {
			t.Fatal("MCP did not use shared client initialization")
		}
		dependencies.Logger.Log().Msg("synthetic MCP probe")
		return nil
	}
	root.SetArgs([]string{"--state-directory", privateInitProfile(t), "--format", "json", "mcp"})
	if err := root.ExecuteContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("MCP command did not run")
	}
	stdout, err := os.ReadFile(out.Name())
	if err != nil || len(stdout) != 0 {
		t.Fatalf("MCP stdout was polluted: %q, %v", stdout, err)
	}
	stderr, err := os.ReadFile(errout.Name())
	if err != nil || !strings.Contains(string(stderr), "synthetic MCP probe") {
		t.Fatalf("MCP diagnostics missing on stderr: %v", err)
	}
}
