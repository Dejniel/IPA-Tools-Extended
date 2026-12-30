package cmd

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/byteness/keyring"
)

func TestProfileNamespaceWireCompatibility(t *testing.T) {
	profile := sessionProfile{directory: "/private/ipatool-profile", explicit: true}
	want := KeychainServiceName + "/profile/8ba5a9468eef69eaeba0bb730a3f2e87bfc4404d334bcdace696d8d6f593b3ae"
	if profile.namespace() != want {
		t.Fatal("explicit profile namespace changed")
	}
	profile.explicit = false
	if profile.namespace() != KeychainServiceName {
		t.Fatal("default profile namespace changed")
	}
}

func TestDefaultKeyringConfigCapturesProfileAndPassphrase(t *testing.T) {
	profile := sessionProfile{directory: t.TempDir(), explicit: true}
	password := "synthetic passphrase"
	config := defaultKeyringConfig(profile, false, password)
	wantNamespace, wantDirectory := profile.namespace(), profile.directory
	profile.directory, password = t.TempDir(), "different passphrase"
	if config.ServiceName != wantNamespace || config.FileDir != wantDirectory || !config.KeychainTrustApplication {
		t.Fatal("keyring config did not retain the selected profile")
	}
	if !reflect.DeepEqual(config.AllowedBackends, []keyring.BackendType{keyring.KeychainBackend, keyring.SecretServiceBackend, keyring.FileBackend}) {
		t.Fatal("default backend selection changed")
	}
	got, err := config.FilePasswordFunc("synthetic unlock prompt")
	if err != nil || got != "synthetic passphrase" {
		t.Fatalf("passphrase was not captured: %v", err)
	}
}

func TestFileKeyringPasswordNeverPromptsNoninteractive(t *testing.T) {
	config := defaultKeyringConfig(sessionProfile{directory: t.TempDir()}, false, "")
	if _, err := config.FilePasswordFunc("synthetic unlock prompt"); err == nil {
		t.Fatal("noninteractive keyring accepted a missing passphrase")
	}
}

func TestUnexpectedFileKeyringPromptDoesNotPanic(t *testing.T) {
	input, err := os.Create(filepath.Join(t.TempDir(), "not-a-terminal"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = input.Close() })
	previous := os.Stdin
	os.Stdin = input
	t.Cleanup(func() { os.Stdin = previous })
	config := defaultKeyringConfig(sessionProfile{directory: t.TempDir()}, true, "")
	if _, err := config.FilePasswordFunc("a provider prompt without a path"); err == nil {
		t.Fatal("masked prompt accepted a non-terminal")
	}
}
