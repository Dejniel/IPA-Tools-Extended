package cmd

import "testing"

func TestExplicitProfileBypassesDefaultKeyring(t *testing.T) {
	profile := sessionProfile{directory: t.TempDir(), explicit: true}
	for _, interactive := range []bool{false, true} {
		keys, err := newKeychain(profile, interactive, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := keys.(keychainPreflight); !ok {
			t.Fatalf("explicit profile used the default keyring route (interactive=%v)", interactive)
		}
	}
}
