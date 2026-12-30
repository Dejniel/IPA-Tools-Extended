package cmd

import "testing"

func TestExplicitProfileBypassesDefaultKeyring(t *testing.T) {
	previous := stateDirectoryOverride
	t.Cleanup(func() { stateDirectoryOverride = previous })
	profile := t.TempDir()
	stateDirectoryOverride = profile
	for _, interactive := range []bool{false, true} {
		if _, ok := newKeychain(profile, interactive).(keychainPreflight); !ok {
			t.Fatalf("explicit profile used the default keyring route (interactive=%v)", interactive)
		}
	}
}
