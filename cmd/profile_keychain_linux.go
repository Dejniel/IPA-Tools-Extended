//go:build linux

package cmd

import (
	"github.com/majd/ipatool/v2/internal/secretservice"
	"github.com/majd/ipatool/v2/pkg/keychain"
)

func newKeychain(stateDirectory string, interactive bool) keychain.Keychain {
	if stateDirectoryOverride != "" {
		return keychain.New(keychain.Args{
			Keyring: secretservice.NewProfile(keychainNamespace(stateDirectory)),
			Label:   "ipatool",
		})
	}
	return newDefaultKeychain(stateDirectory, interactive)
}
