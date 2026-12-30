//go:build linux

package cmd

import (
	"github.com/majd/ipatool/v2/internal/secretservice"
	"github.com/majd/ipatool/v2/pkg/keychain"
)

func newKeychain(profile sessionProfile, interactive bool, passphrase string) (keychain.Keychain, error) {
	if profile.explicit {
		return keychain.New(keychain.Args{
			Keyring: secretservice.NewProfile(profile.namespace()),
			Label:   "ipatool",
		}), nil
	}
	return newDefaultKeychain(profile, interactive, passphrase)
}
