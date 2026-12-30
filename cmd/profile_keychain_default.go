//go:build !linux

package cmd

import "github.com/majd/ipatool/v2/pkg/keychain"

func newKeychain(profile sessionProfile, interactive bool, passphrase string) (keychain.Keychain, error) {
	return newDefaultKeychain(profile, interactive, passphrase)
}
