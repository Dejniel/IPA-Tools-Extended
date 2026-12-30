package cmd

import (
	"github.com/byteness/keyring"
	"github.com/majd/ipatool/v2/internal/secretservice"
	"github.com/majd/ipatool/v2/pkg/keychain"
)

const defaultSecretCollection = "secret-service"

func openKeyring(config keyring.Config) (keychain.Keyring, error) {
	return openKeyringWithSecretService(config, openSecretServiceKeyring)
}

func openKeyringWithSecretService(
	config keyring.Config,
	openSecretService func(keyring.Config) (keychain.Keyring, error),
) (keychain.Keyring, error) {
	backends := config.AllowedBackends
	if backends == nil {
		backends = keyring.AvailableBackends()
	}

	for _, backend := range backends {
		if backend == keyring.SecretServiceBackend {
			ring, err := openSecretService(config)
			if err == nil {
				return ring, nil
			}
			continue
		}

		singleConfig := config
		singleConfig.AllowedBackends = []keyring.BackendType{backend}
		ring, err := keyring.Open(singleConfig)
		if err == nil {
			return ring, nil
		}
	}

	return nil, keyring.ErrNoAvailImpl
}

func secretServiceCollectionName(config keyring.Config) string {
	if config.LibSecretCollectionName != "" {
		return config.LibSecretCollectionName
	}
	if config.ServiceName != "" {
		return config.ServiceName
	}
	return defaultSecretCollection
}

func openSecretServiceKeyring(config keyring.Config) (keychain.Keyring, error) {
	return secretservice.OpenNamed(secretServiceCollectionName(config))
}
