package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/byteness/keyring"
	cookiejar "github.com/juju/persistent-cookiejar"
	"github.com/majd/ipatool/v2/pkg/appstore"
	"github.com/majd/ipatool/v2/pkg/http"
	"github.com/majd/ipatool/v2/pkg/keychain"
	"github.com/majd/ipatool/v2/pkg/log"
	"github.com/majd/ipatool/v2/pkg/util/machine"
	"github.com/majd/ipatool/v2/pkg/util/operatingsystem"
	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
)

var dependencies = Dependencies{}

type commandConfig struct {
	verbose            bool
	nonInteractive     bool
	format             OutputFormat
	keychainPassphrase string
	stateDirectory     string
}

type Dependencies struct {
	Logger    log.Logger
	OS        operatingsystem.OperatingSystem
	Machine   machine.Machine
	CookieJar http.CookieJar
	Keychain  keychain.Keychain
	AppStore  appstore.AppStore
}

// newLogger returns a new logger instance.
func newLogger(format OutputFormat, verbose bool) log.Logger {
	var writer io.Writer

	switch format {
	case OutputFormatJSON:
		writer = zerolog.SyncWriter(os.Stdout)
	case OutputFormatText:
		writer = log.NewWriter()
	}

	return log.NewLogger(log.Args{
		Verbose: verbose,
		Writer:  writer,
	},
	)
}

// newCookieJar returns a new cookie jar instance.
func newCookieJar(stateDirectory string) (http.CookieJar, error) {
	jar, err := cookiejar.New(&cookiejar.Options{
		Filename: filepath.Join(stateDirectory, CookieJarFileName),
	})
	if err != nil {
		return nil, fmt.Errorf("open profile cookies: %w", err)
	}
	return jar, nil
}

func newDefaultKeychain(profile sessionProfile, interactive bool, passphrase string) (keychain.Keychain, error) {
	ring, err := openKeyring(defaultKeyringConfig(profile, interactive, passphrase))
	if err != nil {
		return nil, fmt.Errorf("open profile keyring: %w", err)
	}
	return keychain.New(keychain.Args{Keyring: ring, Label: profile.namespace()}), nil
}

func defaultKeyringConfig(profile sessionProfile, interactive bool, passphrase string) keyring.Config {
	return keyring.Config{
		AllowedBackends: []keyring.BackendType{
			keyring.KeychainBackend,
			keyring.SecretServiceBackend,
			keyring.FileBackend,
		},
		ServiceName:              profile.namespace(),
		KeychainTrustApplication: true,
		FileDir:                  profile.directory,
		FilePasswordFunc: func(s string) (string, error) {
			if passphrase == "" && !interactive {
				return "", errors.New("keychain passphrase is required when not running in interactive mode; use the \"--keychain-passphrase\" flag")
			}

			if passphrase != "" {
				return passphrase, nil
			}

			_, path, ok := strings.Cut(s, " unlock ")
			if !ok {
				path = profile.directory
			}
			password, err := readPrompt(fmt.Sprintf("enter passphrase to unlock %s (this is separate from your Apple ID password): ", path), true)
			if err != nil {
				return "", fmt.Errorf("failed to read password: %w", err)
			}

			return password, nil
		},
	}
}

// initWithCommand initializes the dependencies of the command.
func initWithCommand(cmd *cobra.Command, config commandConfig) error {
	interactive := !config.nonInteractive && cmd.Name() != "mcp"
	cmd.SetContext(context.WithValue(cmd.Context(), interactiveKey, interactive))
	deps := Dependencies{Logger: newLogger(config.format, config.verbose)}
	if cmd.Name() == "mcp" {
		deps.Logger = log.NewLogger(log.Args{Verbose: config.verbose, Writer: zerolog.SyncWriter(os.Stderr)})
	}
	// Publish clients together; a failed init must not retain an earlier profile.
	dependencies = Dependencies{Logger: deps.Logger}

	deps.OS = operatingsystem.New()
	deps.Machine = machine.New(machine.Args{OS: deps.OS})
	profile, err := resolveProfile(deps.OS, deps.Machine.HomeDirectory(), config.stateDirectory)
	if err != nil {
		return err
	}
	deps.CookieJar, err = newCookieJar(profile.directory)
	if err != nil {
		return err
	}
	deps.Keychain, err = newKeychain(profile, interactive, config.keychainPassphrase)
	if err != nil {
		return err
	}
	deps.AppStore = appstore.NewAppStore(appstore.Args{
		StateDirectory:  profile.directory,
		CookieJar:       deps.CookieJar,
		OperatingSystem: deps.OS,
		Keychain:        deps.Keychain,
		Machine:         deps.Machine,
	})
	dependencies = deps
	return nil
}
