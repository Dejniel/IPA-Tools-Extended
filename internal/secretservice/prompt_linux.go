//go:build linux

package secretservice

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/godbus/dbus/v5"
)

func (k *Keyring) dismissPrompt(path dbus.ObjectPath) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = k.call(ctx, path, "org.freedesktop.Secret.Prompt.Dismiss").Err
}

func (k *Keyring) completePrompt(ctx context.Context, path dbus.ObjectPath) (dbus.Variant, error) {
	if path == "/" {
		return dbus.Variant{}, nil
	}
	if !path.IsValid() {
		return dbus.Variant{}, errors.New("Secret Service returned an invalid prompt")
	}
	if k.profile {
		k.dismissPrompt(path)
		return dbus.Variant{}, errors.New("system keyring requires user interaction; operation cancelled without opening a graphical prompt; unlock the keyring before retrying")
	}
	if k.conn == nil {
		return dbus.Variant{}, errors.New("Secret Service prompt requires a D-Bus connection")
	}
	var owner string
	if err := k.conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, service).Store(&owner); err != nil {
		k.dismissPrompt(path)
		return dbus.Variant{}, fmt.Errorf("identify keyring prompt provider: %w", err)
	}
	options := []dbus.MatchOption{
		dbus.WithMatchSender(owner),
		dbus.WithMatchObjectPath(path),
		dbus.WithMatchInterface("org.freedesktop.Secret.Prompt"),
		dbus.WithMatchMember("Completed"),
	}
	signals := make(chan *dbus.Signal, 8)
	k.conn.Signal(signals)
	defer k.conn.RemoveSignal(signals)
	if err := k.conn.AddMatchSignalContext(ctx, options...); err != nil {
		k.dismissPrompt(path)
		return dbus.Variant{}, fmt.Errorf("subscribe to keyring prompt: %w", err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = k.conn.RemoveMatchSignalContext(cleanup, options...)
	}()
	if err := k.call(ctx, path, "org.freedesktop.Secret.Prompt.Prompt", "").Err; err != nil {
		k.dismissPrompt(path)
		return dbus.Variant{}, fmt.Errorf("show keyring prompt: %w", err)
	}
	for {
		select {
		case <-ctx.Done():
			k.dismissPrompt(path)
			return dbus.Variant{}, fmt.Errorf("wait for keyring prompt: %w", ctx.Err())
		case signal, ok := <-signals:
			if !ok {
				return dbus.Variant{}, errors.New("D-Bus connection closed while waiting for keyring prompt")
			}
			if signal == nil || signal.Sender != owner || signal.Path != path || signal.Name != "org.freedesktop.Secret.Prompt.Completed" {
				continue
			}
			var dismissed bool
			var result dbus.Variant
			if err := dbus.Store(signal.Body, &dismissed, &result); err != nil {
				k.dismissPrompt(path)
				return dbus.Variant{}, errors.New("Secret Service returned invalid prompt completion")
			}
			if dismissed {
				return dbus.Variant{}, errors.New("keyring prompt was cancelled")
			}
			return result, nil
		}
	}
}
