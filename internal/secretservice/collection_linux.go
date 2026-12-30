//go:build linux

package secretservice

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/byteness/keyring"
	"github.com/godbus/dbus/v5"
)

const collectionPathPrefix = "/org/freedesktop/secrets/collection/"

func (k *Keyring) property(ctx context.Context, path dbus.ObjectPath, iface, name string) (dbus.Variant, error) {
	var value dbus.Variant
	err := k.call(ctx, path, "org.freedesktop.DBus.Properties.Get", iface, name).Store(&value)
	return value, err
}

func (k *Keyring) collectionPaths(ctx context.Context) ([]dbus.ObjectPath, error) {
	value, err := k.property(ctx, root, "org.freedesktop.Secret.Service", "Collections")
	if err != nil {
		return nil, fmt.Errorf("list Secret Service collections: %w", err)
	}
	paths, ok := value.Value().([]dbus.ObjectPath)
	if !ok {
		return nil, errors.New("Secret Service returned invalid collections")
	}
	for _, path := range paths {
		if !path.IsValid() || path == "/" {
			return nil, errors.New("Secret Service returned an invalid collection path")
		}
	}
	return paths, nil
}

func (k *Keyring) collection(ctx context.Context, create bool) (dbus.ObjectPath, error) {
	if err := k.connect(ctx); err != nil {
		return "", err
	}
	var path dbus.ObjectPath
	if k.profile {
		if err := k.call(ctx, root, "org.freedesktop.Secret.Service.ReadAlias", "default").Store(&path); err != nil {
			return "", fmt.Errorf("find default system keyring: %w", err)
		}
		if path == "/" {
			return "", errors.New("no default system keyring exists; configure one before logging in; no graphical prompt was opened")
		}
		if !path.IsValid() {
			return "", errors.New("Secret Service returned an invalid default collection")
		}
	} else {
		paths, err := k.collectionPaths(ctx)
		if err != nil {
			return "", err
		}
		index, found := matchCollection(k.name, paths, func(path dbus.ObjectPath) (string, error) {
			value, err := k.property(ctx, path, "org.freedesktop.Secret.Collection", "Label")
			if err != nil {
				return "", err
			}
			label, ok := value.Value().(string)
			if !ok {
				return "", errors.New("invalid collection label")
			}
			return label, nil
		})
		if found {
			path = paths[index]
		} else if !create {
			return "", keyring.ErrKeyNotFound
		} else {
			var prompt dbus.ObjectPath
			properties := map[string]dbus.Variant{"org.freedesktop.Secret.Collection.Label": dbus.MakeVariant(k.name)}
			if err := k.call(ctx, root, "org.freedesktop.Secret.Service.CreateCollection", properties, "").Store(&path, &prompt); err != nil {
				return "", fmt.Errorf("create Secret Service collection: %w", err)
			}
			result, err := k.completePrompt(ctx, prompt)
			if err != nil {
				return "", err
			}
			if resultPath, ok := result.Value().(dbus.ObjectPath); ok {
				path = resultPath
			}
			if !path.IsValid() || path == "/" {
				return "", errors.New("Secret Service did not return a created collection")
			}
		}
	}
	if err := k.ensureUnlocked(ctx, path, "org.freedesktop.Secret.Collection"); err != nil {
		return "", err
	}
	return path, nil
}

func (k *Keyring) locked(ctx context.Context, path dbus.ObjectPath, iface string) (bool, error) {
	value, err := k.property(ctx, path, iface, "Locked")
	if err != nil {
		return false, fmt.Errorf("check keyring lock state: %w", err)
	}
	locked, ok := value.Value().(bool)
	if !ok {
		return false, errors.New("Secret Service returned an invalid lock state")
	}
	return locked, nil
}

func (k *Keyring) ensureUnlocked(ctx context.Context, path dbus.ObjectPath, iface string) error {
	locked, err := k.locked(ctx, path, iface)
	if err != nil || !locked {
		return err
	}
	if k.profile {
		return errors.New("default system keyring is locked; unlock it before retrying; no graphical prompt was opened")
	}
	var unlocked []dbus.ObjectPath
	var prompt dbus.ObjectPath
	if err := k.call(ctx, root, "org.freedesktop.Secret.Service.Unlock", []dbus.ObjectPath{path}).Store(&unlocked, &prompt); err != nil {
		return fmt.Errorf("unlock Secret Service object: %w", err)
	}
	if _, err := k.completePrompt(ctx, prompt); err != nil {
		return err
	}
	locked, err = k.locked(ctx, path, iface)
	if err != nil {
		return err
	}
	if locked {
		return errors.New("Secret Service object remained locked")
	}
	return nil
}

func matchCollection(name string, paths []dbus.ObjectPath, label func(dbus.ObjectPath) (string, error)) (int, bool) {
	caseFold, fallback := -1, -1
	for i, path := range paths {
		value, err := label(path)
		if err == nil {
			if value == name {
				return i, true
			}
			if caseFold < 0 && strings.EqualFold(value, name) {
				caseFold = i
			}
		}
		if fallback < 0 && decodeCollectionPath(string(path)) == collectionPathPrefix+name {
			fallback = i
		}
	}
	if caseFold >= 0 {
		return caseFold, true
	}
	return fallback, fallback >= 0
}

func decodeCollectionPath(value string) string {
	var decoded strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] != '_' {
			decoded.WriteByte(value[i])
			continue
		}
		if i+3 > len(value) {
			return value
		}
		bytes, err := hex.DecodeString(value[i+1 : i+3])
		if err != nil {
			return value
		}
		decoded.Write(bytes)
		i += 2
	}
	return decoded.String()
}
