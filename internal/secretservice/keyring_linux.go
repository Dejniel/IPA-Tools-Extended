//go:build linux

package secretservice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/byteness/keyring"
	"github.com/godbus/dbus/v5"
)

const (
	service          = "org.freedesktop.secrets"
	root             = dbus.ObjectPath("/org/freedesktop/secrets")
	operationTimeout = 5 * time.Second
)

// Keyring stores Items in Secret Service using the named-collection policy.
type Keyring struct {
	mu        sync.Mutex
	name      string
	namespace string
	profile   bool
	conn      *dbus.Conn
	invoke    func(context.Context, dbus.ObjectPath, string, ...any) *dbus.Call
	timeout   time.Duration
}

// ProfileKeyring uses the existing default collection with namespaced entries.
// It never creates or unlocks collections, or opens graphical prompts.
type ProfileKeyring struct{ *Keyring }

type secret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

func NewProfile(namespace string) *ProfileKeyring {
	return &ProfileKeyring{&Keyring{namespace: namespace + "/", profile: true, timeout: operationTimeout}}
}

func OpenNamed(name string) (*Keyring, error) {
	k := &Keyring{name: name, timeout: 2 * time.Minute}
	ctx, cancel := context.WithTimeout(context.Background(), operationTimeout)
	defer cancel()
	if err := k.connect(ctx); err != nil {
		return nil, err
	}
	session, err := k.session(ctx)
	if err == nil {
		defer k.closeSession(session)
		_, err = k.collectionPaths(ctx)
	}
	if err != nil {
		_ = k.conn.Close()
		return nil, err
	}
	return k, nil
}

func (k *Keyring) connect(ctx context.Context) error {
	if k.conn != nil || k.invoke != nil {
		return nil
	}
	var conn *dbus.Conn
	var err error
	if k.profile {
		conn, err = dbus.SessionBusPrivateNoAutoStartup()
	} else {
		conn, err = dbus.SessionBusPrivate()
	}
	if err != nil {
		return fmt.Errorf("connect to the user D-Bus: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	err = conn.Auth(nil)
	if err == nil {
		err = conn.Hello()
	}
	stop()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("authenticate to the user D-Bus: %w", err)
	}
	k.conn = conn
	return nil
}

func (k *Keyring) call(ctx context.Context, path dbus.ObjectPath, method string, args ...any) *dbus.Call {
	if k.invoke != nil {
		return k.invoke(ctx, path, method, args...)
	}
	return k.conn.Object(service, path).CallWithContext(ctx, method, 0, args...)
}

func (k *Keyring) Close() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.conn == nil {
		return nil
	}
	err := k.conn.Close()
	k.conn = nil
	return err
}

func (k *ProfileKeyring) Preflight() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), k.timeout)
	defer cancel()
	_, err := k.collection(ctx, false)
	return err
}

func (k *Keyring) physicalKey(key string) string { return k.namespace + key }

func (k *Keyring) attributes(key string) map[string]string {
	return map[string]string{"profile": k.physicalKey(key)}
}

func (k *Keyring) session(ctx context.Context) (dbus.ObjectPath, error) {
	var output dbus.Variant
	var path dbus.ObjectPath
	err := k.call(ctx, root, "org.freedesktop.Secret.Service.OpenSession", "plain", dbus.MakeVariant("")).Store(&output, &path)
	if err != nil {
		return "", fmt.Errorf("open Secret Service session: %w", err)
	}
	if !path.IsValid() || path == "/" {
		return "", errors.New("Secret Service returned an invalid session")
	}
	return path, nil
}

func (k *Keyring) closeSession(path dbus.ObjectPath) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = k.call(ctx, path, "org.freedesktop.Secret.Session.Close").Err
}

func (k *Keyring) find(ctx context.Context, collection dbus.ObjectPath, key string) (dbus.ObjectPath, error) {
	var paths []dbus.ObjectPath
	err := k.call(ctx, collection, "org.freedesktop.Secret.Collection.SearchItems", k.attributes(key)).Store(&paths)
	if err != nil {
		return "", fmt.Errorf("find keyring entry: %w", err)
	}
	if len(paths) == 0 {
		return "", keyring.ErrKeyNotFound
	}
	if (k.profile && len(paths) != 1) || !paths[0].IsValid() || paths[0] == "/" {
		return "", errors.New("Secret Service returned ambiguous or invalid keyring entries")
	}
	return paths[0], nil
}

func (k *Keyring) Get(key string) (keyring.Item, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), k.timeout)
	defer cancel()
	collection, err := k.collection(ctx, false)
	if err != nil {
		return keyring.Item{}, err
	}
	path, err := k.find(ctx, collection, key)
	if err != nil {
		return keyring.Item{}, err
	}
	if err := k.ensureUnlocked(ctx, path, "org.freedesktop.Secret.Item"); err != nil {
		return keyring.Item{}, err
	}
	session, err := k.session(ctx)
	if err != nil {
		return keyring.Item{}, err
	}
	defer k.closeSession(session)
	var data secret
	if err := k.call(ctx, path, "org.freedesktop.Secret.Item.GetSecret", session).Store(&data); err != nil {
		return keyring.Item{}, fmt.Errorf("read keyring entry: %w", err)
	}
	if data.Session != session || len(data.Parameters) != 0 {
		return keyring.Item{}, errors.New("Secret Service returned an invalid plain-session secret")
	}
	var item keyring.Item
	if err := json.Unmarshal(data.Value, &item); err != nil {
		return keyring.Item{}, errors.New("invalid keyring entry")
	}
	if k.profile {
		if item.Key != k.physicalKey(key) {
			return keyring.Item{}, errors.New("invalid keyring entry")
		}
		item.Key = key
	}
	return item, nil
}

func (k *Keyring) Set(item keyring.Item) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), k.timeout)
	defer cancel()
	collection, err := k.collection(ctx, true)
	if err != nil {
		return err
	}
	session, err := k.session(ctx)
	if err != nil {
		return err
	}
	defer k.closeSession(session)
	stored, label := item, item.Key
	if k.profile {
		stored = keyring.Item{Key: k.physicalKey(item.Key), Data: item.Data, Label: "ipatool"}
		label = k.namespace + " " + item.Key
	}
	encoded, err := json.Marshal(stored)
	if err != nil {
		return fmt.Errorf("encode keyring entry: %w", err)
	}
	properties := map[string]dbus.Variant{
		"org.freedesktop.Secret.Item.Label":      dbus.MakeVariant(label),
		"org.freedesktop.Secret.Item.Attributes": dbus.MakeVariant(k.attributes(item.Key)),
	}
	var path, prompt dbus.ObjectPath
	err = k.call(ctx, collection, "org.freedesktop.Secret.Collection.CreateItem", properties, secret{session, []byte{}, encoded, "application/json"}, true).Store(&path, &prompt)
	if err != nil {
		return fmt.Errorf("save keyring entry: %w", err)
	}
	result, err := k.completePrompt(ctx, prompt)
	if err != nil {
		return err
	}
	if resultPath, ok := result.Value().(dbus.ObjectPath); ok {
		path = resultPath
	}
	if !path.IsValid() || path == "/" {
		return errors.New("Secret Service did not return a saved item")
	}
	return nil
}

func (k *Keyring) Remove(key string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), k.timeout)
	defer cancel()
	collection, err := k.collection(ctx, false)
	if err != nil {
		return err
	}
	path, err := k.find(ctx, collection, key)
	if errors.Is(err, keyring.ErrKeyNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := k.ensureUnlocked(ctx, path, "org.freedesktop.Secret.Item"); err != nil {
		return err
	}
	var prompt dbus.ObjectPath
	if err := k.call(ctx, path, "org.freedesktop.Secret.Item.Delete").Store(&prompt); err != nil {
		return fmt.Errorf("remove keyring entry: %w", err)
	}
	_, err = k.completePrompt(ctx, prompt)
	return err
}
