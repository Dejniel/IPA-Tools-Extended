//go:build linux

package secretservice_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/byteness/keyring"
	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/prop"
	"github.com/majd/ipatool/v2/internal/secretservice"
)

const (
	wireRoot                = dbus.ObjectPath("/org/freedesktop/secrets")
	wireServiceName         = "org.freedesktop.secrets"
	wireCollectionInterface = "org.freedesktop.Secret.Collection"
	wireItemInterface       = "org.freedesktop.Secret.Item"
	wireSession             = dbus.ObjectPath("/org/freedesktop/secrets/session/test")
	wirePrompt              = dbus.ObjectPath("/org/freedesktop/secrets/prompt/test")
)

type wireSecret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

// Synthetic fixtures run on private buses; call counts enforce the no-GUI policy.
type syntheticService struct {
	mu          sync.Mutex
	conn        *dbus.Conn
	props       *prop.Properties
	collections []*syntheticCollection
	defaultPath dbus.ObjectPath
	calls       map[string]int
	nextID      int
	itemPrompt  bool
}

type syntheticCollection struct {
	service *syntheticService
	path    dbus.ObjectPath
	props   *prop.Properties
	items   map[string]*syntheticItem
}

type syntheticItem struct {
	collection *syntheticCollection
	path       dbus.ObjectPath
	props      *prop.Properties
	attributes map[string]string
	label      string
	data       wireSecret
}

type syntheticSession struct{}

func (syntheticSession) Close() *dbus.Error { return nil }

type syntheticPrompt struct{ service *syntheticService }

func (p syntheticPrompt) Dismiss() *dbus.Error {
	p.service.mu.Lock()
	defer p.service.mu.Unlock()
	p.service.calls["Dismiss"]++
	return nil
}
func (p syntheticPrompt) Prompt(_ string) *dbus.Error {
	p.service.mu.Lock()
	defer p.service.mu.Unlock()
	p.service.calls["Prompt"]++
	return nil
}

func startSyntheticService(t *testing.T) *syntheticService {
	t.Helper()
	daemon, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("dbus-daemon is required for private-bus tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	process := exec.CommandContext(ctx, daemon, "--session", "--nofork", "--nopidfile", "--print-address=1")
	var diagnostics bytes.Buffer
	process.Stderr = &diagnostics
	stdout, err := process.StdoutPipe()
	requireWire(t, err)
	requireWire(t, process.Start())
	t.Cleanup(func() { _ = process.Process.Kill(); _ = process.Wait() })
	address, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("start private bus: %v (%s)", err, diagnostics.String())
	}
	address = strings.TrimSpace(address)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", address)
	conn, err := dbus.Connect(address)
	requireWire(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	reply, err := conn.RequestName(wireServiceName, dbus.NameFlagDoNotQueue)
	if err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("own synthetic service: %v, %v", reply, err)
	}
	s := &syntheticService{conn: conn, defaultPath: "/", calls: map[string]int{}}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.props, err = prop.Export(conn, wireRoot, prop.Map{
		"org.freedesktop.Secret.Service": {"Collections": {Value: []dbus.ObjectPath{}}},
	})
	requireWire(t, err)
	for _, entry := range []struct {
		value any
		path  dbus.ObjectPath
		iface string
	}{
		{s, wireRoot, "org.freedesktop.Secret.Service"},
		{syntheticSession{}, wireSession, "org.freedesktop.Secret.Session"},
		{syntheticPrompt{s}, wirePrompt, "org.freedesktop.Secret.Prompt"},
	} {
		requireWire(t, conn.Export(entry.value, entry.path, entry.iface))
	}
	return s
}

func (s *syntheticService) addCollection(label string, locked bool) (*syntheticCollection, error) {
	s.nextID++
	c := &syntheticCollection{service: s, path: dbus.ObjectPath(fmt.Sprintf("%s/collection/c%d", wireRoot, s.nextID)), items: map[string]*syntheticItem{}}
	var err error
	c.props, err = prop.Export(s.conn, c.path, prop.Map{
		wireCollectionInterface: {"Label": {Value: label}, "Locked": {Value: locked}, "Items": {Value: []dbus.ObjectPath{}}},
	})
	if err != nil {
		return nil, err
	}
	if err := s.conn.Export(c, c.path, wireCollectionInterface); err != nil {
		return nil, err
	}
	s.collections = append(s.collections, c)
	paths := make([]dbus.ObjectPath, 0, len(s.collections))
	for _, col := range s.collections {
		paths = append(paths, col.path)
	}
	s.props.SetMust("org.freedesktop.Secret.Service", "Collections", paths)
	return c, nil
}

func (s *syntheticService) ReadAlias(alias string) (dbus.ObjectPath, *dbus.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls["ReadAlias"]++
	if alias != "default" {
		s.calls["unexpected alias"]++
		return "/", dbus.NewError("org.freedesktop.DBus.Error.InvalidArgs", nil)
	}
	return s.defaultPath, nil
}

func (s *syntheticService) OpenSession(algorithm string, input dbus.Variant) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls["OpenSession"]++
	if algorithm != "plain" || input.Value() != "" {
		return dbus.MakeVariant(""), "/", dbus.NewError("org.freedesktop.DBus.Error.NotSupported", nil)
	}
	return dbus.MakeVariant(""), wireSession, nil
}

func (s *syntheticService) CreateCollection(properties map[string]dbus.Variant, _ string) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls["CreateCollection"]++
	c, err := s.addCollection(properties[wireCollectionInterface+".Label"].Value().(string), false)
	if err != nil {
		return "/", "/", dbus.MakeFailedError(err)
	}
	return c.path, "/", nil
}

func (s *syntheticService) Unlock(paths []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls["Unlock"]++
	for _, path := range paths {
		for _, c := range s.collections {
			if c.path == path {
				c.props.SetMust(wireCollectionInterface, "Locked", false)
			}
			for _, item := range c.items {
				if c.path == path || item.path == path {
					item.props.SetMust(wireItemInterface, "Locked", false)
				}
			}
		}
	}
	return paths, "/", nil
}

func (c *syntheticCollection) store(attrs map[string]string, label string, data wireSecret) (*syntheticItem, error) {
	s := c.service
	s.nextID++
	i := &syntheticItem{collection: c, path: dbus.ObjectPath(fmt.Sprintf("%s/item/i%d", wireRoot, s.nextID)), attributes: attrs, label: label, data: data}
	var err error
	i.props, err = prop.Export(s.conn, i.path, prop.Map{wireItemInterface: {"Label": {Value: label}, "Locked": {Value: false}}})
	if err != nil {
		return nil, err
	}
	if err := s.conn.Export(i, i.path, wireItemInterface); err != nil {
		return nil, err
	}
	c.items[attrs["profile"]] = i
	return i, nil
}

func (c *syntheticCollection) SearchItems(attrs map[string]string) ([]dbus.ObjectPath, *dbus.Error) {
	c.service.mu.Lock()
	defer c.service.mu.Unlock()
	c.service.calls["SearchItems"]++
	if len(attrs) != 1 || attrs["profile"] == "" {
		return nil, dbus.MakeFailedError(errors.New("expected exactly one profile attribute"))
	}
	if item := c.items[attrs["profile"]]; item != nil {
		return []dbus.ObjectPath{item.path}, nil
	}
	return []dbus.ObjectPath{}, nil
}

func (c *syntheticCollection) CreateItem(properties map[string]dbus.Variant, data wireSecret, replace bool) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	c.service.mu.Lock()
	defer c.service.mu.Unlock()
	c.service.calls["CreateItem"]++
	if !replace {
		return "/", "/", dbus.MakeFailedError(errors.New("replacement must be enabled"))
	}
	if c.service.itemPrompt {
		return "/", wirePrompt, nil
	}
	i, err := c.store(properties[wireItemInterface+".Attributes"].Value().(map[string]string), properties[wireItemInterface+".Label"].Value().(string), data)
	if err != nil {
		return "/", "/", dbus.MakeFailedError(err)
	}
	return i.path, "/", nil
}

func (i *syntheticItem) GetSecret(session dbus.ObjectPath) (wireSecret, *dbus.Error) {
	i.collection.service.mu.Lock()
	defer i.collection.service.mu.Unlock()
	i.collection.service.calls["GetSecret"]++
	if i.props.GetMust(wireItemInterface, "Locked").(bool) {
		return wireSecret{}, dbus.MakeFailedError(errors.New("item locked"))
	}
	data := i.data
	data.Session = session
	return data, nil
}

func (i *syntheticItem) Delete() (dbus.ObjectPath, *dbus.Error) {
	i.collection.service.mu.Lock()
	defer i.collection.service.mu.Unlock()
	i.collection.service.calls["Delete"]++
	delete(i.collection.items, i.attributes["profile"])
	return "/", nil
}

func seedWireCollection(t *testing.T, s *syntheticService, label string, locked bool) *syntheticCollection {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.addCollection(label, locked)
	requireWire(t, err)
	return c
}

func seedWireItem(t *testing.T, c *syntheticCollection, key, literal string) {
	t.Helper()
	c.service.mu.Lock()
	defer c.service.mu.Unlock()
	_, err := c.store(map[string]string{"profile": key}, key, wireSecret{wireSession, []byte{}, []byte(literal), "application/json"})
	requireWire(t, err)
}

func requireWire(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func assertNoGUI(t *testing.T, s *syntheticService) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, method := range []string{"Unlock", "CreateCollection", "Prompt", "unexpected alias"} {
		if s.calls[method] != 0 {
			t.Errorf("strict mode called %s %d times", method, s.calls[method])
		}
	}
}

func TestWireLegacyItemsAndSerialization(t *testing.T) {
	for _, name := range []string{"named", "profile"} {
		t.Run(name, func(t *testing.T) {
			profile := name == "profile"
			s := startSyntheticService(t)
			login := seedWireCollection(t, s, "Login", false)
			s.mu.Lock()
			s.defaultPath = login.path
			s.mu.Unlock()
			c := seedWireCollection(t, s, "Ipatool-auth.service", false)
			physicalKey := "account"
			literal := `{"Key":"account","Data":"b2xkLW5hbWVk","Label":"legacy label","Description":"preserve me","KeychainNotTrustApplication":true,"KeychainNotSynchronizable":true}`
			if profile {
				c, physicalKey = login, "profiles/red/account"
				literal = `{"Key":"profiles/red/account","Data":"b2xkLXByb2ZpbGU=","Label":"ipatool","Description":"","KeychainNotTrustApplication":false,"KeychainNotSynchronizable":false}`
			}
			seedWireItem(t, c, physicalKey, literal)
			var k interface {
				Get(string) (keyring.Item, error)
				Set(keyring.Item) error
				Remove(string) error
				Close() error
			}
			if profile {
				p := secretservice.NewProfile("profiles/red")
				requireWire(t, p.Preflight())
				k = p
			} else {
				var err error
				k, err = secretservice.OpenNamed("ipatool-auth.service")
				requireWire(t, err)
			}
			t.Cleanup(func() { _ = k.Close() })
			got, err := k.Get("account")
			var legacy keyring.Item
			requireWire(t, json.Unmarshal([]byte(literal), &legacy))
			legacy.Key = "account"
			if err != nil || !reflect.DeepEqual(got, legacy) {
				t.Fatalf("read literal legacy record: %#v, %v; want %#v", got, err, legacy)
			}
			s.mu.Lock()
			writes := s.calls["CreateItem"] + s.calls["CreateCollection"] + s.calls["Delete"]
			s.mu.Unlock()
			if writes != 0 {
				t.Fatal("reading a legacy record caused a write")
			}
			want := keyring.Item{Key: "account", Data: []byte("new synthetic value"), Label: "caller label", Description: "retained description", KeychainNotTrustApplication: true, KeychainNotSynchronizable: true}
			requireWire(t, k.Set(want))
			if profile {
				want = keyring.Item{Key: physicalKey, Data: want.Data, Label: "ipatool"}
			}
			s.mu.Lock()
			stored := c.items[physicalKey]
			s.mu.Unlock()
			if stored == nil {
				t.Fatalf("Set did not store physical key %q", physicalKey)
			}
			var serialized keyring.Item
			err = json.Unmarshal(stored.data.Value, &serialized)
			attrs, label, contentType := stored.attributes, stored.label, stored.data.ContentType
			requireWire(t, err)
			if !reflect.DeepEqual(serialized, want) {
				t.Errorf("serialized item = %#v; want %#v", serialized, want)
			}
			if !reflect.DeepEqual(attrs, map[string]string{"profile": physicalKey}) {
				t.Errorf("physical attributes = %#v", attrs)
			}
			wantLabel := "account"
			if profile {
				wantLabel = "profiles/red/ account"
			}
			if label != wantLabel || contentType != "application/json" || stored.data.Session != wireSession || len(stored.data.Parameters) != 0 {
				t.Errorf("metadata label/content type = %q/%q", label, contentType)
			}
			if profile {
				other := secretservice.NewProfile("profiles/blue")
				t.Cleanup(func() { _ = other.Close() })
				if _, err := other.Get("account"); !errors.Is(err, keyring.ErrKeyNotFound) {
					t.Fatalf("namespace leaked: %v", err)
				}
				requireWire(t, other.Set(keyring.Item{Key: "account", Data: []byte("blue")}))
				got, err = k.Get("account")
				if err != nil || string(got.Data) != "new synthetic value" {
					t.Fatalf("other namespace overwrote red: %v", err)
				}
			}
			requireWire(t, k.Remove("account"))
			if _, err := k.Get("account"); !errors.Is(err, keyring.ErrKeyNotFound) {
				t.Fatalf("Get after Delete = %v", err)
			}
			if profile {
				assertNoGUI(t, s)
			}
		})
	}
}

func TestWireStrictUnavailableNeverOpensGUI(t *testing.T) {
	for _, state := range []string{"missing", "locked"} {
		t.Run(state, func(t *testing.T) {
			s := startSyntheticService(t)
			seedWireCollection(t, s, "ipatool-auth.service", false)
			if state == "locked" {
				c := seedWireCollection(t, s, "Login", true)
				s.mu.Lock()
				s.defaultPath = c.path
				s.mu.Unlock()
			}
			p := secretservice.NewProfile("profiles/red")
			t.Cleanup(func() { _ = p.Close() })
			if err := p.Preflight(); err == nil {
				t.Fatal("Preflight accepted unavailable default")
			}
			if _, err := p.Get("account"); err == nil {
				t.Fatal("Get accepted unavailable default")
			}
			if err := p.Set(keyring.Item{Key: "account", Data: []byte("synthetic")}); err == nil {
				t.Fatal("Set accepted unavailable default")
			}
			if err := p.Remove("account"); err == nil {
				t.Fatal("Remove accepted unavailable default")
			}
			assertNoGUI(t, s)
			s.mu.Lock()
			defer s.mu.Unlock()
			for _, method := range []string{"OpenSession", "CreateItem", "SearchItems", "Delete"} {
				if s.calls[method] != 0 {
					t.Errorf("unavailable default called %s", method)
				}
			}
		})
	}
}

func TestWireStrictDismissesUnexpectedPrompt(t *testing.T) {
	s := startSyntheticService(t)
	c := seedWireCollection(t, s, "Login", false)
	s.mu.Lock()
	s.defaultPath = c.path
	s.itemPrompt = true
	s.mu.Unlock()
	p := secretservice.NewProfile("profiles/red")
	t.Cleanup(func() { _ = p.Close() })
	if err := p.Set(keyring.Item{Key: "account", Data: []byte("synthetic")}); err == nil {
		t.Fatal("Set accepted a prompt")
	}
	assertNoGUI(t, s)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.calls["Dismiss"] != 1 {
		t.Errorf("Dismiss calls = %d; want 1", s.calls["Dismiss"])
	}
}

func TestWireNamedUnlocksAndCreates(t *testing.T) {
	for _, state := range []string{"missing", "locked-collection", "locked-item"} {
		t.Run(state, func(t *testing.T) {
			s := startSyntheticService(t)
			if state != "missing" {
				c := seedWireCollection(t, s, "Ipatool-auth.service", state == "locked-collection")
				seedWireItem(t, c, "account", `{"Key":"account","Data":"b2xk","Label":"old"}`)
				if state == "locked-item" {
					c.items["account"].props.SetMust(wireItemInterface, "Locked", true)
				}
			}
			k, err := secretservice.OpenNamed("ipatool-auth.service")
			requireWire(t, err)
			t.Cleanup(func() { _ = k.Close() })
			if state != "missing" {
				got, err := k.Get("account")
				if err != nil || string(got.Data) != "old" {
					t.Fatalf("read locked legacy item: %v", err)
				}
			}
			requireWire(t, k.Set(keyring.Item{Key: "account", Data: []byte("new")}))
			s.mu.Lock()
			defer s.mu.Unlock()
			if state == "missing" && s.calls["CreateCollection"] != 1 {
				t.Errorf("CreateCollection calls = %d", s.calls["CreateCollection"])
			}
			if state != "missing" && (s.calls["Unlock"] == 0 || s.calls["CreateCollection"] != 0) {
				t.Errorf("named unlock/create calls = %#v", s.calls)
			}
			if s.calls["ReadAlias"] != 0 {
				t.Error("named mode read the default alias")
			}
		})
	}
}
