package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"sync"

	"github.com/byteness/go-libsecret"
	"github.com/byteness/keyring"
	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/prop"
	"github.com/majd/ipatool/v2/pkg/keychain"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

const (
	secretCollectionLabelProp = "org.freedesktop.Secret.Collection.Label"
	secretCollectionPathPref  = "/org/freedesktop/secrets/collection/"
)

type fakeSecretDaemon struct {
	mu          sync.Mutex
	conn        *dbus.Conn
	props       *prop.Properties
	collections []dbus.ObjectPath
	byPath      map[dbus.ObjectPath]*fakeSecretCollection
	nextID      int
}

type fakeSecretSession struct{}

func (fakeSecretSession) Close() *dbus.Error { return nil }

type fakeSecretCollection struct {
	daemon *fakeSecretDaemon
	path   dbus.ObjectPath
	props  *prop.Properties
	label  string
	locked bool
	items  map[string]*fakeSecretItem
}

type fakeSecretItem struct {
	daemon *fakeSecretDaemon
	col    *fakeSecretCollection
	path   dbus.ObjectPath
	props  *prop.Properties
	key    string
	locked bool
	secret libsecret.Secret
}

func startFakeSecretDaemon() (string, *fakeSecretDaemon) {
	daemonBin, err := exec.LookPath("dbus-daemon")
	if err != nil {
		Skip("dbus-daemon is not available in PATH")
	}

	cmd := exec.Command(daemonBin, "--session", "--print-address=1")

	stdout, err := cmd.StdoutPipe()
	Expect(err).NotTo(HaveOccurred())
	Expect(cmd.Start()).To(Succeed())

	DeferCleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	addr, err := bufio.NewReader(stdout).ReadString('\n')
	Expect(err).NotTo(HaveOccurred())

	addr = strings.TrimSpace(addr)

	srvConn, err := dbus.Connect(addr)
	Expect(err).NotTo(HaveOccurred())
	DeferCleanup(func() { _ = srvConn.Close() })

	reply, err := srvConn.RequestName(libsecret.DBusServiceName, dbus.NameFlagDoNotQueue)
	Expect(err).NotTo(HaveOccurred())
	Expect(reply).To(Equal(dbus.RequestNameReplyPrimaryOwner))

	daemon := &fakeSecretDaemon{
		conn:   srvConn,
		byPath: map[dbus.ObjectPath]*fakeSecretCollection{},
	}

	serviceProps, err := prop.Export(srvConn, dbus.ObjectPath(libsecret.DBusPath), prop.Map{
		"org.freedesktop.Secret.Service": {
			"Collections": {Value: []dbus.ObjectPath{}},
		},
	})
	Expect(err).NotTo(HaveOccurred())

	daemon.props = serviceProps
	Expect(srvConn.Export(daemon, dbus.ObjectPath(libsecret.DBusPath), "org.freedesktop.Secret.Service")).To(Succeed())

	return addr, daemon
}

func (d *fakeSecretDaemon) OpenSession(_ string, _ dbus.Variant) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.nextID++

	path := dbus.ObjectPath(fmt.Sprintf("%s/session/s%d", libsecret.DBusPath, d.nextID))
	_ = d.conn.Export(fakeSecretSession{}, path, "org.freedesktop.Secret.Session")

	return dbus.MakeVariant(""), path, nil
}

func (d *fakeSecretDaemon) CreateCollection(properties map[string]dbus.Variant, _ string) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	label, ok := properties[secretCollectionLabelProp].Value().(string)
	if !ok {
		return "/", "/", dbus.MakeFailedError(errors.New("invalid collection label"))
	}

	sanitized := strings.NewReplacer("-", "_", ".", "_").Replace(label)
	colPath := dbus.ObjectPath(secretCollectionPathPref + sanitized)
	col := &fakeSecretCollection{
		daemon: d,
		path:   colPath,
		label:  label,
		items:  map[string]*fakeSecretItem{},
	}

	colProps, _ := prop.Export(d.conn, colPath, prop.Map{
		"org.freedesktop.Secret.Collection": {
			"Label":  {Value: label},
			"Locked": {Value: false},
			"Items":  {Value: []dbus.ObjectPath{}},
		},
	})
	col.props = colProps
	_ = d.conn.Export(col, colPath, "org.freedesktop.Secret.Collection")

	d.collections = append(d.collections, colPath)
	d.byPath[colPath] = col
	d.props.SetMust("org.freedesktop.Secret.Service", "Collections", slices.Clone(d.collections))

	return colPath, dbus.ObjectPath("/"), nil
}

func (d *fakeSecretDaemon) Unlock(objects []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	for _, obj := range objects {
		if col, ok := d.byPath[obj]; ok {
			col.locked = false
			col.props.SetMust("org.freedesktop.Secret.Collection", "Locked", false)

			for _, item := range col.items {
				item.locked = false
				item.props.SetMust("org.freedesktop.Secret.Item", "Locked", false)
			}
		}
	}

	return objects, dbus.ObjectPath("/"), nil
}

func (d *fakeSecretDaemon) collectionPaths() []dbus.ObjectPath {
	d.mu.Lock()
	defer d.mu.Unlock()

	return slices.Clone(d.collections)
}

func (d *fakeSecretDaemon) simulateReboot(path dbus.ObjectPath, locked bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	col := d.byPath[path]
	Expect(col).NotTo(BeNil())

	col.label = "Ipatool-auth.service"
	col.locked = locked
	col.props.SetMust("org.freedesktop.Secret.Collection", "Label", col.label)
	col.props.SetMust("org.freedesktop.Secret.Collection", "Locked", locked)

	for _, item := range col.items {
		item.locked = locked
		item.props.SetMust("org.freedesktop.Secret.Item", "Locked", locked)
	}
}

func (c *fakeSecretCollection) SearchItems(attributes map[string]string) ([]dbus.ObjectPath, *dbus.Error) {
	c.daemon.mu.Lock()
	defer c.daemon.mu.Unlock()

	if c.locked {
		return []dbus.ObjectPath{}, nil
	}

	if item, ok := c.items[attributes["profile"]]; ok {
		return []dbus.ObjectPath{item.path}, nil
	}

	return []dbus.ObjectPath{}, nil
}

func (c *fakeSecretCollection) CreateItem(properties map[string]dbus.Variant, secret libsecret.Secret, _ bool) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	c.daemon.mu.Lock()
	defer c.daemon.mu.Unlock()

	attrs, ok := properties["org.freedesktop.Secret.Item.Attributes"].Value().(map[string]string)
	if !ok {
		return "/", "/", dbus.MakeFailedError(errors.New("missing item attributes"))
	}

	key := attrs["profile"]

	c.daemon.nextID++

	itemPath := dbus.ObjectPath(fmt.Sprintf("%s/item%d", c.path, c.daemon.nextID))
	item := &fakeSecretItem{
		daemon: c.daemon,
		col:    c,
		path:   itemPath,
		key:    key,
		secret: secret,
	}

	itemProps, _ := prop.Export(c.daemon.conn, itemPath, prop.Map{
		"org.freedesktop.Secret.Item": {
			"Label":  {Value: key},
			"Locked": {Value: false},
		},
	})
	item.props = itemProps
	_ = c.daemon.conn.Export(item, itemPath, "org.freedesktop.Secret.Item")
	c.items[key] = item

	return itemPath, dbus.ObjectPath("/"), nil
}

func (i *fakeSecretItem) GetSecret(session dbus.ObjectPath) (libsecret.Secret, *dbus.Error) {
	i.daemon.mu.Lock()
	defer i.daemon.mu.Unlock()

	if i.locked {
		return libsecret.Secret{}, dbus.MakeFailedError(errors.New("item is locked"))
	}

	secret := i.secret
	secret.Session = session
	return secret, nil
}

func (i *fakeSecretItem) Delete() (dbus.ObjectPath, *dbus.Error) {
	i.daemon.mu.Lock()
	defer i.daemon.mu.Unlock()

	delete(i.col.items, i.key)

	return dbus.ObjectPath("/"), nil
}

var _ = Describe("Linux Secret Service keyring", func() {
	Describe("backend selection and fallback", func() {
		It("falls back to FileBackend when Secret Service is unavailable", func() {
			cfg := keyring.Config{
				AllowedBackends: []keyring.BackendType{
					keyring.KeychainBackend,
					keyring.SecretServiceBackend,
					keyring.FileBackend,
				},
				ServiceName:      KeychainServiceName,
				FileDir:          GinkgoT().TempDir(),
				FilePasswordFunc: keyring.FixedStringPrompt("test-passphrase"),
			}

			ring, err := openKeyringWithSecretService(cfg, func(keyring.Config) (keychain.Keyring, error) {
				return nil, errors.New("no D-Bus session bus")
			})
			Expect(err).NotTo(HaveOccurred())

			Expect(ring.Set(keyring.Item{Key: "account", Data: []byte("file-fallback"), Label: KeychainServiceName})).To(Succeed())

			item, err := ring.Get("account")
			Expect(err).NotTo(HaveOccurred())
			Expect(item.Data).To(Equal([]byte("file-fallback")))
			_, hasPreflight := keychain.New(keychain.Args{Keyring: ring, Label: KeychainServiceName}).(interface{ Preflight() error })
			Expect(hasPreflight).To(BeFalse())
		})

		It("resolves collection names consistently with keyring config", func() {
			Expect(secretServiceCollectionName(keyring.Config{
				ServiceName:             KeychainServiceName,
				LibSecretCollectionName: "custom-collection",
			})).To(Equal("custom-collection"))
			Expect(secretServiceCollectionName(keyring.Config{
				ServiceName: KeychainServiceName,
			})).To(Equal(KeychainServiceName))
			Expect(secretServiceCollectionName(keyring.Config{})).To(Equal("secret-service"))
		})
	})

	Describe("oo7-daemon D-Bus integration", func() {
		It("persists, reads across sessions, survives reboot capitalization and locking, and removes items", func() {
			addr, daemon := startFakeSecretDaemon()
			GinkgoT().Setenv("DBUS_SESSION_BUS_ADDRESS", addr)

			cfg := keyring.Config{
				AllowedBackends: []keyring.BackendType{keyring.SecretServiceBackend},
				ServiceName:     KeychainServiceName,
			}

			collectionPath, _, busErr := daemon.CreateCollection(map[string]dbus.Variant{
				secretCollectionLabelProp: dbus.MakeVariant(KeychainServiceName),
			}, "")
			Expect(busErr).To(BeNil())
			_, _, busErr = daemon.byPath[collectionPath].CreateItem(map[string]dbus.Variant{
				"org.freedesktop.Secret.Item.Attributes": dbus.MakeVariant(map[string]string{"profile": "account"}),
			}, libsecret.Secret{Session: "/", Value: []byte(`{"Key":"account","Data":"c3ludGhldGlj","Label":"ipatool-auth.service"}`), ContentType: "application/json"}, true)
			Expect(busErr).To(BeNil())

			ring1, err := openKeyring(cfg)
			Expect(err).NotTo(HaveOccurred())

			kc1 := keychain.New(keychain.Args{Keyring: ring1, Label: KeychainServiceName})
			_, hasPreflight := kc1.(interface{ Preflight() error })
			Expect(hasPreflight).To(BeFalse())
			previous, err := kc1.Get("account")
			Expect(err).NotTo(HaveOccurred())
			Expect(string(previous)).To(Equal("synthetic"))
			Expect(kc1.Set("account", []byte(`{"email":"fedora@example.com"}`))).To(Succeed())

			colPaths := daemon.collectionPaths()
			Expect(colPaths).To(Equal([]dbus.ObjectPath{
				"/org/freedesktop/secrets/collection/ipatool_auth_service",
			}))

			ring2, err := openKeyring(cfg)
			Expect(err).NotTo(HaveOccurred())

			kc2 := keychain.New(keychain.Args{Keyring: ring2, Label: KeychainServiceName})
			data, err := kc2.Get("account")
			Expect(err).NotTo(HaveOccurred())
			Expect(string(data)).To(Equal(`{"email":"fedora@example.com"}`))

			daemon.simulateReboot(colPaths[0], false)

			ring3, err := openKeyring(cfg)
			Expect(err).NotTo(HaveOccurred())

			kc3 := keychain.New(keychain.Args{Keyring: ring3, Label: KeychainServiceName})
			data, err = kc3.Get("account")
			Expect(err).NotTo(HaveOccurred())
			Expect(string(data)).To(Equal(`{"email":"fedora@example.com"}`))

			daemon.simulateReboot(colPaths[0], true)

			ring4, err := openKeyring(cfg)
			Expect(err).NotTo(HaveOccurred())

			kc4 := keychain.New(keychain.Args{Keyring: ring4, Label: KeychainServiceName})
			data, err = kc4.Get("account")
			Expect(err).NotTo(HaveOccurred())
			Expect(string(data)).To(Equal(`{"email":"fedora@example.com"}`))

			Expect(kc4.Set("account", []byte(`{"email":"updated@example.com"}`))).To(Succeed())
			Expect(daemon.collectionPaths()).To(HaveLen(1))

			data, err = kc4.Get("account")
			Expect(err).NotTo(HaveOccurred())
			Expect(string(data)).To(Equal(`{"email":"updated@example.com"}`))

			Expect(kc4.Remove("account")).To(Succeed())

			_, err = kc4.Get("account")
			Expect(err).To(MatchError(keyring.ErrKeyNotFound))
		})
	})
})
