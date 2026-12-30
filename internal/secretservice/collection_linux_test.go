package secretservice

import (
	"errors"
	"testing"

	"github.com/godbus/dbus/v5"
)

func TestNamedCollectionMatchPrecedence(t *testing.T) {
	const name = "ipatool-auth.service"
	gnome := dbus.ObjectPath(collectionPathPrefix + "ipatool_2dauth_2eservice")
	fold := dbus.ObjectPath(collectionPathPrefix + "ipatool_auth_service")
	exact := dbus.ObjectPath(collectionPathPrefix + "exact")
	labels := map[dbus.ObjectPath]string{gnome: "Renamed", fold: "Ipatool-auth.service", exact: name}
	for _, test := range []struct {
		paths []dbus.ObjectPath
		want  int
	}{
		{[]dbus.ObjectPath{gnome, fold, exact}, 2},
		{[]dbus.ObjectPath{gnome, fold}, 1},
		{[]dbus.ObjectPath{gnome}, 0},
	} {
		index, found := matchCollection(name, test.paths, func(path dbus.ObjectPath) (string, error) { return labels[path], nil })
		if !found || index != test.want {
			t.Fatalf("match %v: got %d,%v, want %d,true", test.paths, index, found, test.want)
		}
	}
	if index, found := matchCollection(name, []dbus.ObjectPath{gnome}, func(dbus.ObjectPath) (string, error) {
		return "", errors.New("synthetic unavailable label")
	}); !found || index != 0 {
		t.Fatal("existing GNOME path fallback was lost")
	}
	if _, found := matchCollection(name, []dbus.ObjectPath{collectionPathPrefix + "login"}, func(dbus.ObjectPath) (string, error) {
		return "Login", nil
	}); found {
		t.Fatal("unrelated default collection matched a named collection")
	}
}
