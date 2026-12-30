//go:build linux

package secretservice_test

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/byteness/keyring"
	"github.com/godbus/dbus/v5"
	"github.com/majd/ipatool/v2/internal/secretservice"
)

const promptInterface = "org.freedesktop.Secret.Prompt"

type completingPrompt struct {
	collection        *syntheticCollection
	mode              string
	properties        map[string]dbus.Variant
	data              wireSecret
	attacker          *dbus.Conn
	window            string
	emittedInsideCall bool
}

type promptingCollection struct {
	*syntheticCollection
	prompt *completingPrompt
}

func (c promptingCollection) CreateItem(properties map[string]dbus.Variant, data wireSecret, replace bool) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	s := c.service
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls["CreateItem"]++
	if !replace {
		return "/", "/", dbus.MakeFailedError(errors.New("replacement must be enabled"))
	}
	c.prompt.properties, c.prompt.data = properties, data
	return "/", wirePrompt, nil
}

func (p *completingPrompt) Prompt(window string) *dbus.Error {
	s := p.collection.service
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls["Prompt"]++
	p.window = window
	var err error
	switch p.mode {
	case "complete":
		item, storeErr := p.collection.store(p.properties[wireItemInterface+".Attributes"].Value().(map[string]string), p.properties[wireItemInterface+".Label"].Value().(string), p.data)
		if storeErr != nil {
			return dbus.MakeFailedError(storeErr)
		}
		err = s.conn.Emit(wirePrompt, promptInterface+".Completed", false, dbus.MakeVariant(item.path))
	case "dismissed":
		err = s.conn.Emit(wirePrompt, promptInterface+".Completed", true, dbus.MakeVariant(dbus.ObjectPath("/")))
	case "timeout":
		return nil
	case "spoofed":
		err = p.attacker.Emit(wirePrompt, promptInterface+".Completed", false, dbus.MakeVariant(dbus.ObjectPath("/synthetic/spoofed_item")))
	case "malformed":
		err = s.conn.Emit(wirePrompt, promptInterface+".Completed", false)
	case "prompt-error":
		return dbus.MakeFailedError(errors.New("synthetic prompt failure"))
	default:
		return dbus.MakeFailedError(errors.New("unknown synthetic prompt mode"))
	}
	if err != nil {
		return dbus.MakeFailedError(err)
	}
	// Emit completes before the method reply is sent, exercising subscription order.
	p.emittedInsideCall = true
	return nil
}

func (p *completingPrompt) Dismiss() *dbus.Error {
	s := p.collection.service
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls["Dismiss"]++
	return nil
}

type countedPromptSession struct{ service *syntheticService }

func (session countedPromptSession) Close() *dbus.Error {
	session.service.mu.Lock()
	defer session.service.mu.Unlock()
	session.service.calls["CloseSession"]++
	return nil
}

// Monitor only match-rule calls on the private bus, so cleanup is checked on
// the wire without relying on optional daemon debugging interfaces.
func monitorPromptRules(t *testing.T) <-chan *dbus.Message {
	t.Helper()
	conn, err := dbus.Connect(os.Getenv("DBUS_SESSION_BUS_ADDRESS"))
	requireWire(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	rules := []string{
		"type='method_call',interface='org.freedesktop.DBus',member='AddMatch'",
		"type='method_call',interface='org.freedesktop.DBus',member='RemoveMatch'",
	}
	requireWire(t, conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.Monitoring.BecomeMonitor", 0, rules, uint32(0)).Err)
	messages := make(chan *dbus.Message, 32)
	conn.Eavesdrop(messages)
	return messages
}

func assertPromptRulesRemoved(t *testing.T, messages <-chan *dbus.Message) {
	t.Helper()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	var members, rules []string
	for len(members) < 2 {
		select {
		case message := <-messages:
			if message == nil {
				t.Fatal("private bus monitor closed")
			}
			member, _ := message.Headers[dbus.FieldMember].Value().(string)
			if message.Type != dbus.TypeMethodCall || (member != "AddMatch" && member != "RemoveMatch") {
				continue
			}
			if len(message.Body) != 1 {
				t.Fatalf("invalid %s body: %#v", member, message.Body)
			}
			rule, ok := message.Body[0].(string)
			if !ok {
				t.Fatalf("invalid %s rule: %#v", member, message.Body[0])
			}
			members, rules = append(members, member), append(rules, rule)
		case <-timer.C:
			t.Fatalf("prompt subscription cleanup incomplete: members=%v, rules=%v", members, rules)
		}
	}
	if !reflect.DeepEqual(members, []string{"AddMatch", "RemoveMatch"}) || rules[0] != rules[1] {
		t.Fatalf("unbalanced prompt match rules: %v, %v", members, rules)
	}
	for _, part := range []string{"sender='", "path='" + string(wirePrompt) + "'", "interface='" + promptInterface + "'", "member='Completed'"} {
		if !strings.Contains(rules[0], part) {
			t.Errorf("prompt rule missing %q: %s", part, rules[0])
		}
	}
}

func TestWireNamedPromptCompletionAndCleanup(t *testing.T) {
	for _, test := range []struct {
		mode         string
		errorText    string
		dismissCalls int
	}{
		{"complete", "", 0},
		{"dismissed", "cancelled", 0},
		{"timeout", "deadline exceeded", 1},
		{"spoofed", "deadline exceeded", 1},
		{"malformed", "invalid prompt completion", 1},
		{"prompt-error", "show keyring prompt", 1},
	} {
		t.Run(test.mode, func(t *testing.T) {
			s := startSyntheticService(t)
			c := seedWireCollection(t, s, "ipatool-auth.service", false)
			p := &completingPrompt{collection: c, mode: test.mode}
			if test.mode == "spoofed" {
				var err error
				p.attacker, err = dbus.Connect(os.Getenv("DBUS_SESSION_BUS_ADDRESS"))
				requireWire(t, err)
				t.Cleanup(func() { _ = p.attacker.Close() })
			}
			s.mu.Lock()
			err := errors.Join(
				s.conn.Export(p, wirePrompt, promptInterface),
				s.conn.Export(promptingCollection{c, p}, c.path, wireCollectionInterface),
				s.conn.Export(countedPromptSession{s}, wireSession, "org.freedesktop.Secret.Session"),
			)
			s.mu.Unlock()
			requireWire(t, err)
			messages := monitorPromptRules(t)
			k, err := secretservice.OpenNamed("ipatool-auth.service")
			requireWire(t, err)
			t.Cleanup(func() { _ = k.Close() })
			secretservice.SetTimeoutForTest(k, 2*time.Second)
			if test.mode == "timeout" || test.mode == "spoofed" {
				secretservice.SetTimeoutForTest(k, 500*time.Millisecond)
			}
			want := keyring.Item{Key: "account", Data: []byte("synthetic prompt payload"), Label: "synthetic label"}
			err = k.Set(want)
			if test.errorText == "" {
				requireWire(t, err)
			} else if err == nil || !strings.Contains(err.Error(), test.errorText) {
				t.Fatalf("Set error = %v; want %q", err, test.errorText)
			}
			if (test.mode == "timeout" || test.mode == "spoofed") && !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("timeout error lost deadline cause: %v", err)
			}
			assertPromptRulesRemoved(t, messages)
			s.mu.Lock()
			promptCalls, dismissCalls := s.calls["Prompt"], s.calls["Dismiss"]
			opened, closed := s.calls["OpenSession"], s.calls["CloseSession"]
			window, emitted, itemCount := p.window, p.emittedInsideCall, len(c.items)
			s.mu.Unlock()
			if promptCalls != 1 || dismissCalls != test.dismissCalls {
				t.Errorf("Prompt/Dismiss calls = %d/%d; want 1/%d", promptCalls, dismissCalls, test.dismissCalls)
			}
			if opened != 2 || closed != opened {
				t.Errorf("sessions opened/closed = %d/%d; want 2/2", opened, closed)
			}
			if window != "" {
				t.Errorf("unexpected prompt window ID %q", window)
			}
			if test.mode == "complete" && !emitted {
				t.Error("completion was not emitted before Prompt returned")
			}
			if test.errorText != "" {
				if itemCount != 0 {
					t.Fatal("failed prompt stored an item")
				}
				s.mu.Lock()
				p.mode = "complete"
				s.mu.Unlock()
				secretservice.SetTimeoutForTest(k, 2*time.Second)
				requireWire(t, k.Set(want))
				assertPromptRulesRemoved(t, messages)
			}
			got, err := k.Get("account")
			requireWire(t, err)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("prompt-completed item = %#v; want %#v", got, want)
			}
		})
	}
}
