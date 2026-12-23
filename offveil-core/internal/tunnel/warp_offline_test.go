package tunnel

import (
	"context"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const testWARPConfig = `{"config":{"client_id":"AQID","interface":{"addresses":{"v4":"172.16.0.2","v6":"2001:db8::2"}},"peers":[{"public_key":"test-peer","endpoint":{"host":"warp.test:2408","v4":"192.0.2.1:0"}}]}}`

func warpAPI(status int, body string) *http.Client {
	return &http.Client{Transport: warpTestTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet {
			return nil, errors.New("unexpected " + r.Method)
		}
		if status == 0 {
			return nil, errors.New("connection reset")
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}
}

func TestWARPUsesTheSavedProfileWhenTheAPIIsUnavailable(t *testing.T) {
	for name, client := range map[string]*http.Client{
		"unreachable":  warpAPI(0, ""),
		"forbidden":    warpAPI(http.StatusForbidden, ""),
		"rate limited": warpAPI(http.StatusTooManyRequests, ""),
		"server error": warpAPI(http.StatusBadGateway, ""),
		"block page":   warpAPI(http.StatusOK, "<html>"),
		"empty config": warpAPI(http.StatusOK, "{}"),
	} {
		t.Run(name, func(t *testing.T) {
			dir := savedTestAccount(t)
			_, want, err := loadOrRegisterWARP(context.Background(), dir, warpAPI(http.StatusOK, testWARPConfig))
			if err != nil {
				t.Fatal(err)
			}
			acc, got, err := loadOrRegisterWARP(context.Background(), dir, client)
			if err != nil {
				t.Fatalf("saved account is useless without the API: %v", err)
			}
			if acc.DeviceID != "test-device" || !reflect.DeepEqual(got, want) {
				t.Fatal("saved profile differs from the last good one")
			}
			// A bad answer must not replace the saved profile.
			if _, again, err := loadOrRegisterWARP(context.Background(), dir, warpAPI(0, "")); err != nil || !reflect.DeepEqual(again, want) {
				t.Fatalf("saved profile was lost: %v", err)
			}
		})
	}
}

func TestWARPSilentAPILeavesTimeForTheTunnel(t *testing.T) {
	dir := savedTestAccount(t)
	if _, _, err := loadOrRegisterWARP(context.Background(), dir, warpAPI(http.StatusOK, testWARPConfig)); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		silent := &http.Client{Transport: warpTestTransport(func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			return nil, r.Context().Err()
		})}
		began := time.Now()
		if _, _, err := loadOrRegisterWARP(context.Background(), dir, silent); err != nil {
			t.Fatal(err)
		}
		if waited := time.Since(began); waited > 5*time.Second {
			t.Fatalf("waited %s for a silent API", waited)
		}
		// A stopped session must not go on with the saved profile.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, _, err := loadOrRegisterWARP(ctx, dir, silent); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled start continued: %v", err)
		}
	})
}

func TestWARPRegistrationSavesItsProfile(t *testing.T) {
	dir := t.TempDir()
	client := &http.Client{Transport: warpTestTransport(func(r *http.Request) (*http.Response, error) {
		body := `{}`
		if r.Method == http.MethodPost {
			body = `{"id":"new-device","token":"test-token",` + testWARPConfig[1:]
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}
	_, want, err := loadOrRegisterWARP(context.Background(), dir, client)
	if err != nil {
		t.Fatal(err)
	}
	acc, got, err := loadOrRegisterWARP(context.Background(), dir, warpAPI(0, ""))
	if err != nil {
		t.Fatal(err)
	}
	if acc.DeviceID != "new-device" || !reflect.DeepEqual(got, want) {
		t.Fatal("first start did not save its profile")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(left) != 0 {
		t.Fatalf("temporary secrets left behind: %v", left)
	}
}
