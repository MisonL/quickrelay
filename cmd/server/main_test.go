package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRootRejectsRawDownloadTraversal(t *testing.T) {
	var consoleHit bool
	webConsole := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		consoleHit = true
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(newRootHandler(http.NotFoundHandler(), webConsole))
	defer srv.Close()

	client := srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	for _, path := range []string{"/dl/../secret.txt", "/dl/%2e%2e/secret.txt", "/dl/./x", "/dl/a//b"} {
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s first hop = %d, want 404", path, resp.StatusCode)
		}
	}
	if consoleHit {
		t.Fatal("a traversal request reached the console handler")
	}
}

func TestRootRoutesValidPaths(t *testing.T) {
	consoleHit := false
	wsHit := false
	webConsole := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		consoleHit = true
		w.WriteHeader(http.StatusOK)
	})
	wsHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wsHit = true
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(newRootHandler(wsHandler, webConsole))
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/dl/ok.bin")
	if err != nil {
		t.Fatalf("valid download: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !consoleHit {
		t.Fatalf("valid download status = %d, console hit = %v", resp.StatusCode, consoleHit)
	}
	resp, err = srv.Client().Get(srv.URL + "/ws/host")
	if err != nil {
		t.Fatalf("ws route: %v", err)
	}
	resp.Body.Close()
	if !wsHit {
		t.Fatal("ws route did not reach the websocket handler")
	}
}
