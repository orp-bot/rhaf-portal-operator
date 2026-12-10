// Copyright 2026 The RHAF Portal Operator Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	testCollection = "/api/rhaf/v1/forwards"
	testAddress    = "http://upstream.example.test/mcp"
	testForward    = `{"name":"tools","address":"http://upstream.example.test/mcp","namespaceBase":"demo",
		"conventionalNamespace":"demo-all","progressiveNamespace":"demo-progressive","registrationId":"id-1",
		"labels":{},"credentialBindings":{},"state":"active","available":null,"message":null}`
	testReservation = `{"name":"cleanup","address":"","namespaceBase":"reserved",
		"conventionalNamespace":"reserved-all","progressiveNamespace":"reserved-progressive","registrationId":"id-2",
		"labels":{},"credentialBindings":{},"state":"failedRegistrationCleanup","available":null,"message":null}`
)

func TestReadCommands(t *testing.T) {
	for _, tc := range []struct {
		command, path, data string
		want                []string
	}{
		{
			command: "list", path: testCollection, data: "[" + testForward + "," + testReservation + "]",
			want: []string{"NAME", "STATE", "cleanup", "failedRegistrationCleanup", "tools", "active"},
		},
		{
			command: "list", path: testCollection, data: "[]",
			want: []string{"No forwards."},
		},
		{
			command: "get", path: testCollection + "/tools", data: testForward,
			want: []string{"tools", "active", testAddress, "demo"},
		},
	} {
		t.Run(tc.command, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != tc.path {
					t.Errorf("request = %s %s, want GET %s", r.Method, r.URL.Path, tc.path)
				}
				_, _ = fmt.Fprintf(w, `{"data":%s,"error":null}`, tc.data)
			}))
			defer server.Close()

			args := []string{tc.command, "--core-url", server.URL}
			if tc.command == "get" {
				args = append(args, "tools")
			}
			var stdout, stderr bytes.Buffer
			if code := run(t.Context(), args, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
				t.Fatalf("exit = %d, stderr = %q", code, stderr.String())
			}
			output := stdout.String()
			for _, want := range tc.want {
				_, rest, found := strings.Cut(output, want)
				if !found {
					t.Fatalf("stdout = %q, want %q in sequence %q", stdout.String(), want, tc.want)
				}
				output = rest
			}
		})
	}
}

func TestGetArgumentOrder(t *testing.T) {
	for _, tc := range []struct {
		name, forwardName string
		args              []string
	}{
		{"flag before command", "tools", []string{"--core-url", "CORE_URL", "get", "tools"}},
		{"flag before name", "tools", []string{"get", "--core-url", "CORE_URL", "tools"}},
		{"terminator before flag-like name", "--tools", []string{"get", "--core-url", "CORE_URL", "--", "--tools"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != testCollection+"/"+tc.forwardName {
					t.Errorf("request = %s %s, want GET %s/%s", r.Method, r.URL.Path, testCollection, tc.forwardName)
				}
				_, _ = fmt.Fprintf(w, `{"data":%s,"error":null}`, strings.Replace(testForward, "tools", tc.forwardName, 1))
			}))
			defer server.Close()

			for i, arg := range tc.args {
				if arg == "CORE_URL" {
					tc.args[i] = server.URL
				}
			}
			var stdout, stderr bytes.Buffer
			if code := run(t.Context(), tc.args, &stdout, &stderr); code != 0 || stderr.Len() != 0 ||
				!strings.Contains(stdout.String(), fmt.Sprintf("Name: %q", tc.forwardName)) {
				t.Errorf("exit = %d, stdout = %q, stderr = %q", code, stdout.String(), stderr.String())
			}
		})
	}
}

func TestHTTPSCertificateVerification(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != testCollection {
			t.Errorf("request = %s %s, want GET %s", r.Method, r.URL.Path, testCollection)
		}
		_, _ = io.WriteString(w, `{"data":[],"error":null}`)
	}))
	defer server.Close()

	var stdout, stderr bytes.Buffer
	args := []string{"list", "--core-url", server.URL}
	if code := run(t.Context(), args, &stdout, &stderr); code != 1 || stdout.Len() != 0 ||
		!strings.Contains(stderr.String(), "certificate") {
		t.Fatalf("default HTTPS exit = %d, stdout = %q, stderr = %q", code, stdout.String(), stderr.String())
	}

	stderr.Reset()
	if code := run(t.Context(), append(args, "--insecure"), &stdout, &stderr); code != 0 ||
		stdout.String() != "No forwards.\n" || stderr.Len() != 0 {
		t.Errorf("opt-in HTTPS exit = %d, stdout = %q, stderr = %q", code, stdout.String(), stderr.String())
	}
}

func TestInspectNamespaceReservation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == testCollection:
			_, _ = fmt.Fprintf(w, `{"data":[%s],"error":null}`, testReservation)
		case r.Method == http.MethodGet && r.URL.Path == testCollection+"/cleanup":
			_, _ = fmt.Fprintf(w, `{"data":%s,"error":null}`, testReservation)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer server.Close()

	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"list", "--core-url", server.URL}, &stdout, &stderr); code != 0 ||
		stderr.Len() != 0 || !strings.Contains(stdout.String(), "cleanup") ||
		!strings.Contains(stdout.String(), "failedRegistrationCleanup") {
		t.Fatalf("list exit = %d, stdout = %q, stderr = %q", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	if code := run(t.Context(), []string{"get", "cleanup", "--core-url", server.URL}, &stdout, &stderr); code != 0 ||
		stderr.Len() != 0 || !strings.Contains(stdout.String(), `Name: "cleanup"`) ||
		!strings.Contains(stdout.String(), "State: failedRegistrationCleanup") ||
		!strings.Contains(stdout.String(), `Namespace base: "reserved"`) {
		t.Errorf("get exit = %d, stdout = %q, stderr = %q", code, stdout.String(), stderr.String())
	}
}

func TestWriteCommands(t *testing.T) {
	const configuredForward = `{"name":"tools","address":"http://upstream.example.test/mcp","namespaceBase":"demo",
		"registrationId":"id-1","labels":{"team":"testing","rhaf.internal/team":"other"},
		"credentialBindings":{"discovery":"discovery-ref","invocation":"invocation-ref"},"state":"active"}`
	for _, tc := range []struct {
		command, method, path, namespaceBase string
		status                               int
	}{
		{"create", http.MethodPost, testCollection, "list", http.StatusCreated},
		{"replace", http.MethodPut, testCollection + "/tools", "demo", http.StatusOK},
	} {
		t.Run(tc.command, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.command == "replace" && r.Method == http.MethodGet && r.URL.Path == tc.path {
					_, _ = fmt.Fprintf(w, `{"data":%s,"error":null}`,
						strings.Replace(configuredForward, testAddress, "http://previous.example.test/mcp", 1))

					return
				}
				if r.Method != tc.method || r.URL.Path != tc.path || r.Header.Get("Content-Type") != "application/json" {
					t.Errorf("request = %s %s (%s), want %s %s (application/json)", r.Method, r.URL.Path, r.Header.Get("Content-Type"), tc.method, tc.path)
				}
				want := map[string]any{"name": "tools", "address": testAddress, "namespaceBase": tc.namespaceBase}
				response := strings.Replace(testForward, `"namespaceBase":"demo"`, `"namespaceBase":"`+tc.namespaceBase+`"`, 1)
				if tc.command == "replace" {
					want["labels"] = map[string]any{"team": "testing", "rhaf.internal/team": "other"}
					want["credentialBindings"] = map[string]any{"discovery": "discovery-ref", "invocation": "invocation-ref"}
					response = configuredForward
				}
				var body map[string]any
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !reflect.DeepEqual(body, want) {
					t.Errorf("request body = %v, want %v, decode error = %v", body, want, err)
				}
				w.WriteHeader(tc.status)
				_, _ = fmt.Fprintf(w, `{"data":%s,"error":null}`, response)
			}))
			defer server.Close()

			args := []string{"--namespace-base", tc.namespaceBase, tc.command, "--address=" + testAddress, "tools", "--core-url", server.URL}
			var stdout, stderr bytes.Buffer
			code := run(t.Context(), args, &stdout, &stderr)
			if code != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), "tools") || !strings.Contains(stdout.String(), "active") {
				t.Errorf("exit = %d, stdout = %q, stderr = %q", code, stdout.String(), stderr.String())
			}
		})
	}
}

func TestReplaceFailures(t *testing.T) {
	const missing = `{"data":null,"error":"not found"}`
	for _, tc := range []struct {
		name             string
		putStatus        int
		collectionStatus int
		exit             int
		hint             string
	}{
		{"absent before write", 0, http.StatusOK, 3, "is absent"},
		{"absent after write", http.StatusNotFound, http.StatusOK, 3, "is absent"},
		{"missing collection route", http.StatusNotFound, http.StatusNotFound, 1, "HTTP 404"},
		{"discovery failed", http.StatusBadGateway, 0, 1, "Check that Core can reach the MCP endpoint in --address and complete discovery."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var puts, collectionReads atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && r.URL.Path == testCollection+"/tools":
					if tc.putStatus != 0 && puts.Load() == 0 {
						_, _ = fmt.Fprintf(w, `{"data":%s,"error":null}`, testForward)

						return
					}
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, missing)
				case r.Method == http.MethodPut && r.URL.Path == testCollection+"/tools" && tc.putStatus != 0:
					puts.Add(1)
					w.WriteHeader(tc.putStatus)
					if tc.putStatus == http.StatusNotFound {
						_, _ = io.WriteString(w, missing)
					} else {
						_, _ = io.WriteString(w, `{"data":null,"error":"replacement discovery failed"}`)
					}
				case r.Method == http.MethodGet && r.URL.Path == testCollection && tc.collectionStatus != 0:
					collectionReads.Add(1)
					w.WriteHeader(tc.collectionStatus)
					if tc.collectionStatus == http.StatusOK {
						_, _ = io.WriteString(w, `{"data":[],"error":null}`)
					} else {
						_, _ = io.WriteString(w, missing)
					}
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusInternalServerError)
				}
			}))
			defer server.Close()

			args := []string{"replace", "tools", "--core-url", server.URL, "--address", testAddress, "--namespace-base", "demo"}
			var stdout, stderr bytes.Buffer
			code := run(t.Context(), args, &stdout, &stderr)
			if code != tc.exit || stdout.Len() != 0 || !strings.Contains(stderr.String(), tc.hint) {
				t.Errorf("exit = %d, stdout = %q, stderr = %q, want exit %d and hint %q", code, stdout.String(), stderr.String(), tc.exit, tc.hint)
			}
			if got := puts.Load(); got > 1 || (got == 1) != (tc.putStatus != 0) {
				t.Errorf("PUT requests = %d, want one only if preflight found a forward", got)
			}
			if got := collectionReads.Load(); got > 1 || (got == 1) != (tc.collectionStatus != 0) {
				t.Errorf("collection GET requests = %d, want one only for a 404 verification", got)
			}
		})
	}
}

func TestGetDistinguishesConfirmedAbsence(t *testing.T) {
	for _, tc := range []struct {
		name, collectionBody string
		collectionStatus     int
		exit                 int
	}{
		{"absent", `{"data":[],"error":null}`, http.StatusOK, 3},
		{"fallback route", `{"data":null,"error":"not found"}`, http.StatusNotFound, 1},
		{"reservation still present", `{"data":[{"name":"tools","state":"registering"}],"error":null}`, http.StatusOK, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case testCollection + "/tools":
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, `{"data":null,"error":"not found"}`)
				case testCollection:
					w.WriteHeader(tc.collectionStatus)
					_, _ = io.WriteString(w, tc.collectionBody)
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					w.WriteHeader(http.StatusInternalServerError)
				}
			}))
			defer server.Close()

			var stdout, stderr bytes.Buffer
			code := run(t.Context(), []string{"get", "tools", "--core-url", server.URL}, &stdout, &stderr)
			if code != tc.exit || stdout.Len() != 0 || stderr.Len() == 0 {
				t.Errorf("exit = %d, want %d, stdout = %q, stderr = %q", code, tc.exit, stdout.String(), stderr.String())
			}
		})
	}
}

func TestListRejectsInvalidCollection(t *testing.T) {
	for _, body := range []string{
		`{"data":null,"error":null}`,
		`{"data":[]}`,
		`{"data":[],"error":"failed"}`,
		`{"data":[{"name":"tools"}],"error":null}`,
	} {
		t.Run(body, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, body)
			}))
			defer server.Close()

			var stdout, stderr bytes.Buffer
			code := run(t.Context(), []string{"list", "--core-url", server.URL}, &stdout, &stderr)
			if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "collection") {
				t.Errorf("exit = %d, stdout = %q, stderr = %q", code, stdout.String(), stderr.String())
			}
		})
	}
}

func TestHelpAndUsageErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		exit int
		want string
	}{
		{"help", []string{"--help"}, 0, "rhaf-portal-cli create"},
		{"missing Core URL", []string{"list"}, 2, "--core-url"},
		{"insecure with HTTP", []string{"list", "--core-url", "http://127.0.0.1:8080", "--insecure"}, 2, "--insecure"},
		{"missing name", []string{"get", "--core-url", "http://127.0.0.1:8080"}, 2, "name"},
		{"missing name after leading flag", []string{"--core-url", "http://127.0.0.1:8080", "get"}, 2, "name"},
		{"missing write input", []string{"create", "tools", "--core-url", "http://127.0.0.1:8080", "--address", testAddress}, 2, "--namespace-base"},
		{"unexpected write input", []string{"list", "--core-url", "http://127.0.0.1:8080", "--address", testAddress}, 2, "address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(t.Context(), tc.args, &stdout, &stderr)
			output := stderr.String()
			other := stdout.String()
			if tc.exit == 0 {
				output, other = other, output
			}
			if code != tc.exit || !strings.Contains(output, tc.want) || other != "" {
				t.Errorf("exit = %d, want %d, stdout = %q, stderr = %q, want %q", code, tc.exit, stdout.String(), stderr.String(), tc.want)
			}
		})
	}
}

type failingOutput struct{}

func (failingOutput) Write([]byte) (int, error) {
	return 0, errors.New("test stdout write failure")
}

func TestHelpReportsOutputFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"implicit help", nil},
		{"global help", []string{"--help"}},
		{"subcommand help", []string{"list", "--help"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stderr bytes.Buffer
			code := run(t.Context(), tc.args, failingOutput{}, &stderr)
			if code != 1 || !strings.Contains(stderr.String(), "help") ||
				!strings.Contains(stderr.String(), "test stdout write failure") {
				t.Errorf("exit = %d, stderr = %q", code, stderr.String())
			}
		})
	}
}
