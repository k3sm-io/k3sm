/*
Copyright The k3sm Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package executor

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGhReportedUnauthorized(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want bool
	}{
		{"gh api error status", "non-200 OK status code: 401 Unauthorized body: \"{\\\"message\\\": \\\"Requires authentication\\\"}\"", true},
		{"gh http error", "HTTP 401: Bad credentials (https://api.github.com/repos/kwok-ci/k8s/releases/tags/x)", true},
		{"not found", "release not found", false},
		{"forbidden", "HTTP 403: API rate limit exceeded", false},
		{"empty", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ghReportedUnauthorized([]byte(c.out)); got != c.want {
				t.Fatalf("ghReportedUnauthorized(%q) = %v, want %v", c.out, got, c.want)
			}
		})
	}
}

// releaseOrigin is the fake origin the tests download from; no socket is opened.
const releaseOrigin = "https://releases.test"

// roundTripFunc adapts a function to http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// releaseClient serves assets under /<repo>/releases/download/<tag>/ from memory
// and fails the test if any request carries a credential.
func releaseClient(t *testing.T, repo, tag string, assets map[string]string) *http.Client {
	t.Helper()
	prefix := "/" + repo + "/releases/download/" + tag + "/"
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if h := r.Header.Get("Authorization"); h != "" {
			t.Errorf("request for %s carried an Authorization header", r.URL.Path)
		}
		rec := httptest.NewRecorder()
		body, ok := assets[strings.TrimPrefix(r.URL.Path, prefix)]
		if r.URL.Scheme+"://"+r.URL.Host != releaseOrigin || !strings.HasPrefix(r.URL.Path, prefix) || !ok {
			http.NotFound(rec, r)
		} else {
			_, _ = rec.WriteString(body)
		}
		return rec.Result(), nil
	})}
}

func TestAnonymousReleaseDownload(t *testing.T) {
	const repo, tag = "kwok-ci/k8s", "v1.37.3-kwok.0-darwin-arm64"
	assets := map[string]string{"kube-apiserver": "apiserver bytes", "kubectl": "kubectl bytes"}

	t.Run("fetches every named asset and replaces a present file", func(t *testing.T) {
		client := releaseClient(t, repo, tag, assets)
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte("stale"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := anonymousReleaseDownload(context.Background(), client, releaseOrigin, repo, tag, dir, []string{"kube-apiserver", "kubectl"}); err != nil {
			t.Fatalf("anonymousReleaseDownload: %v", err)
		}
		for name, want := range assets {
			got, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil || string(got) != want {
				t.Fatalf("%s = %q, %v; want %q", name, got, err, want)
			}
		}
		assertOnlyFiles(t, dir, "kube-apiserver", "kubectl")
	})

	t.Run("a missing asset fails and leaves no partial file", func(t *testing.T) {
		client := releaseClient(t, repo, tag, assets)
		dir := t.TempDir()
		err := anonymousReleaseDownload(context.Background(), client, releaseOrigin, repo, tag, dir, []string{"kube-apiserver", "kube-scheduler"})
		if err == nil || !strings.Contains(err.Error(), "kube-scheduler") || !strings.Contains(err.Error(), "404") {
			t.Fatalf("err = %v, want a 404 naming kube-scheduler", err)
		}
		assertOnlyFiles(t, dir, "kube-apiserver")
	})

	t.Run("a path-like asset name is refused before any request", func(t *testing.T) {
		client := releaseClient(t, repo, tag, assets)
		for _, name := range []string{"", "../kubectl", "sub/kubectl", ".hidden"} {
			if err := anonymousReleaseDownload(context.Background(), client, releaseOrigin, repo, tag, t.TempDir(), []string{name}); err == nil {
				t.Errorf("asset name %q was accepted", name)
			}
		}
	})
}

// TestGhReleaseDownloadKeepsOtherFailures: a gh failure that is not a 401 is
// returned as it was, with gh's output, and starts no anonymous download.
func TestGhReleaseDownloadKeepsOtherFailures(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\necho 'release not found'\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	out, err := ghReleaseDownload(context.Background(), "v0.0.0", t.TempDir())
	if err == nil || strings.Contains(err.Error(), "anonymous") {
		t.Fatalf("err = %v, want gh's own failure", err)
	}
	if !strings.Contains(string(out), "release not found") {
		t.Fatalf("out = %q, want gh's diagnostic", out)
	}
}

// TestGhReleaseDownloadUnpinnedNoFallback: gh's 401 for a kube version with no
// pinned digests returns gh's error unchanged and starts no anonymous download,
// since nothing would vouch for bytes fetched outside gh.
func TestGhReleaseDownloadUnpinnedNoFallback(t *testing.T) {
	const unpinned = "v0.0.0"
	if _, pinned := PinnedPayloadDigests(unpinned); pinned {
		t.Fatalf("%s is pinned; the test needs an unpinned version", unpinned)
	}
	bin := t.TempDir()
	script := "#!/bin/sh\necho 'non-200 OK status code: 401 Unauthorized body: \"Bad credentials\"'\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	dir := t.TempDir()
	out, err := ghReleaseDownload(context.Background(), unpinned, dir)
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || strings.Contains(err.Error(), "anonymous") {
		t.Fatalf("err = %v, want gh's own exit error unchanged", err)
	}
	if !strings.Contains(string(out), "401 Unauthorized") {
		t.Fatalf("out = %q, want gh's 401 diagnostic", out)
	}
	assertOnlyFiles(t, dir)
}

// TestCheckReleaseRedirect: the anonymous client follows an https redirect to an
// allowlisted asset host and refuses one to any other host or scheme.
func TestCheckReleaseRedirect(t *testing.T) {
	const repo, tag = "kwok-ci/k8s", "v1.37.3-kwok.0-darwin-arm64"
	redirectingClient := func(t *testing.T, location string) *http.Client {
		return &http.Client{
			CheckRedirect: checkReleaseRedirect,
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				if r.URL.Host == "github.com" {
					http.Redirect(rec, r, location, http.StatusFound)
					return rec.Result(), nil
				}
				if r.URL.Host != "release-assets.githubusercontent.com" {
					t.Errorf("request reached host %q", r.URL.Host)
				}
				_, _ = rec.WriteString("asset bytes")
				return rec.Result(), nil
			}),
		}
	}

	t.Run("an allowlisted https asset host is followed", func(t *testing.T) {
		dir := t.TempDir()
		client := redirectingClient(t, "https://release-assets.githubusercontent.com/asset/1")
		if err := anonymousReleaseDownload(context.Background(), client, releaseDownloadBase, repo, tag, dir, []string{"kubectl"}); err != nil {
			t.Fatalf("anonymousReleaseDownload: %v", err)
		}
		assertOnlyFiles(t, dir, "kubectl")
	})

	for _, loc := range []string{
		"https://evil.example/asset/1",
		"https://release-assets.githubusercontent.com.evil.example/asset/1",
		"http://release-assets.githubusercontent.com/asset/1",
	} {
		t.Run("refuses "+loc, func(t *testing.T) {
			dir := t.TempDir()
			client := redirectingClient(t, loc)
			err := anonymousReleaseDownload(context.Background(), client, releaseDownloadBase, repo, tag, dir, []string{"kubectl"})
			if err == nil || !strings.Contains(err.Error(), "refuse") {
				t.Fatalf("err = %v, want the redirect refused", err)
			}
			assertOnlyFiles(t, dir)
		})
	}
}

// TestAnonymousReleaseClientIgnoresProxy: the environment's proxy settings never
// route the anonymous fetch.
func TestAnonymousReleaseClientIgnoresProxy(t *testing.T) {
	tr, ok := anonymousReleaseClient().Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("transport = %#v, want an *http.Transport with Proxy nil", anonymousReleaseClient().Transport)
	}
}

func assertOnlyFiles(t *testing.T, dir string, want ...string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range ents {
		got = append(got, e.Name())
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("%s holds %v, want %v", dir, got, want)
	}
}
