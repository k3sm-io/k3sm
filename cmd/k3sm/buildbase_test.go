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

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	ggcrv1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"k3sm.io/k3sm/pkg/oci"
)

var testBasePlatform = ggcrv1.Platform{OS: oci.PlatformOS, Architecture: oci.PlatformArch}

// forgedManifest is one canned manifest response.
type forgedManifest struct {
	contentType string
	body        []byte
	header      map[string]string
	status      int // 0 means 200
}

// forgedRegistry answers /v2/ and a fixed set of manifest paths, and records every
// Accept header a manifest request carried. It is the forger the ticket names: a
// plain-HTTP listener on the registry's address that writes whatever it likes.
type forgedRegistry struct {
	manifests map[string]forgedManifest // keyed by URL path

	mu      sync.Mutex
	accepts []string
}

func (f *forgedRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v2/" {
		w.WriteHeader(http.StatusOK)
		return
	}
	m, ok := f.manifests[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	f.mu.Lock()
	f.accepts = append(f.accepts, r.Header.Get("Accept"))
	f.mu.Unlock()
	w.Header().Set("Content-Type", m.contentType)
	for k, v := range m.header {
		w.Header().Set(k, v)
	}
	if m.status != 0 {
		w.WriteHeader(m.status)
	}
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(m.body)
}

func sha256Digest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func startForged(t *testing.T, f *forgedRegistry) string {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func mustRef(t *testing.T, s string) name.Reference {
	t.Helper()
	r, err := name.ParseReference(s, name.Insecure)
	if err != nil {
		t.Fatalf("parse %s: %v", s, err)
	}
	return r
}

// TestFetchBaseRefusesForgedManifests is the gate for B1923: a FROM base fetch
// asks only for OCI and Docker v2 manifest and index types, refuses every
// schema-1 manifest even when its Docker-Content-Digest header claims the pin,
// and hashes a digest-pinned body (the top manifest and an index's child)
// against the digest before it builds an image from it.
func TestFetchBaseRefusesForgedManifests(t *testing.T) {
	forged := []byte(`{"schemaVersion":1,"name":"team/base","tag":"v1","fsLayers":[],"history":[]}`)
	pin := sha256Digest([]byte("the manifest the operator pinned"))

	t.Run("schema-1-signed-claiming-the-pin", func(t *testing.T) {
		f := &forgedRegistry{manifests: map[string]forgedManifest{
			"/v2/team/base/manifests/" + pin: {
				contentType: string(types.DockerManifestSchema1Signed),
				body:        forged,
				header:      map[string]string{"Docker-Content-Digest": pin},
			},
		}}
		host := startForged(t, f)
		_, err := fetchBase(mustRef(t, host+"/team/base@"+pin), testBasePlatform)
		if !errors.Is(err, errBaseManifest) {
			t.Fatalf("got %v, want errBaseManifest", err)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.accepts) == 0 {
			t.Fatal("no manifest request reached the registry")
		}
		for _, a := range f.accepts {
			if strings.Contains(a, "distribution.manifest.v1") {
				t.Errorf("Accept %q asks for a schema-1 manifest", a)
			}
			for _, mt := range baseManifestTypes {
				if !strings.Contains(a, string(mt)) {
					t.Errorf("Accept %q lacks %s", a, mt)
				}
			}
		}
	})

	t.Run("schema-1-unsigned-by-tag", func(t *testing.T) {
		f := &forgedRegistry{manifests: map[string]forgedManifest{
			"/v2/team/base/manifests/v1": {contentType: string(types.DockerManifestSchema1), body: forged},
		}}
		host := startForged(t, f)
		_, err := fetchBase(mustRef(t, host+"/team/base:v1"), testBasePlatform)
		if !errors.Is(err, errBaseManifest) {
			t.Fatalf("got %v, want errBaseManifest", err)
		}
	})

	t.Run("oci-body-that-does-not-hash-to-the-pin", func(t *testing.T) {
		img, err := random.Image(64, 1)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := img.RawManifest()
		if err != nil {
			t.Fatal(err)
		}
		f := &forgedRegistry{manifests: map[string]forgedManifest{
			"/v2/team/base/manifests/" + pin: {
				contentType: string(types.DockerManifestSchema2),
				body:        raw,
				header:      map[string]string{"Docker-Content-Digest": pin},
			},
		}}
		host := startForged(t, f)
		_, err = fetchBase(mustRef(t, host+"/team/base@"+pin), testBasePlatform)
		if !errors.Is(err, errBaseManifest) {
			t.Fatalf("got %v, want errBaseManifest", err)
		}
	})

	t.Run("index-child-that-does-not-hash-to-its-digest", func(t *testing.T) {
		img, err := random.Image(64, 1)
		if err != nil {
			t.Fatal(err)
		}
		idx := mutate.AppendManifests(empty.Index, mutate.IndexAddendum{
			Add:        img,
			Descriptor: ggcrv1.Descriptor{Platform: &testBasePlatform},
		})
		idxRaw, err := idx.RawManifest()
		if err != nil {
			t.Fatal(err)
		}
		idxMT, err := idx.MediaType()
		if err != nil {
			t.Fatal(err)
		}
		childDigest, err := img.Digest()
		if err != nil {
			t.Fatal(err)
		}
		other, err := random.Image(64, 1)
		if err != nil {
			t.Fatal(err)
		}
		otherRaw, err := other.RawManifest()
		if err != nil {
			t.Fatal(err)
		}
		idxDigest := sha256Digest(idxRaw)
		f := &forgedRegistry{manifests: map[string]forgedManifest{
			"/v2/team/base/manifests/" + idxDigest: {contentType: string(idxMT), body: idxRaw},
			"/v2/team/base/manifests/" + childDigest.String(): {
				contentType: string(types.DockerManifestSchema2),
				body:        otherRaw,
				header:      map[string]string{"Docker-Content-Digest": childDigest.String()},
			},
		}}
		host := startForged(t, f)
		_, err = fetchBase(mustRef(t, host+"/team/base@"+idxDigest), testBasePlatform)
		if !errors.Is(err, errBaseManifest) {
			t.Fatalf("got %v, want errBaseManifest", err)
		}
	})

	t.Run("a-real-image-by-digest-still-resolves", func(t *testing.T) {
		srv := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
		t.Cleanup(srv.Close)
		host := strings.TrimPrefix(srv.URL, "http://")
		img, err := random.Image(64, 2)
		if err != nil {
			t.Fatal(err)
		}
		tag := mustRef(t, host+"/team/base:v1")
		if err := remote.Write(tag, img); err != nil {
			t.Fatalf("seed registry: %v", err)
		}
		want, err := img.Digest()
		if err != nil {
			t.Fatal(err)
		}
		for _, ref := range []string{host + "/team/base@" + want.String(), host + "/team/base:v1"} {
			got, err := fetchBase(mustRef(t, ref), testBasePlatform)
			if err != nil {
				t.Fatalf("fetch %s: %v", ref, err)
			}
			d, err := got.Digest()
			if err != nil {
				t.Fatal(err)
			}
			if d != want {
				t.Errorf("fetch %s: digest %s, want %s", ref, d, want)
			}
			if _, err := got.Layers(); err != nil {
				t.Errorf("fetch %s: layers: %v", ref, err)
			}
		}
	})
}

func TestVerifyBaseManifest(t *testing.T) {
	body := []byte(`{"schemaVersion":2}`)
	good := sha256Digest(body)
	cases := []struct {
		name string
		ref  string
		mt   types.MediaType
		ok   bool
	}{
		{"oci-manifest-by-digest", "r.example/team/base@" + good, types.OCIManifestSchema1, true},
		{"docker-list-by-tag", "r.example/team/base:v1", types.DockerManifestList, true},
		{"schema-1-by-tag", "r.example/team/base:v1", types.DockerManifestSchema1, false},
		{"schema-1-signed-by-digest", "r.example/team/base@" + good, types.DockerManifestSchema1Signed, false},
		{"empty-media-type", "r.example/team/base:v1", "", false},
		{"digest-mismatch", "r.example/team/base@" + sha256Digest([]byte("x")), types.OCIImageIndex, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := verifyBaseManifest(mustRef(t, c.ref), c.mt, body)
			if c.ok && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !c.ok && !errors.Is(err, errBaseManifest) {
				t.Fatalf("got %v, want errBaseManifest", err)
			}
		})
	}
}

func TestManifestReference(t *testing.T) {
	cases := []struct {
		path, ref string
		ok        bool
	}{
		{"/v2/team/base/manifests/v1", "v1", true},
		{"/v2/team/base/manifests/sha256:abc", "sha256:abc", true},
		{"/v2/manifests/x/manifests/v1", "v1", true},
		{"/v2/team/manifests/blobs/sha256:abc", "", false},
		{"/v2/team/base/blobs/sha256:abc", "", false},
		{"/v2/", "", false},
		{"/token/manifests/v1", "", false},
	}
	for _, c := range cases {
		ref, ok := manifestReference(c.path)
		if ref != c.ref || ok != c.ok {
			t.Errorf("manifestReference(%q) = %q, %v; want %q, %v", c.path, ref, ok, c.ref, c.ok)
		}
	}
}

// resolveRemoteBase resolves ref the way `k3sm build` does, with no credential
// from the machine the test runs on.
func resolveRemoteBase(t *testing.T, ref string) (ggcrv1.Image, error) {
	t.Helper()
	t.Setenv(registryTokenEnv, "")
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	return remoteBase(t.Context(), "")(ref)
}

// forgedIndex is a registry holding a genuine index, reached by its own digest,
// whose one child for this platform is answered with what child returns, keyed by
// URL path. It returns the registry and the index digest. mutateChild, when set,
// edits the child's descriptor before the index is written.
func forgedIndex(t *testing.T, child func(childPath, digest string) map[string]forgedManifest, mutateChild func(*ggcrv1.Descriptor, []byte)) (*forgedRegistry, string) {
	t.Helper()
	img, err := random.Image(64, 1)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := img.RawManifest()
	if err != nil {
		t.Fatal(err)
	}
	desc := ggcrv1.Descriptor{Platform: &testBasePlatform}
	if mutateChild != nil {
		mutateChild(&desc, raw)
	}
	idx := mutate.AppendManifests(empty.Index, mutate.IndexAddendum{Add: img, Descriptor: desc})
	idxRaw, err := idx.RawManifest()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256Digest(idxRaw)
	manifests := map[string]forgedManifest{
		"/v2/team/base/manifests/" + pin: {contentType: string(types.OCIImageIndex), body: idxRaw},
	}
	for path, m := range child("/v2/team/base/manifests/"+digest.String(), digest.String()) {
		manifests[path] = m
	}
	return &forgedRegistry{manifests: manifests}, pin
}

// TestRemoteBaseRefusesSchema1 drives the resolver `k3sm build` uses against a
// registry that answers with schema-1 manifests, whatever they are labelled.
func TestRemoteBaseRefusesSchema1(t *testing.T) {
	forged := []byte(`{"schemaVersion":1,"name":"team/base","tag":"v1","fsLayers":[],"history":[]}`)
	pin := sha256Digest([]byte("the manifest the operator pinned"))
	signed := func(claim string) forgedManifest {
		return forgedManifest{
			contentType: string(types.DockerManifestSchema1Signed),
			body:        forged,
			header:      map[string]string{"Docker-Content-Digest": claim},
		}
	}

	t.Run("signed-claiming-the-pin", func(t *testing.T) {
		f := &forgedRegistry{manifests: map[string]forgedManifest{"/v2/team/base/manifests/" + pin: signed(pin)}}
		if _, err := resolveRemoteBase(t, startForged(t, f)+"/team/base@"+pin); err == nil {
			t.Error("a signed schema-1 manifest claiming the pin resolved")
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.accepts) == 0 {
			t.Fatal("no manifest request reached the registry")
		}
		for _, a := range f.accepts {
			if strings.Contains(a, "distribution.manifest.v1") {
				t.Errorf("Accept %q asks for a schema-1 manifest", a)
			}
		}
	})

	t.Run("signed-index-child-claiming-its-digest", func(t *testing.T) {
		f, pin := forgedIndex(t, func(path, digest string) map[string]forgedManifest {
			return map[string]forgedManifest{path: signed(digest)}
		}, nil)
		if _, err := resolveRemoteBase(t, startForged(t, f)+"/team/base@"+pin); err == nil {
			t.Error("a signed schema-1 manifest in place of an index's child resolved")
		}
	})

	t.Run("signed-index-child-behind-a-redirect", func(t *testing.T) {
		f, pin := forgedIndex(t, func(path, digest string) map[string]forgedManifest {
			return map[string]forgedManifest{
				path:         {status: http.StatusTemporaryRedirect, header: map[string]string{"Location": "/elsewhere"}},
				"/elsewhere": signed(digest),
			}
		}, nil)
		if _, err := resolveRemoteBase(t, startForged(t, f)+"/team/base@"+pin); err == nil {
			t.Error("a redirect carried a forged child past the checks")
		}
	})

	for _, version := range []string{"1", "3"} {
		t.Run("labelled-v2-with-schemaVersion-"+version, func(t *testing.T) {
			f := &forgedRegistry{manifests: map[string]forgedManifest{"/v2/team/base/manifests/v1": {
				contentType: string(types.DockerManifestSchema2),
				body:        []byte(`{"schemaVersion":` + version + `}`),
			}}}
			_, err := resolveRemoteBase(t, startForged(t, f)+"/team/base:v1")
			if err == nil || !strings.Contains(err.Error(), "schemaVersion "+version) {
				t.Errorf("got %v, want a refusal naming schemaVersion %s", err, version)
			}
		})
	}
}

// TestRemoteBaseHashesManifest drives the same resolver against bodies that do
// not hash to the digest asked for, and against genuine ones, which resolve.
func TestRemoteBaseHashesManifest(t *testing.T) {
	img, err := random.Image(64, 1)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := img.RawManifest()
	if err != nil {
		t.Fatal(err)
	}
	own := sha256Digest(raw)
	pin := sha256Digest([]byte("the manifest the operator pinned"))
	v2 := string(types.DockerManifestSchema2)

	cases := []struct {
		name      string
		ref       string
		manifests map[string]forgedManifest
		ok        bool
	}{
		{"mismatched-body-with-the-pin-in-the-header", "@" + pin, map[string]forgedManifest{
			"/v2/team/base/manifests/" + pin: {contentType: v2, body: raw, header: map[string]string{"Docker-Content-Digest": pin}},
		}, false},
		{"redirect-to-another-genuine-digest", "@" + pin, map[string]forgedManifest{
			"/v2/team/base/manifests/" + pin: {status: http.StatusTemporaryRedirect, header: map[string]string{"Location": "/v2/team/base/manifests/" + own}},
			"/v2/team/base/manifests/" + own: {contentType: v2, body: raw},
		}, false},
		{"matching-body", "@" + own, map[string]forgedManifest{
			"/v2/team/base/manifests/" + own: {contentType: v2, body: raw},
		}, true},
		{"matching-body-with-a-wrong-header", "@" + own, map[string]forgedManifest{
			"/v2/team/base/manifests/" + own: {contentType: v2, body: raw, header: map[string]string{"Docker-Content-Digest": pin}},
		}, true},
		{"matching-body-behind-a-redirect", "@" + own, map[string]forgedManifest{
			"/v2/team/base/manifests/" + own: {status: http.StatusTemporaryRedirect, header: map[string]string{"Location": "/elsewhere"}},
			"/elsewhere":                     {contentType: v2, body: raw},
		}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := resolveRemoteBase(t, startForged(t, &forgedRegistry{manifests: c.manifests})+"/team/base"+c.ref)
			if !c.ok {
				if err == nil {
					t.Fatal("a body that does not hash to the pin resolved")
				}
				return
			}
			if err != nil {
				t.Fatalf("a genuine manifest was refused: %v", err)
			}
			if d, err := got.Digest(); err != nil || d.String() != own {
				t.Errorf("digest %s, %v; want %s", d, err, own)
			}
		})
	}

	t.Run("index-child-hashed-not-its-header", func(t *testing.T) {
		f, idxPin := forgedIndex(t, func(path, digest string) map[string]forgedManifest {
			return map[string]forgedManifest{path: {
				contentType: string(types.DockerManifestSchema1Signed),
				body:        raw,
				header:      map[string]string{"Docker-Content-Digest": digest},
			}}
		}, nil)
		if _, err := resolveRemoteBase(t, startForged(t, f)+"/team/base@"+idxPin); err == nil {
			t.Error("an index's child was accepted on its header digest")
		}
	})
}

// TestRemoteBaseLimitsManifest: a manifest over the cap is refused by tag as well
// as by digest, and one at the cap is not refused for its size.
func TestRemoteBaseLimitsManifest(t *testing.T) {
	const doc = `{"schemaVersion":2}`
	for _, c := range []struct {
		name string
		size int
		over bool
	}{{"at-the-cap", baseManifestLimit, false}, {"over-the-cap", baseManifestLimit + 1, true}} {
		body := []byte(doc + strings.Repeat(" ", c.size-len(doc)))
		m := forgedManifest{contentType: string(types.OCIManifestSchema1), body: body}
		for _, ref := range []string{":v1", "@" + sha256Digest(body)} {
			t.Run(c.name+ref[:1], func(t *testing.T) {
				f := &forgedRegistry{manifests: map[string]forgedManifest{"/v2/team/base/manifests/" + ref[1:]: m}}
				_, err := resolveRemoteBase(t, startForged(t, f)+"/team/base"+ref)
				if c.over && !(errors.Is(err, errBaseManifest) && strings.Contains(err.Error(), "manifest is over")) {
					t.Errorf("got %v, want a size refusal", err)
				}
				if !c.over && err != nil {
					t.Errorf("a manifest at the cap was refused: %v", err)
				}
			})
		}
	}
}

// TestRemoteBaseRefusesMislabelledManifest: the type a manifest is served under,
// the type an index gives it and the type it gives itself must agree.
func TestRemoteBaseRefusesMislabelledManifest(t *testing.T) {
	t.Run("served-type-against-document", func(t *testing.T) {
		f := &forgedRegistry{manifests: map[string]forgedManifest{"/v2/team/base/manifests/v1": {
			contentType: string(types.OCIManifestSchema1),
			body:        []byte(`{"schemaVersion":2,"mediaType":"` + string(types.OCIImageIndex) + `"}`),
		}}}
		if _, err := resolveRemoteBase(t, startForged(t, f)+"/team/base:v1"); !errors.Is(err, errBaseManifest) {
			t.Errorf("got %v, want errBaseManifest", err)
		}
	})

	t.Run("embedded-child-of-an-unknown-type", func(t *testing.T) {
		f, pin := forgedIndex(t, func(string, string) map[string]forgedManifest { return nil },
			func(d *ggcrv1.Descriptor, raw []byte) {
				d.MediaType = "application/vnd.example.unknown"
				d.Data = raw
			})
		if _, err := resolveRemoteBase(t, startForged(t, f)+"/team/base@"+pin); !errors.Is(err, errBaseManifest) {
			t.Errorf("got %v, want errBaseManifest", err)
		}
	})

	t.Run("content-type-parameter-is-not-a-different-type", func(t *testing.T) {
		f := &forgedRegistry{manifests: map[string]forgedManifest{"/v2/team/base/manifests/v1": {
			contentType: string(types.OCIManifestSchema1) + "; charset=utf-8",
			body:        []byte(`{"schemaVersion":2}`),
		}}}
		if _, err := resolveRemoteBase(t, startForged(t, f)+"/team/base:v1"); err != nil {
			t.Errorf("refused: %v", err)
		}
	})
}
