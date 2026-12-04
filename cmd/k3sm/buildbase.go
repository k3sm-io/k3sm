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
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	ggcrv1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// baseManifestTypes are the only manifest media types a FROM base may arrive as:
// the OCI and Docker v2 image manifests and their indexes. Every schema-1 type is
// left out on purpose. go-containerregistry trusts the Docker-Content-Digest
// header for a signed schema-1 manifest instead of hashing the body, so a forger
// that answers on the registry's address could claim a pinned digest for a
// manifest it wrote, and the blobs would then be checked against the forgery.
var baseManifestTypes = []types.MediaType{
	types.OCIManifestSchema1,
	types.OCIImageIndex,
	types.DockerManifestSchema2,
	types.DockerManifestList,
}

// baseManifestLimit caps a base manifest body. The distribution registry refuses
// manifests over 4 MiB; twice that leaves room for a large index and still bounds
// what a hostile listener can make the builder read into memory.
const baseManifestLimit = 8 << 20

// errBaseManifest marks a FROM base manifest the builder refused.
var errBaseManifest = errors.New("refused base manifest")

func baseManifestTypeAllowed(mt types.MediaType) bool {
	for _, ok := range baseManifestTypes {
		if mt == ok {
			return true
		}
	}
	return false
}

// verifyBaseManifest checks a fetched manifest for a FROM base: its media type
// must be one of baseManifestTypes, and when the reference pins a digest the
// sha256 of the body itself must equal it. ref is the reference the caller asked
// for, so a registry cannot move the pin by naming a different digest.
func verifyBaseManifest(ref name.Reference, mediaType types.MediaType, body []byte) error {
	if !baseManifestTypeAllowed(mediaType) {
		return fmt.Errorf("%w %s: media type %q is not an OCI or Docker v2 manifest or index", errBaseManifest, ref, mediaType)
	}
	d, ok := ref.(name.Digest)
	if !ok {
		return nil
	}
	return verifyManifestDigest(d.DigestStr(), body)
}

// verifyManifestDigest requires want to be a sha256 digest and sha256(body) to
// equal it. Any other algorithm is refused rather than skipped.
func verifyManifestDigest(want string, body []byte) error {
	hexWant, ok := strings.CutPrefix(want, "sha256:")
	if !ok {
		return fmt.Errorf("%w: digest %q is not sha256", errBaseManifest, want)
	}
	sum := sha256.Sum256(body)
	if got := hex.EncodeToString(sum[:]); got != hexWant {
		return fmt.Errorf("%w: body hashes to sha256:%s, not the pinned %s", errBaseManifest, got, want)
	}
	return nil
}

// manifestGuard wraps the transport a FROM base fetch uses. On every manifest
// request (GET or HEAD under /v2/<repo>/manifests/<reference>) it replaces the
// Accept header with baseManifestTypes, refuses a response whose Content-Type is
// outside that set, and for a GET by digest hashes the body against the digest
// in the path before the library sees it. It covers the child manifest an index
// resolves to, which the library fetches by digest through the same transport.
type manifestGuard struct {
	next http.RoundTripper
}

func (g manifestGuard) RoundTrip(req *http.Request) (*http.Response, error) {
	reference, isManifest := manifestReference(req.URL.Path)
	if !isManifest {
		return g.next.RoundTrip(req)
	}
	accept := make([]string, len(baseManifestTypes))
	for i, mt := range baseManifestTypes {
		accept[i] = string(mt)
	}
	req = req.Clone(req.Context())
	req.Header.Set("Accept", strings.Join(accept, ","))

	resp, err := g.next.RoundTrip(req)
	if err != nil || resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp, err
	}
	fail := func(err error) (*http.Response, error) {
		_ = resp.Body.Close() // the response is refused; a close error changes nothing
		return nil, err
	}
	mt, _, perr := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if perr != nil || !baseManifestTypeAllowed(types.MediaType(mt)) {
		return fail(fmt.Errorf("%w %s: media type %q is not an OCI or Docker v2 manifest or index", errBaseManifest, req.URL.Path, resp.Header.Get("Content-Type")))
	}
	if req.Method != http.MethodGet || !strings.Contains(reference, ":") {
		return resp, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, baseManifestLimit+1))
	if err != nil {
		return fail(fmt.Errorf("read base manifest %s: %w", req.URL.Path, err))
	}
	if len(body) > baseManifestLimit {
		return fail(fmt.Errorf("%w %s: manifest is over %d bytes", errBaseManifest, req.URL.Path, baseManifestLimit))
	}
	if err := verifyManifestDigest(reference, body); err != nil {
		return fail(fmt.Errorf("%s: %w", req.URL.Path, err))
	}
	_ = resp.Body.Close() // fully read above; the copy below replaces it
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	return resp, nil
}

// manifestReference returns the <reference> of a /v2/<repo>/manifests/<reference>
// path, and whether the path is one.
func manifestReference(path string) (string, bool) {
	if !strings.HasPrefix(path, "/v2/") {
		return "", false
	}
	i := strings.LastIndex(path, "/manifests/")
	if i < 0 {
		return "", false
	}
	ref := path[i+len("/manifests/"):]
	if ref == "" || strings.Contains(ref, "/") {
		return "", false
	}
	return ref, true
}

// fetchBase fetches the image a FROM base names for platform. It reads the top
// manifest through manifestGuard, checks it again itself with
// verifyBaseManifest, and only then builds the image from those bytes.
func fetchBase(r name.Reference, platform ggcrv1.Platform, opts ...remote.Option) (ggcrv1.Image, error) {
	opts = append(opts,
		remote.WithTransport(manifestGuard{next: remote.DefaultTransport}),
		remote.WithPlatform(platform),
	)
	desc, err := remote.Get(r, opts...)
	if err != nil {
		return nil, err
	}
	if err := verifyBaseManifest(r, desc.MediaType, desc.Manifest); err != nil {
		return nil, err
	}
	return desc.Image()
}
