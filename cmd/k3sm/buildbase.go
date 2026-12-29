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
	"encoding/json"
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

// checkBaseManifestDocument requires mediaType to be one of baseManifestTypes and
// the document to agree with it: schemaVersion 2, and a mediaType field that is
// absent or equal to mediaType. The type a manifest is served under is only the
// registry's claim, so a schema-1 document labelled as a v2 one is refused too.
func checkBaseManifestDocument(mediaType types.MediaType, body []byte) error {
	if !baseManifestTypeAllowed(mediaType) {
		return fmt.Errorf("%w: media type %q is not an OCI or Docker v2 manifest or index", errBaseManifest, mediaType)
	}
	var doc struct {
		SchemaVersion int64           `json:"schemaVersion"`
		MediaType     types.MediaType `json:"mediaType"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("%w: parse %s: %w", errBaseManifest, mediaType, err)
	}
	if doc.SchemaVersion != 2 {
		return fmt.Errorf("%w: schemaVersion %d is not supported, only 2 is", errBaseManifest, doc.SchemaVersion)
	}
	if doc.MediaType != "" && doc.MediaType != mediaType {
		return fmt.Errorf("%w: served as %q but the document says it is %q", errBaseManifest, mediaType, doc.MediaType)
	}
	return nil
}

// verifyBaseManifest checks a fetched manifest for a FROM base: when the
// reference pins a digest the sha256 of the body itself must equal it, and the
// document must pass checkBaseManifestDocument. ref is the reference the caller
// asked for, so a registry cannot move the pin by naming a different digest.
func verifyBaseManifest(ref name.Reference, mediaType types.MediaType, body []byte) error {
	if d, ok := ref.(name.Digest); ok {
		if err := verifyManifestDigest(d.DigestStr(), body); err != nil {
			return err
		}
	}
	return checkBaseManifestDocument(mediaType, body)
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
// Accept header with baseManifestTypes and refuses a response whose Content-Type
// is outside that set. For a GET it also caps the body at baseManifestLimit,
// hashes it against the digest in the path when there is one, and checks the
// document, all before the library sees it. It covers the child manifest an index
// resolves to, which the library fetches by digest through the same transport.
//
// The HTTP client follows redirects above this transport, so a redirected request
// arrives here with a path the registry chose. The guard judges it by the request
// the library first made (firstRequest): a redirect cannot shed the checks or
// swap the digest they compare with.
type manifestGuard struct {
	next http.RoundTripper
}

func (g manifestGuard) RoundTrip(req *http.Request) (*http.Response, error) {
	first, err := firstRequest(req)
	if err != nil {
		return nil, err
	}
	reference, isManifest := manifestReference(first.URL.Path)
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
		return fail(fmt.Errorf("%w %s: media type %q is not an OCI or Docker v2 manifest or index", errBaseManifest, first.URL.Path, resp.Header.Get("Content-Type")))
	}
	// The library compares the raw header, so drop any parameter from it.
	resp.Header.Set("Content-Type", mt)
	if req.Method != http.MethodGet {
		return resp, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, baseManifestLimit+1))
	if err != nil {
		return fail(fmt.Errorf("read base manifest %s: %w", first.URL.Path, err))
	}
	if len(body) > baseManifestLimit {
		return fail(fmt.Errorf("%w %s: manifest is over %d bytes", errBaseManifest, first.URL.Path, baseManifestLimit))
	}
	if strings.Contains(reference, ":") { // a tag cannot hold a colon, a digest must
		if err := verifyManifestDigest(reference, body); err != nil {
			return fail(fmt.Errorf("%s: %w", first.URL.Path, err))
		}
	}
	if err := checkBaseManifestDocument(types.MediaType(mt), body); err != nil {
		return fail(fmt.Errorf("%s: %w", first.URL.Path, err))
	}
	_ = resp.Body.Close() // fully read above; the copy below replaces it
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	return resp, nil
}

// firstRequest returns the request a chain of redirects started from, or req when
// it is not a redirect. net/http sets Response only on a request a redirect made.
// A chain that cannot be followed back is refused.
func firstRequest(req *http.Request) (*http.Request, error) {
	for req.Response != nil {
		if req.Response.Request == nil {
			return nil, fmt.Errorf("%w: a redirect to %s does not name the request it answers", errBaseManifest, req.URL.Redacted())
		}
		req = req.Response.Request
	}
	return req, nil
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
// verifyBaseManifest, and only then builds the image from those bytes. The image
// an index resolves to is checked once more under the media type the index gives
// it, which is the one the library goes by, and because an index can embed the
// child manifest, which then never passes the guard.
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
	img, err := desc.Image()
	if err != nil {
		return nil, err
	}
	mt, err := img.MediaType()
	if err != nil {
		return nil, err
	}
	raw, err := img.RawManifest()
	if err != nil {
		return nil, err
	}
	if err := checkBaseManifestDocument(mt, raw); err != nil {
		return nil, fmt.Errorf("image for %s in %s: %w", platform, r, err)
	}
	return img, nil
}
