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
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	ggcrv1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"

	runtimev1 "k3sm.io/apis/runtime/v1"

	"k3sm.io/k3sm/pkg/registrysvc"
)

// registryTokenEnv overrides the docker config chain with a token read from the
// environment. It exists for the non-interactive case — a test Mac or a release
// step that holds a token but has never run `docker login`.
const registryTokenEnv = "K3SM_REGISTRY_TOKEN"

// registryUserEnv names the user the env token is presented with. Registries
// that authenticate a personal access token by its own value (ghcr among them)
// ignore it, so it defaults to defaultRegistryUser.
const registryUserEnv = "K3SM_REGISTRY_USER"

// defaultRegistryUser is the user when registryUserEnv is unset.
const defaultRegistryUser = "token"

// The push failure modes an operator acts on differently. They are sentinels
// rather than message text because "the credential was refused" and "the host
// was unreachable" call for opposite responses, and a caller that has to match
// strings to tell them apart will eventually match the wrong one.
var (
	// errPushNoLayout: the path is not an OCI image layout directory.
	errPushNoLayout = errors.New("no OCI image layout to push")
	// errPushImageCount: the layout does not hold exactly one image. Mirrors the
	// one-image rule the load side already enforces on an imported layout.
	errPushImageCount = errors.New("layout does not hold exactly one image")
	// errPushAuth: the registry answered, and refused the credential.
	errPushAuth = errors.New("registry rejected the credential")
	// errPushNetwork: the registry never answered.
	errPushNetwork = errors.New("cannot reach the registry")
)

// imagePush uploads the single image in an OCI layout directory to a registry
// reference and prints the digest it now has there.
//
// THE CREDENTIAL NEVER COMES FROM ARGV AND IS NEVER STORED. It is read from the
// environment or the docker config chain at the moment of the upload, used for
// that upload, and forgotten: k3sm writes no credential file and adds nothing to
// the operator's docker config. See registryAuth for why argv is excluded.
//
// THE UPLOAD IS NOT A DAEMON CLIENT. It reads a path the invoking user owns and
// talks to a registry as that user, so no daemon has to be running for the
// primary form. The store-ref form is the one exception, and it is contained:
// the daemon is asked only for the BYTES, through the verified SaveImage
// export (saveImageArchive, which the image migration also uses), and everything
// after that is the identical layout upload. A reference this node's store does
// not hold is looked for in the cluster registry, where `k3sm build` records,
// and copied from there (pushFromClusterRegistry).
func imagePush(ctx context.Context, o imageOptions, out io.Writer, dial imagesDialer) error {
	// Read as build --push reads its tag: a reference naming no registry names
	// the cluster registry, not Docker Hub.
	ref, err := pushReference(o.target)
	if err != nil {
		return fmt.Errorf("target reference %q: %w", o.target, err)
	}
	layoutDir := o.layoutDir
	if pushSourceIsStoreRef(o.layoutDir) {
		cc, closer, derr := dial(ctx, o.socket)
		if derr != nil {
			return derr
		}
		if closer != nil {
			defer closer.Close()
		}
		staged, cleanup, serr := stageStoreImage(ctx, runtimev1.NewImagesClient(cc), o)
		if errors.Is(serr, errNotInNodeStore) {
			// Not on disk and not in this node's store: the image `k3sm build`
			// recorded, which image ls and inspect show, is in the cluster
			// registry, so push copies it from there.
			return pushFromClusterRegistry(ctx, o, ref, serr, out)
		}
		if serr != nil {
			return serr
		}
		defer cleanup()
		layoutDir = staged
	}
	img, err := layoutImage(layoutDir)
	if err != nil {
		return err
	}
	// Hashed from the bytes on disk rather than taken from anything the registry
	// echoed back, so the printed pin is a claim about content this process read
	// — a registry that answered with a different digest would not change it.
	digest, err := img.Digest()
	if err != nil {
		return fmt.Errorf("compute digest of the image in %s: %w", layoutDir, err)
	}
	target, shown, dest, err := imagePushTarget(ctx, ref, o.workDir)
	if err != nil {
		return err
	}
	if err := pushImage(ctx, target, img, dest); err != nil {
		return err
	}
	ref = shown
	// The digest is printed so the caller can pin what it just published: a tag
	// is mutable and the next push moves it, while ref@digest names these bytes
	// forever.
	fmt.Fprintf(out, "pushed %s\n  digest: %s\n  pin:    %s@%s\n", ref, digest, ref.Context().Name(), digest)
	return nil
}

// pushImage uploads img to ref: it resolves the credential, performs the upload
// and classifies a failure into the sentinel an operator acts on.
//
// It is the ONE upload path in this binary. `k3sm image push` reaches it with an
// image read from a layout directory or exported from this node's store, and
// `k3sm build --push` with the image it has just built and recorded. Sharing it
// is what makes three things identical across both: the credential chain
// (registryAuth, including this node's own per-boot ingest credential), the
// transport go-containerregistry derives from the reference (plain HTTP for a
// loopback authority, TLS everywhere else), and the failure taxonomy. A second
// remote.Write would fork all three, and a fork is the copy nobody re-reads.
func pushImage(ctx context.Context, ref name.Reference, img ggcrv1.Image, dest pushDest) error {
	opts, err := dest.options(ctx, ref)
	if err != nil {
		return err
	}
	if opts, err = withMountScopes(ctx, ref, img, opts); err != nil {
		return pushError(ref, err)
	}
	if err := remote.Write(ref, img, opts...); err != nil {
		return pushError(ref, err)
	}
	return nil
}

// pushIndex uploads a multi-platform image index to ref: every manifest it
// names, every blob those name, and the index itself.
//
// It is the index arm of pushImage and shares both halves that carry the
// contract — registryAuth for the credential and pushError for the failure
// taxonomy — because "what was uploaded" is the only axis on which a
// multi-platform push differs from a single-platform one.
func pushIndex(ctx context.Context, ref name.Reference, idx ggcrv1.ImageIndex, dest pushDest) error {
	opts, err := dest.options(ctx, ref)
	if err != nil {
		return err
	}
	if opts, err = withMountScopes(ctx, ref, idx, opts); err != nil {
		return pushError(ref, err)
	}
	if err := remote.WriteIndex(ref, idx, opts...); err != nil {
		return pushError(ref, err)
	}
	return nil
}

// imagePushTarget is where `k3sm image push` uploads to ref, the name it
// reports, and how. A reference naming the cluster registry (the flat
// registry-k3sm:6450 name or a loopback spelling) goes through the push gate
// with a builder token and is reported under the flat name a Pod spec uses;
// any other goes where it names with registryAuth's credential.
func imagePushTarget(ctx context.Context, ref name.Reference, workDir string) (target, shown name.Reference, dest pushDest, err error) {
	if !isClusterRegistryHost(ref.Context().RegistryStr(), workDir) {
		return ref, ref, pushDest{workDir: workDir}, nil
	}
	cr, err := resolveClusterRegistry(ctx, workDir)
	if err != nil {
		return nil, nil, pushDest{}, err
	}
	sep := ":"
	if _, ok := ref.(name.Digest); ok {
		sep = "@"
	}
	repo := ref.Context().RepositoryStr() + sep + ref.Identifier()
	if target, err = name.ParseReference(cr.authority + "/" + repo); err != nil {
		return nil, nil, pushDest{}, fmt.Errorf("push %s to the cluster registry at %s: %w", ref, cr.authority, err)
	}
	if shown, err = name.ParseReference(flatRegistryHost + "/" + repo); err != nil {
		return nil, nil, pushDest{}, fmt.Errorf("reference %s/%s: %w", flatRegistryHost, repo, err)
	}
	return target, shown, pushDest{workDir: workDir, cluster: &cr}, nil
}

// layoutImage opens an OCI image layout directory and returns the one image it
// holds.
//
// Exactly one, deliberately: an OCI layout is a multi-image container, and a
// push that silently chose the first of several would publish one image under a
// reference the operator believed named another. `k3sm build --format oci`
// writes one image per directory, so the rule costs the normal path nothing.
func layoutImage(dir string) (ggcrv1.Image, error) {
	info, err := os.Stat(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s does not exist", errPushNoLayout, dir)
		}
		return nil, fmt.Errorf("open layout %s: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w: %s is not a directory (push takes the layout directory `k3sm build --format oci` writes, not a tar)", errPushNoLayout, dir)
	}
	p, err := layout.FromPath(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s has no index.json, so it is not an OCI layout", errPushNoLayout, dir)
		}
		return nil, fmt.Errorf("open layout %s: %w", dir, err)
	}
	idx, err := p.ImageIndex()
	if err != nil {
		return nil, fmt.Errorf("read the index of layout %s: %w", dir, err)
	}
	manifest, err := idx.IndexManifest()
	if err != nil {
		return nil, fmt.Errorf("parse the index of layout %s: %w", dir, err)
	}
	if len(manifest.Manifests) != 1 {
		return nil, fmt.Errorf("%w: %s indexes %d of them", errPushImageCount, dir, len(manifest.Manifests))
	}
	desc := manifest.Manifests[0]
	if desc.MediaType.IsIndex() {
		return nil, fmt.Errorf("%w: %s indexes a nested image index (%s), which may name several images", errPushImageCount, dir, desc.MediaType)
	}
	img, err := p.Image(desc.Digest)
	if err != nil {
		return nil, fmt.Errorf("read image %s from layout %s: %w", desc.Digest, dir, err)
	}
	return img, nil
}

// registryAuth resolves the credential for ref.
//
// Three sources, in this order: the K3SM_REGISTRY_TOKEN environment variable,
// this node's OWN ingest-registry credential, then the standard docker config
// chain (`docker login`, `crane auth login`, and the credential helpers those
// configure). argv is deliberately not a fourth: an argument is visible in `ps`
// to every user on the machine for as long as the upload runs, and it is written
// verbatim into the invoking shell's history file, so a token passed that way
// outlives the command that used it.
//
// The ORDER is deliberate at both ends. The explicit env token wins, because an
// operator who set it meant it. The local credential comes BEFORE the docker
// chain because the chain never says "no match" — it returns Anonymous — so a
// push to this node's own registry would otherwise arrive unauthenticated and be
// refused 401 with a credential sitting on disk the whole time. It cannot shadow
// a real login, because localRegistryAuth only answers for a loopback target
// whose address matches the credential's own.
//
// A reference naming this Mac's push gate gets none of them: the gate is reached
// through gateEndpoint.options alone, over HTTPS checked against the cluster CA,
// and the transport a credential from here travels on has neither.
func registryAuth(ref name.Reference, workDir string) (authn.Authenticator, error) {
	if reg := ref.Context().RegistryStr(); namesPushGate(reg, workDir) {
		return nil, fmt.Errorf("%s: %w", reg, errGateCredential)
	}
	// Trimmed because the usual way to set this is from a file or a command
	// substitution, both of which carry the trailing newline into the value —
	// and a bearer token with a newline in it is rejected as a bad credential,
	// which reads to the operator like the wrong token rather than a stray byte.
	//
	// The token is a username/password credential, exactly what `docker login`
	// stores, NOT a RegistryToken: go-containerregistry sends a RegistryToken as
	// a raw bearer and never exchanges it, which ghcr, Docker Hub and most
	// hosted registries refuse. As a password it is sent as basic auth to a
	// registry that issues a Basic challenge, and traded at the token realm for
	// a scoped token on a Bearer challenge, by the library's own exchange (which
	// also vets the realm URL).
	if token := strings.TrimSpace(os.Getenv(registryTokenEnv)); token != "" {
		user := strings.TrimSpace(os.Getenv(registryUserEnv))
		if user == "" {
			user = defaultRegistryUser
		}
		return authn.FromConfig(authn.AuthConfig{Username: user, Password: token}), nil
	}
	if local := localRegistryAuth(ref, workDir); local != nil {
		return local, nil
	}
	auth, err := authn.DefaultKeychain.Resolve(ref.Context())
	if err != nil {
		return nil, fmt.Errorf("resolve a credential for %s: %w", ref.Context().RegistryStr(), err)
	}
	return auth, nil
}

// localRegistryAuth returns this node's ingest-registry credential when ref
// targets exactly that registry, and nil otherwise.
//
// Every failure mode returns nil rather than an error, and that is the whole
// design of this seam: the credential is an OPTIONAL convenience for one target,
// so a missing work dir, a disabled registry, a worker's leftover, an unreadable
// file (the invoking user is not the one the control plane runs as) or a malformed
// one must all fall through to the docker chain, which then produces the ordinary "unauthenticated"
// outcome. Failing the push here would break every push to every OTHER registry
// on a host whose local registry happens to be off.
//
// MatchesRegistry is what keeps the secret contained: it answers true only for a
// loopback spelling on the exact port the credential was minted for, so the
// password is never presented to a public registry or to a different instance's
// registry on the same Mac. Of those spellings only the literal address the
// registry binds is answered: a caller holding another one re-spells it first
// (dialReference), so a request that carries the credential names no host a
// resolver has to answer for.
func localRegistryAuth(ref name.Reference, workDir string) authn.Authenticator {
	if workDir == "" {
		return nil
	}
	cred, err := ownPushCredential(workDir)
	if err != nil {
		return nil
	}
	reg := ref.Context().RegistryStr()
	if host, _, err := net.SplitHostPort(reg); err != nil || host != registrysvc.LoopbackAddress {
		return nil
	}
	if !cred.MatchesRegistry(reg) {
		return nil
	}
	return authn.FromConfig(authn.AuthConfig{Username: cred.Username, Password: cred.Password})
}

// pushError classifies an upload failure into the sentinel an operator can act
// on. The distinction that matters is whether the registry answered at all:
// a refused credential is fixed by supplying one, an unreachable host is not.
func pushError(ref name.Reference, err error) error {
	var terr *transport.Error
	if errors.As(err, &terr) {
		switch terr.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return fmt.Errorf("push %s: %w: %s answered HTTP %d (set %s, log in so the docker config chain resolves that registry, or — for this node's own ingest registry — point --work-dir at the control plane that minted %s)",
				ref, errPushAuth, ref.Context().RegistryStr(), terr.StatusCode, registryTokenEnv, registrysvc.CredentialPath("<work-dir>"))
		}
		return fmt.Errorf("push %s: %s answered HTTP %d: %v", ref, ref.Context().RegistryStr(), terr.StatusCode, terr)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("push %s: the upload did not finish before the deadline (raise --timeout): %v", ref, err)
	}
	var uerr *url.Error
	var nerr net.Error
	if errors.As(err, &uerr) || errors.As(err, &nerr) {
		return fmt.Errorf("push %s: %w at %s: %v", ref, errPushNetwork, ref.Context().RegistryStr(), err)
	}
	return fmt.Errorf("push %s: %w", ref, err)
}
