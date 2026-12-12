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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// controlPlaneReleaseRepo is the public GitHub repository the control-plane
// binaries are released from.
const controlPlaneReleaseRepo = "kwok-ci/k8s"

// releaseDownloadBase is the origin public release assets are served from. The
// anonymous fallback reads <base>/<repo>/releases/download/<tag>/<asset>.
const releaseDownloadBase = "https://github.com"

// maxReleaseAssetBytes bounds one downloaded control-plane binary at 256 MiB. The
// largest pinned asset (kube-apiserver) is under 100 MB, so the cap leaves headroom
// for growth and only stops a runaway response.
const maxReleaseAssetBytes = 256 << 20

// releaseAssetTimeout bounds one anonymous asset download, redirects included.
const releaseAssetTimeout = 10 * time.Minute

// releaseRedirectHosts are the only hosts the anonymous fallback follows a
// redirect to: the release origin itself and the two hosts GitHub serves release
// asset storage from (release-assets.githubusercontent.com today,
// objects.githubusercontent.com before it).
var releaseRedirectHosts = map[string]bool{
	"github.com":                           true,
	"objects.githubusercontent.com":        true,
	"release-assets.githubusercontent.com": true,
}

// errReleaseAssetTooLarge is returned when an asset exceeds maxReleaseAssetBytes.
var errReleaseAssetTooLarge = errors.New("release asset exceeds the size cap")

// controlPlaneReleaseTag is the kwok-ci/k8s release tag of kubeVersion's
// control-plane binaries.
func controlPlaneReleaseTag(kubeVersion string) string {
	return kubeVersion + "-kwok.0-darwin-arm64"
}

// ghReleaseDownload runs `gh release download` for kubeVersion's tag from
// kwok-ci/k8s into dir and returns the combined output so a failure carries gh's
// own diagnostic.
//
// gh always sends the credential it has stored, and GitHub answers a request that
// carries a rejected credential with 401 even for a public release, so an expired
// or revoked gh login turns an anonymous success into a failure. When gh reports
// exactly that 401 AND kubeVersion has pinned digests, the same assets are fetched
// again anonymously (anonymousReleaseDownload). That is safe only because the
// assets are public and every caller verifies the download against the pin before
// using it (verifyControlPlaneDownload): the credential never vouched for the
// bytes, the pin does. For an unpinned version nothing would vouch for bytes
// fetched outside gh, so gh's error is returned unchanged and no anonymous request
// is made.
func ghReleaseDownload(ctx context.Context, kubeVersion, dir string) ([]byte, error) {
	tag := controlPlaneReleaseTag(kubeVersion)
	cmd := exec.CommandContext(ctx, "gh", "release", "download", tag,
		"--repo", controlPlaneReleaseRepo, "--dir", dir, "--clobber")
	out, err := cmd.CombinedOutput()
	if err == nil || !ghReportedUnauthorized(out) {
		return out, err
	}
	if _, pinned := PinnedPayloadDigests(kubeVersion); !pinned {
		return out, err
	}
	if aerr := anonymousReleaseDownload(ctx, anonymousReleaseClient(), releaseDownloadBase, controlPlaneReleaseRepo, tag, dir, cpBinaries); aerr != nil {
		return out, fmt.Errorf("%w; anonymous download after gh's 401: %w", err, aerr)
	}
	return nil, nil
}

// ghReportedUnauthorized reports whether gh's output is GitHub's 401 answer to the
// credential gh sent. It reads a child process's diagnostic text: gh exposes no
// structured status, so its output is the only signal there is. gh 2.102's
// `release download` reports a rejected credential through its GraphQL client as
// "non-200 OK status code: 401 Unauthorized body: ...", not as gh's REST
// "HTTP 401: ..." line, so a line-anchored "HTTP 401" match alone would miss the
// real failure; both forms are matched.
func ghReportedUnauthorized(out []byte) bool {
	return bytes.Contains(out, []byte("401 Unauthorized")) || bytes.Contains(out, []byte("HTTP 401"))
}

// anonymousReleaseClient is the client the anonymous fallback uses: it sends no
// credential (none is ever set on the request), ignores the environment's proxy
// settings (Proxy is nil), and follows only https redirects to
// releaseRedirectHosts, the hop GitHub makes from the release URL to its asset
// storage.
func anonymousReleaseClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	return &http.Client{Transport: tr, CheckRedirect: checkReleaseRedirect}
}

// checkReleaseRedirect refuses a redirect that is not https to an allowlisted
// host (releaseRedirectHosts), and a chain longer than 10 hops.
func checkReleaseRedirect(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" {
		return fmt.Errorf("refuse a non-https redirect to %s", req.URL.Redacted())
	}
	if !releaseRedirectHosts[req.URL.Host] {
		return fmt.Errorf("refuse a redirect to host %q", req.URL.Host)
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return nil
}

// anonymousReleaseDownload fetches each named asset of repo's release tag into
// dir without credentials, replacing a present file of the same name. Each asset
// is written to a temporary file beside its target and renamed into place only
// once it is complete, so a failed download leaves no partial binary under the
// asset's name. Only the named assets are fetched; a release asset not in names
// never reaches dir.
func anonymousReleaseDownload(ctx context.Context, client *http.Client, base, repo, tag, dir string, names []string) error {
	for _, name := range names {
		if name == "" || name != filepath.Base(name) || strings.HasPrefix(name, ".") {
			return fmt.Errorf("refuse release asset name %q", name)
		}
		u := strings.TrimSuffix(base, "/") + "/" + repo + "/releases/download/" + url.PathEscape(tag) + "/" + url.PathEscape(name)
		if err := downloadReleaseAsset(ctx, client, u, filepath.Join(dir, name)); err != nil {
			return fmt.Errorf("download %s: %w", name, err)
		}
	}
	return nil
}

// downloadReleaseAsset GETs u into dest through a temporary sibling file.
func downloadReleaseAsset(ctx context.Context, client *http.Client, u, dest string) (err error) {
	ctx, cancel := context.WithTimeout(ctx, releaseAssetTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", req.URL.Redacted(), resp.Status)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), "."+filepath.Base(dest)+".download-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, maxReleaseAssetBytes+1))
	if err != nil {
		return err
	}
	if n > maxReleaseAssetBytes {
		return fmt.Errorf("%w (%d bytes)", errReleaseAssetTooLarge, int64(maxReleaseAssetBytes))
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dest)
}
