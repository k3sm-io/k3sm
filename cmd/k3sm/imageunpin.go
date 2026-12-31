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
	"fmt"
	"io"
	"os"

	"google.golang.org/grpc/codes"

	runtimev1 "k3sm.io/apis/runtime/v1"
	runtimed "k3sm.io/runtimed/pkg/runtime"

	"k3sm.io/k3sm/pkg/status"
)

// unpinGeteuid and unpinServiceUID are the identity the runtime-socket rule is
// decided for; seams so the refusal is testable.
var (
	unpinGeteuid    = os.Geteuid
	unpinServiceUID = lookupServiceUID
)

// imageUnpinAccess refuses, before anything is dialled, an account that cannot
// open the installed runtime's socket (status.RuntimedReachable). A --socket
// naming any other path is the caller's own, and is dialled.
func imageUnpinAccess(socket string) error {
	if socket != runtimed.DefaultSocketPath || status.RuntimedReachable(unpinGeteuid(), unpinServiceUID()) {
		return nil
	}
	return fmt.Errorf("unpin image: only root and the k3sm service user may open the runtime's socket %s; run it with sudo: sudo k3sm image unpin <reference> --platform <os/arch>", socket)
}

// imageUnpin asks the daemon to drop one operator pin, named by its exact
// reference and its platform. The daemon edits the pin record; no image content
// is deleted here, and every other pin stays.
//
// The result line is built from the request: the daemon's record holds no
// manifest digest, so its answer carries no image to report.
func imageUnpin(ctx context.Context, client runtimev1.ImagesClient, o imageOptions, out io.Writer) error {
	resp, err := client.UntagImage(ctx, &runtimev1.UntagImageRequest{
		Reference: o.source,
		Platform:  o.platform,
	})
	if err != nil {
		return imageRPCError("unpin image", o.socket, err)
	}
	// The wire has a second failure channel, a typed status in the answer.
	if st := resp.GetError(); st != nil && st.GetCode() != int32(codes.OK) {
		return fmt.Errorf("unpin image: the daemon refused: %s", st.GetMessage())
	}
	fmt.Fprintf(out, "unpinned %s for %s\n", o.source, platformText(o.platform))
	return nil
}
