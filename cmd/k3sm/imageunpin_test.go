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
	"strings"
	"testing"

	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	runtimev1 "k3sm.io/apis/runtime/v1"
	runtimed "k3sm.io/runtimed/pkg/runtime"
)

// TestImageUnpinCallsUntagImage pins `k3sm image unpin` as a client of the
// daemon's UntagImage: the request names exactly the reference and platform
// given, an incomplete command line never reaches the daemon, and a refusal is
// an error with no result line.
func TestImageUnpinCallsUntagImage(t *testing.T) {
	const ref = "example.com/App:v1"
	arm := &runtimev1.Platform{Os: "darwin", Architecture: "arm64"}
	tests := []struct {
		name    string
		args    []string // after "unpin"
		resp    *runtimev1.UntagImageResponse
		err     error
		want    *runtimev1.UntagImageRequest // nil: the daemon is not called
		wantOut string
		wantErr string
	}{
		{
			name:    "the reference and platform reach the daemon",
			args:    []string{ref, "--platform", "darwin/arm64"},
			want:    &runtimev1.UntagImageRequest{Reference: ref, Platform: arm},
			wantOut: "unpinned " + ref + " for darwin/arm64\n",
		},
		{
			name: "a platform variant is carried, with the flag first",
			args: []string{"--platform", "linux/arm/v7", ref},
			want: &runtimev1.UntagImageRequest{Reference: ref,
				Platform: &runtimev1.Platform{Os: "linux", Architecture: "arm", Variant: "v7"}},
			wantOut: "unpinned " + ref + " for linux/arm/v7\n",
		},
		{name: "a missing platform is refused", args: []string{ref}, wantErr: "unpin requires --platform"},
		{name: "an empty platform is refused", args: []string{ref, "--platform", ""}, wantErr: "unpin requires --platform"},
		{name: "a malformed platform is refused", args: []string{ref, "--platform", "darwin"}, wantErr: "os/arch"},
		{name: "a missing reference is refused", args: []string{"--platform", "darwin/arm64"}, wantErr: "unpin requires the reference"},
		{name: "an empty reference is refused", args: []string{"", "--platform", "darwin/arm64"}, wantErr: "unpin requires the reference"},
		{name: "two references are refused", args: []string{ref, "b:2", "--platform", "darwin/arm64"}, wantErr: "exactly one reference"},
		{name: "a digest is refused", args: []string{ref, "--platform", "darwin/arm64", "--digest", "sha256:1"}, wantErr: "unpin does not take --digest"},
		{
			name:    "no such pin",
			args:    []string{ref, "--platform", "darwin/arm64"},
			err:     grpcstatus.Error(codes.NotFound, "no operator pin matches the request"),
			want:    &runtimev1.UntagImageRequest{Reference: ref, Platform: arm},
			wantErr: "unpin image: no operator pin matches the request",
		},
		{
			name:    "a daemon refusal is surfaced",
			args:    []string{ref, "--platform", "darwin/arm64"},
			err:     grpcstatus.Error(codes.FailedPrecondition, "nothing was removed"),
			want:    &runtimev1.UntagImageRequest{Reference: ref, Platform: arm},
			wantErr: "unpin image: the daemon refused: nothing was removed",
		},
		{
			name: "a refusal inside the answer is surfaced",
			args: []string{ref, "--platform", "darwin/arm64"},
			resp: &runtimev1.UntagImageResponse{
				Error: &status.Status{Code: int32(codes.NotFound), Message: "no such entry"}},
			want:    &runtimev1.UntagImageRequest{Reference: ref, Platform: arm},
			wantErr: "unpin image: the daemon refused: no such entry",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := tc.resp
			if resp == nil {
				resp = &runtimev1.UntagImageResponse{}
			}
			fake := &fakeImagesDaemon{untagResp: resp, untagErr: tc.err}
			sock := serveFakeImages(t, fake)

			out, err := runImageCmd(t, append([]string{"--socket", sock, "unpin"}, tc.args...))
			if tc.wantErr == "" && err != nil {
				t.Fatalf("image unpin: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("err = %v, want one containing %q", err, tc.wantErr)
			}
			if out != tc.wantOut {
				t.Errorf("output = %q, want %q", out, tc.wantOut)
			}
			if tc.want == nil {
				if fake.gotUntag != nil {
					t.Errorf("the daemon was called with %v, want no call", fake.gotUntag)
				}
				return
			}
			if fake.gotUntag == nil {
				t.Fatal("the daemon was never called")
			}
			if !proto.Equal(fake.gotUntag, tc.want) {
				t.Errorf("request = %v, want %v", fake.gotUntag, tc.want)
			}
		})
	}
}

// TestImageUnpinAccess pins who may use the installed runtime's socket, and
// that a socket the caller names is left to the dial.
func TestImageUnpinAccess(t *testing.T) {
	const serviceUID = 499
	tests := []struct {
		name   string
		socket string
		euid   int
		refuse bool
	}{
		{"root", runtimed.DefaultSocketPath, 0, false},
		{"the service user", runtimed.DefaultSocketPath, serviceUID, false},
		{"an ordinary account", runtimed.DefaultSocketPath, 501, true},
		{"an ordinary account naming its own socket", "/x.sock", 501, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			prevEUID, prevService := unpinGeteuid, unpinServiceUID
			t.Cleanup(func() { unpinGeteuid, unpinServiceUID = prevEUID, prevService })
			unpinGeteuid = func() int { return tc.euid }
			unpinServiceUID = func() int { return serviceUID }

			err := imageUnpinAccess(tc.socket)
			if !tc.refuse && err != nil {
				t.Fatalf("imageUnpinAccess: %v", err)
			}
			if tc.refuse && (err == nil || !strings.Contains(err.Error(), "sudo k3sm image unpin")) {
				t.Fatalf("err = %v, want one naming the sudo command", err)
			}
		})
	}
}
