//go:build k3sm_flag_namespace_bounds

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
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"k8s.io/client-go/kubernetes/fake"

	"k3sm.io/k3sm/pkg/hostnet"
)

// failingAPI is a createRecorder that refuses every create of the named objects, until
// failFor has passed since start, or always when failFor is negative. It refuses every
// create of the object named stuck, if any.
type failingAPI struct {
	createRecorder
	names   []string
	start   time.Time
	failFor time.Duration
	stuck   string
	tries   int // creates of a named object, refused or not
}

func (a *failingAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var obj struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
	}
	// A request with no object is left to the recorder, which refuses it.
	_ = json.Unmarshal(body, &obj)
	if slices.Contains(a.names, obj.Metadata.Name) {
		a.tries++
		if a.failFor < 0 || obj.Metadata.Name == a.stuck || time.Since(a.start) < a.failFor {
			http.Error(w, "not now", http.StatusInternalServerError)
			return
		}
	}
	r = r.Clone(r.Context())
	r.Body = io.NopCloser(bytes.NewReader(body))
	a.createRecorder.ServeHTTP(w, r)
}

// TestFailedBoundsProvisioningIsRetried holds that bringing the cluster up goes on when
// the API server refuses the bounds policies, and that each of them is tried again in the
// background, with a warning every time, until it is provisioned or the server stops. The
// waits pass on the bubble's clock.
func TestFailedBoundsProvisioningIsRetried(t *testing.T) {
	// Every step fails on its own: the entries of extraClusterPolicies, and the one for
	// the Service ports. Each holds bring-up for its 3.5 seconds of attempts.
	steps := wantExtraClusterPolicyCount + 1
	startup := time.Duration(steps) * 3500 * time.Millisecond
	const servicePorts = "k3sm-namespace-service-ports"
	names := slices.Concat(wantExtraClusterPolicyNames, wantExtraMutatingPolicyNames, []string{servicePorts})

	opts := parseServerOptions(t)
	mode, err := hostnet.ResolveFor("none", 501)
	if err != nil {
		t.Fatalf("hostnet.ResolveFor: %v", err)
	}

	for _, tt := range []struct {
		name        string
		failFor     time.Duration // since the start; always when negative
		stuck       string        // the one policy of a step that always fails; none when empty
		cancelAfter time.Duration // since bring-up returned; never when zero

		warnings    int // in the ten minutes after bring-up returned
		provisioned int // steps
	}{
		// The rounds come 5, 15, 35, 75 and 135 seconds after bring-up, then every minute.
		{name: "a failure that passes", failFor: startup + 30*time.Second, warnings: 2 * steps, provisioned: steps},
		{name: "one step recovers while another keeps failing", failFor: startup + 30*time.Second, stuck: servicePorts,
			warnings: 2*(steps-1) + 12, provisioned: steps - 1},
		{name: "a failure that lasts", failFor: -1, warnings: 12 * steps},
		{name: "a server that stops", failFor: -1, cancelAfter: 20 * time.Second, warnings: 2 * steps},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cs := fake.NewClientset()
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				api := &failingAPI{names: names, start: time.Now(), failFor: tt.failFor, stuck: tt.stuck}
				cfg := stubServer(t, api)
				cfg.ContentType = "application/json"
				var logged syncBuffer // the retry goroutine logs while the test reads
				lines := func(level, text string) int {
					n := 0
					for line := range strings.Lines(logged.String()) {
						if strings.Contains(line, "level="+level) && strings.Contains(line, text) {
							n++
						}
					}
					return n
				}
				// pass lets d go by, and then the retry loop come to rest.
				pass := func(d time.Duration) {
					<-time.NewTimer(d).C
					synctest.Wait()
				}

				stop, err := provisionServerCluster(ctx, serverPlan{opts: opts, mode: mode}, cfg, cs, slog.New(slog.NewTextHandler(&logged, nil)))
				if err != nil {
					t.Fatalf("provisionServerCluster: %v", err)
				}
				if took := time.Since(api.start); took != startup {
					t.Errorf("bring-up took %v, want %v", took, startup)
				}
				if got := lines("ERROR", "the namespace bounds control"); got != steps {
					t.Errorf("bring-up logged %d errors for the bounds, want %d:\n%s", got, steps, logged.String())
				}

				if tt.cancelAfter > 0 {
					pass(tt.cancelAfter)
					cancel()
				}
				pass(10 * time.Minute)
				check := func(when string) {
					t.Helper()
					if got, want := lines("WARN", "could not be provisioned; it may not be enforced"), tt.warnings; got != want {
						t.Errorf("%s: %d warnings, want %d", when, got, want)
					}
					if got := lines("INFO", "provisioned; objects admitted before this"); got != tt.provisioned {
						t.Errorf("%s: %d lines say that a step is provisioned, want %d", when, got, tt.provisioned)
					}
				}
				check("after ten minutes")
				for _, name := range names {
					created := 0
					for _, o := range api.created {
						if o.name == name {
							created++
						}
					}
					want := 0
					if tt.provisioned > 0 && name != tt.stuck {
						want = 1
					}
					if created != want {
						t.Errorf("%s was created %d times, want %d", name, created, want)
					}
				}

				// The server's end alone must stop the loop: where the context was
				// cancelled stop is not called, and the bubble does not end while a
				// goroutine of it is left.
				if tt.cancelAfter == 0 {
					stop()
				}
				tries := api.tries
				pass(10 * time.Minute)
				check("after the end")
				if api.tries != tries {
					t.Errorf("%d more creates after the end, want none", api.tries-tries)
				}
			})
		})
	}
}
