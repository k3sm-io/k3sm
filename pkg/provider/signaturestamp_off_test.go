//go:build !k3sm_flag_namespace_bounds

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

package provider

import "testing"

// TestNoSignatureNodeLabel pins that a node built without the feature advertises nothing
// for it, so it is given no pod that needs it.
func TestNoSignatureNodeLabel(t *testing.T) {
	r, _ := newRuntimedFake(t)
	if got := addedNodeLabels(t, NewVKProvider(r, "mac-0")); len(got) != 0 {
		t.Errorf("the provider added the node labels %v, want none", got)
	}
}
