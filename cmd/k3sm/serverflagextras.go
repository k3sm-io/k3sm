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

import "flag"

// extraServerFlags binds the `k3sm server` options that only a build with a
// development flag has. It is empty in every other build: a file under a flag's build
// tag appends to it from an init function.
var extraServerFlags []func(*flag.FlagSet)

// registerExtraServerFlags runs every entry of extraServerFlags on fs.
func registerExtraServerFlags(fs *flag.FlagSet) {
	for _, register := range extraServerFlags {
		register(fs)
	}
}
