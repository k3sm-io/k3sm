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

// SleepBlocker holds this Mac awake for a k3sm command while it stops the node
// daemon and starts it again: the daemon's own assertion (SleepReporter) goes
// with its process, and a Mac with the lid closed can sleep the moment it does.
// It is the same PreventSystemSleep assertion, with the same limits. The zero
// value is ready to use.
type SleepBlocker struct{}

// PreventSleep takes a PreventSystemSleep assertion named name for this process
// and returns the function that releases it. Process exit releases it too.
func (SleepBlocker) PreventSleep(name string) (release func() error, err error) {
	return newPowerHost().PreventSleep(name)
}

// OnBattery reports whether this Mac draws from its internal battery, where
// macOS ignores the assertion. An unreadable power source is not battery.
func (SleepBlocker) OnBattery() bool {
	return newPowerHost().PowerSource() == PowerSourceBattery
}

// HoldsPreventSleep reports whether process pid holds a PreventSystemSleep
// assertion now.
func (SleepBlocker) HoldsPreventSleep(pid int) (bool, error) {
	return processHoldsPreventSleep(pid)
}
