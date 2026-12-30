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

import (
	"math"
	"time"
)

// maxGraceSeconds is the longest grace graceDuration converts. It stays an hour under the
// largest time.Duration, about 292 years, so a caller can add its own slack.
const maxGraceSeconds = int64((math.MaxInt64 - time.Hour) / time.Second)

// graceDuration is a grace in seconds as a time.Duration, clamped to maxGraceSeconds. The
// apiserver bounds terminationGracePeriodSeconds only by its int64, and a larger value
// would wrap to a negative duration, a bound already passed.
func graceDuration(seconds int64) time.Duration {
	return time.Duration(min(seconds, maxGraceSeconds)) * time.Second
}
