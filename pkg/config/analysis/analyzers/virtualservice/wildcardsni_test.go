// Copyright Istio Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package virtualservice

import "testing"

func TestImageVersionAtLeast(t *testing.T) {
	for image, want := range map[string]bool{
		"docker.io/istio/pilot:1.33.0":                    true,
		"docker.io/istio/pilot:1.33.0-distroless":         true,
		"docker.io/istio/pilot:1.34.1":                    true,
		"gcr.io/istio-testing/pilot:1.33-alpha.0123abcd":  true, // nightly build
		"localhost:5000/pilot:1.33-dev":                   true, // make docker with TAG=1.33-dev
		"docker.io/istio/pilot:1.32.3":                    false,
		"docker.io/istio/pilot:1.32-alpha.0123abcd":       false,
		"docker.io/istio/pilot:2025.11.0":                 false, // not an Istio version
		"docker.io/istio/pilot:0123456789abcdef":          false, // make docker default: git SHA
		"docker.io/istio/pilot:latest":                    false,
		"docker.io/istio/pilot@sha256:0123456789abcdef":   false,
		"localhost:5000/pilot":                            false,
		"docker.io/istio/pilot:1.33.0@sha256:0123456789a": true,
	} {
		if got := imageVersionAtLeast(image, 1, 33); got != want {
			t.Errorf("imageVersionAtLeast(%q, 1, 33) = %v, want %v", image, got, want)
		}
	}
}
