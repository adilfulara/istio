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

package analyzers

import (
	"strings"
	"testing"

	"istio.io/istio/pkg/config"
	"istio.io/istio/pkg/config/analysis"
	"istio.io/istio/pkg/config/analysis/analyzers/virtualservice"
	"istio.io/istio/pkg/config/analysis/msg"
)

// The wildcard SNI analyzers keep their cases in this file and add them to testGrid, so TestAnalyzers runs them.
func init() {
	testGrid = append(testGrid, wildcardSNITestGrid...)
}

var wildcardSNITestGrid = []testCase{
	{
		name: "wildcardSNIGateway",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/outside"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/all-sni"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/subset"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/dot-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/fqdn-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService egress-cfg/scoped-cr"},
		},
	},
	{
		// Gateway pods carry the revision in the istio.io/rev annotation. A canary pod is not served by the analyzed
		// istiod: no warning. A pod annotated with the default revision is: warning.
		name: "wildcardSNIGatewayPodRevisionAnnotation",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-gateway.yaml",
			"testdata/wildcard-sni-gateway-pod-revision.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/outside"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/all-sni"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/subset"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/dot-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/fqdn-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService egress-cfg/scoped-cr"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/pod-rev-default"},
		},
	},
	{
		// PILOT_ENABLE_STRICT_GATEWAY_MERGING is true by default: istiod drops the istio-system Gateway on the pod of the
		// managed egress-managed Gateway, so strict-merging gets no warning.
		name: "wildcardSNIGatewayStrictMerging",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-gateway.yaml",
			"testdata/wildcard-sni-gateway-strict-merging.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/outside"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/all-sni"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/subset"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/dot-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/fqdn-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService egress-cfg/scoped-cr"},
		},
	},
	{
		// PILOT_ENABLE_STRICT_GATEWAY_MERGING=false: istiod merges the istio-system Gateway, so strict-merging warns.
		name: "wildcardSNIGatewayStrictMergingOff",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on-no-strict-merging.yaml",
			"testdata/wildcard-sni-gateway.yaml",
			"testdata/wildcard-sni-gateway-strict-merging.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/outside"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/all-sni"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/subset"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/dot-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/fqdn-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService egress-cfg/scoped-cr"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/strict-merging"},
		},
	},
	{
		// Two DYNAMIC_DNS ServiceEntries for *.wikipedia.org: istiod uses one of them, and both get the wildcard check.
		name: "wildcardSNIGatewaySharedHost",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-gateway.yaml",
			"testdata/wildcard-sni-gateway-shared-host.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/outside"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/all-sni"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/subset"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/dot-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/fqdn-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService egress-cfg/scoped-cr"},
		},
	},
	{
		// A second *.wikipedia.org ServiceEntry with resolution NONE: istiod may use it, so the result is unknown.
		name: "wildcardSNIGatewaySharedHostMixed",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-gateway.yaml",
			"testdata/wildcard-sni-gateway-shared-host-mixed.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{},
	},
	{
		// The tag default points to 1-33. Pods annotated with the old revision default are served by the old istiod,
		// which is not in view: no warning, also for the egressgateway pod.
		name: "wildcardSNIGatewayPodRevisionTag",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on-rev-tag.yaml",
			"testdata/wildcard-sni-gateway.yaml",
			"testdata/wildcard-sni-gateway-pod-old-revision.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{},
	},
	{
		// PILOT_ENABLE_STRICT_GATEWAY_MERGING is not a bool: istiod uses the default, true, so strict-merging gets no
		// warning.
		name: "wildcardSNIGatewayStrictMergingInvalid",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on-strict-merging-invalid.yaml",
			"testdata/wildcard-sni-gateway.yaml",
			"testdata/wildcard-sni-gateway-strict-merging.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/outside"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/all-sni"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/subset"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/dot-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/fqdn-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService egress-cfg/scoped-cr"},
		},
	},
	{
		// serviceEntryVisibility policies with applyToSidecars, and no Namespace objects: the visibility of each
		// ServiceEntry is not known, so no warning.
		name:           "wildcardSNIGatewayServiceEntryVisibilityUnknown",
		meshConfigFile: "testdata/wildcard-sni-mesh-se-visibility-sidecars-policy.yaml",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{},
	},
	{
		// TLS servers with the same port and a host in common on one gateway pod: istiod keeps only one of them, so no
		// warning. Without a host in common, both stay: warning.
		name: "wildcardSNIGatewayDuplicateServers",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-gateway.yaml",
			"testdata/wildcard-sni-gateway-duplicate.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/outside"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/all-sni"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/subset"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/dot-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/fqdn-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService egress-cfg/scoped-cr"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/dup-c"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/on-kgw-same"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "TLSRoute kgw-same/on-kgw-same"},
		},
	},
	{
		// Gateways that select only a sidecar pod or an agentgateway pod: istiod applies them to no router, so no warning.
		name: "wildcardSNIGatewayNonRouterPods",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-gateway.yaml",
			"testdata/wildcard-sni-gateway-non-router.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/outside"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/all-sni"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/subset"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/dot-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/fqdn-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService egress-cfg/scoped-cr"},
		},
	},
	{
		// serviceEntryVisibility policies with applyToSidecars. istio-system has a Namespace object without labels, so the
		// visibility of its ServiceEntries is known. The team-x ServiceEntry has no Namespace object, but it is exported
		// only to team-x, so it does not change the lookup from istio-system.
		name:           "wildcardSNIGatewayServiceEntryVisibilityUnlabeledNamespace",
		meshConfigFile: "testdata/wildcard-sni-mesh-se-visibility-sidecars-policy.yaml",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-gateway.yaml",
			"testdata/wildcard-sni-gateway-namespace-unlabeled.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/outside"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/all-sni"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/subset"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/dot-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/fqdn-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService egress-cfg/scoped-cr"},
		},
	},
	{
		// A local DYNAMIC_DNS ServiceEntry comes before a public NONE one for the same host, so istiod uses the local one.
		name: "wildcardSNIGatewayExportTiers",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-gateway.yaml",
			"testdata/wildcard-sni-gateway-export-tiers.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/outside"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/all-sni"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/subset"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/dot-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/fqdn-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService egress-cfg/scoped-cr"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/tiered"},
		},
	},
	{
		// PILOT_SCOPE_GATEWAY_TO_NAMESPACE from valueFrom is unknown. If it is off, the team-z Gateway competes with
		// istio-system/egressgateway for "*" on 443, so istiod may drop its server: no warning.
		name: "wildcardSNIGatewayCompetitorUnknownScope",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on-scoped-valuefrom.yaml",
			"testdata/wildcard-sni-gateway.yaml",
			"testdata/wildcard-sni-gateway-competitor.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{},
	},
	{
		// PILOT_SCOPE_GATEWAY_TO_NAMESPACE=true: the team-z Gateway does not reach the istio-system pod, no competition.
		name: "wildcardSNIGatewayCompetitorScoped",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on-scoped.yaml",
			"testdata/wildcard-sni-gateway.yaml",
			"testdata/wildcard-sni-gateway-competitor.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/outside"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/all-sni"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/subset"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/dot-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/fqdn-gateway"},
		},
	},
	{
		// The flags of another container in the istiod Deployment do not apply to istiod, and neither does its envFrom.
		name: "wildcardSNIGatewayIstiodOtherContainer",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on-sidecar.yaml",
			"testdata/wildcard-sni-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/outside"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/all-sni"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/subset"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/dot-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/fqdn-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService egress-cfg/scoped-cr"},
		},
	},
	{
		// PILOT_SCOPE_GATEWAY_TO_NAMESPACE: the egress-cfg Gateway no longer applies to the istio-system pod.
		name: "wildcardSNIGatewayScopedToNamespace",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on-scoped.yaml",
			"testdata/wildcard-sni-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/outside"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/all-sni"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/subset"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/dot-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/fqdn-gateway"},
		},
	},
	{
		// PILOT_SCOPE_GATEWAY_TO_NAMESPACE from valueFrom: the value is unknown, and istiod may scope the gateway, so the
		// egress-cfg Gateway gets no warning.
		name: "wildcardSNIGatewayScopedToNamespaceValueFrom",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on-scoped-valuefrom.yaml",
			"testdata/wildcard-sni-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/outside"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/all-sni"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/subset"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/dot-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/fqdn-gateway"},
		},
	},
	{
		// PILOT_SCOPE_GATEWAY_TO_NAMESPACE set to $(SCOPE): Kubernetes expands it, so the value is unknown, and istiod may
		// scope the gateway. The egress-cfg Gateway gets no warning.
		name: "wildcardSNIGatewayScopedToNamespaceExpansion",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on-scoped-expansion.yaml",
			"testdata/wildcard-sni-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/outside"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/all-sni"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/subset"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/dot-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/fqdn-gateway"},
		},
	},
	{
		// The analyzed istiod (no istio.io/rev label, so "default") does not serve the canary gateway pod.
		name: "wildcardSNIGatewayOtherRevision",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-gateway-other-revision.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{},
	},
	{
		// A released istiod older than 1.33 has no gateway wildcard TLS support, so it does not skip these routes.
		name: "wildcardSNIGatewayReleasedOld",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on-released-old.yaml",
			"testdata/wildcard-sni-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{},
	},
	{
		// The istiod image is a vendor build of a release older than 1.33, which has no gateway wildcard TLS support, so no warning.
		name: "wildcardSNIGatewayImageVendor",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on-vendor.yaml",
			"testdata/wildcard-sni-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{},
	},
	{
		// The istiod image is a pre-release of an Istio version older than 1.33, which has no gateway wildcard TLS support, so no warning.
		name: "wildcardSNIGatewayImagePrerelease",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on-prerelease.yaml",
			"testdata/wildcard-sni-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{},
	},
	{
		// The istiod image is an image tag without a version: gateway wildcard TLS support is not known, so no warning.
		name: "wildcardSNIGatewayImageLatest",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on-latest.yaml",
			"testdata/wildcard-sni-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{},
	},
	{
		// The istiod image is an image pinned by digest only: gateway wildcard TLS support is not known, so no warning.
		name: "wildcardSNIGatewayImageDigest",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on-digest.yaml",
			"testdata/wildcard-sni-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{},
	},
	{
		// The istiod Deployment has no discovery container, so the flags and the version of istiod are not known: no warning.
		name: "wildcardSNIGatewayNoDiscoveryContainer",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on-no-discovery.yaml",
			"testdata/wildcard-sni-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{},
	},
	{
		name: "wildcardSNIGatewayReleasedNew",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on-released-new.yaml",
			"testdata/wildcard-sni-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/outside"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/all-sni"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/subset"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/dot-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/fqdn-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService egress-cfg/scoped-cr"},
		},
	},
	{
		// The flag comes from a ConfigMap the analyzer cannot read: unknown, so no warning.
		name: "wildcardSNIGatewayFlagFromConfigMap",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-valuefrom.yaml",
			"testdata/wildcard-sni-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{},
	},
	{
		// The gateway pod uses revision tag "prod", which points to the analyzed default revision.
		name: "wildcardSNIGatewayRevisionTag",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-gateway-tag.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-egress/tag"},
		},
	},
	{
		name: "wildcardSNIWaypointClassBinding",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-waypoint-class-binding.yaml",
		},
		analyzer: &virtualservice.WildcardSNIWaypointAnalyzer{},
		expected: []message{
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService app-class/class-bound"},
		},
	},
	{
		// The waypoint check does not depend on gateway wildcard TLS support.
		name: "wildcardSNIWaypointReleasedOld",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on-released-old.yaml",
			"testdata/wildcard-sni-waypoint.yaml",
		},
		analyzer: &virtualservice.WildcardSNIWaypointAnalyzer{},
		expected: []message{
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/narrow"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/narrow"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb-ns/by-namespace"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService app-x/cross-se-ns"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService egress-wp/cross-wp-ns"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService app-sel/selected"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService app-bind/bind-all"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService app-bind/bind-badport"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/other-backend"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/exact-source-labels"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/exact-source-namespace"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/wildcard-and-own"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/broader-own"},
		},
	},
	{
		name: "wildcardSNITLSRouteGateway",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-tlsroute-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "TLSRoute egress/t-c"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "TLSRoute egress/t-c2"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "TLSRoute egress/t-e"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "TLSRoute app/t-g"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "TLSRoute egress/t-i"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "TLSRoute egress/t-l"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "TLSRoute app-sel/t-sel"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "TLSRoute egress/t-no-hostnames"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "TLSRoute egress/t-other-kind"},
		},
	},
	{
		// defaultVirtualServiceExportTo ["."] hides the VirtualServices that istiod creates in app and app-sel from the
		// gateway pods in egress.
		name:           "wildcardSNITLSRouteGatewayVirtualServiceExportTo",
		meshConfigFile: "testdata/wildcard-sni-mesh-vs-exportto-local.yaml",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-tlsroute-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "TLSRoute egress/t-c"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "TLSRoute egress/t-c2"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "TLSRoute egress/t-e"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "TLSRoute egress/t-i"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "TLSRoute egress/t-l"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "TLSRoute egress/t-no-hostnames"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "TLSRoute egress/t-other-kind"},
		},
	},
	{
		// Only a canary istiod is analyzed. A Gateway without an istio.io/rev label in a namespace with
		// istio.io/rev=canary is served by it; without a Namespace object the revision comes from the Gateway labels.
		name: "wildcardSNITLSRouteGatewayCanaryOnly",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on-canary-only.yaml",
			"testdata/wildcard-sni-tlsroute-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "TLSRoute egress/t-canary"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "TLSRoute egress-rev/t-ns-rev"},
		},
	},
	{
		name: "wildcardSNITLSRouteGatewayFlagOff",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-off.yaml",
			"testdata/wildcard-sni-tlsroute-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{},
	},
	{
		name: "wildcardSNITLSRouteWaypoint",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-tlsroute-waypoint.yaml",
		},
		analyzer: &virtualservice.WildcardSNIWaypointAnalyzer{},
		expected: []message{
			{msg.WaypointWildcardSNIMatchIgnored, "TLSRoute amb-t/w-narrow"},
			{msg.WaypointWildcardSNIMatchIgnored, "TLSRoute amb-t/w-wider"},
			{msg.WaypointWildcardSNIMatchIgnored, "TLSRoute amb-t/w-two"},
			{msg.WaypointWildcardSNIMatchIgnored, "TLSRoute amb-t/w-none-match"},
			{msg.WaypointWildcardSNIMatchIgnored, "TLSRoute amb-t2/w-cross"},
			{msg.WaypointWildcardSNIMatchIgnored, "TLSRoute amb-t/w-no-hostnames-overlap"},
			{msg.WaypointWildcardSNIMatchIgnored, "TLSRoute amb-t/w-no-hostnames-overlap"},
		},
	},
	{
		// A policy NAMESPACE for vis=ns: only ns-t-se clients get it.wikitls.example, so that route warns.
		// serviceEntryVisibility is set, so only same-namespace waypoints are checked.
		name:           "wildcardSNITLSRouteWaypointServiceEntryVisibilityPolicy",
		meshConfigFile: "testdata/wildcard-sni-mesh-se-visibility-policy.yaml",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-tlsroute-waypoint.yaml",
		},
		analyzer: &virtualservice.WildcardSNIWaypointAnalyzer{},
		expected: []message{
			{msg.WaypointWildcardSNIMatchIgnored, "TLSRoute amb-t/w-narrow"},
			{msg.WaypointWildcardSNIMatchIgnored, "TLSRoute amb-t/w-wider"},
			{msg.WaypointWildcardSNIMatchIgnored, "TLSRoute amb-t/w-two"},
			{msg.WaypointWildcardSNIMatchIgnored, "TLSRoute amb-t/w-none-match"},
			{msg.WaypointWildcardSNIMatchIgnored, "TLSRoute amb-t/w-no-hostnames-overlap"},
			{msg.WaypointWildcardSNIMatchIgnored, "TLSRoute amb-t/w-no-hostnames-overlap"},
			{msg.WaypointWildcardSNIMatchIgnored, "TLSRoute amb-t/w-own-se-namespace"},
		},
	},
	{
		// defaultVirtualServiceExportTo ["."] hides the VirtualService that istiod creates in amb-t2 from the amb-t waypoint.
		name:           "wildcardSNITLSRouteWaypointVirtualServiceExportTo",
		meshConfigFile: "testdata/wildcard-sni-mesh-vs-exportto-local.yaml",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-tlsroute-waypoint.yaml",
		},
		analyzer: &virtualservice.WildcardSNIWaypointAnalyzer{},
		expected: []message{
			{msg.WaypointWildcardSNIMatchIgnored, "TLSRoute amb-t/w-narrow"},
			{msg.WaypointWildcardSNIMatchIgnored, "TLSRoute amb-t/w-wider"},
			{msg.WaypointWildcardSNIMatchIgnored, "TLSRoute amb-t/w-two"},
			{msg.WaypointWildcardSNIMatchIgnored, "TLSRoute amb-t/w-none-match"},
			{msg.WaypointWildcardSNIMatchIgnored, "TLSRoute amb-t/w-no-hostnames-overlap"},
			{msg.WaypointWildcardSNIMatchIgnored, "TLSRoute amb-t/w-no-hostnames-overlap"},
		},
	},
	{
		name: "wildcardSNIWaypoint",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-waypoint.yaml",
		},
		analyzer: &virtualservice.WildcardSNIWaypointAnalyzer{},
		expected: []message{
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/narrow"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/narrow"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb-ns/by-namespace"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService app-x/cross-se-ns"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService egress-wp/cross-wp-ns"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService app-sel/selected"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService app-bind/bind-all"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService app-bind/bind-badport"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/other-backend"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/exact-source-labels"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/exact-source-namespace"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/wildcard-and-own"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/broader-own"},
		},
	},
	{
		// istiod picks TLS routes for each port on its own, so an exact-host match on one port does not hide
		// ignored matches on another port.
		name: "wildcardSNIWaypointPerPort",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-waypoint-ports.yaml",
		},
		analyzer: &virtualservice.WildcardSNIWaypointAnalyzer{},
		expected: []message{
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb-p/split-ports"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb-p/any-port-narrow"},
		},
	},
	{
		// serviceEntryVisibility may refuse cross-namespace waypoints, so only same-namespace ones are checked. With
		// NAMESPACE visibility, ztunnel shows de, es and it.wikipedia.org only to clients in their own namespaces, so
		// those matches warn. fr.wikipedia.org is in amb, as the wildcard ServiceEntry: no warning.
		name:           "wildcardSNIWaypointServiceEntryVisibility",
		meshConfigFile: "testdata/wildcard-sni-mesh-se-visibility.yaml",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-waypoint.yaml",
		},
		analyzer: &virtualservice.WildcardSNIWaypointAnalyzer{},
		expected: []message{
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/narrow"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/narrow"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb-ns/by-namespace"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/other-backend"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/exact-source-labels"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/exact-source-namespace"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/wildcard-and-own"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/broader-own"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/own-se-other-namespace"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/own-se-none"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/own-se-namespace"},
		},
	},
	{
		// A policy NONE for namespaces labeled vis=none: ztunnel does not get es.wikipedia.org, so that match warns. A
		// policy NAMESPACE for vis=ns: only ns-se clients get it.wikipedia.org, so that match warns too.
		// serviceEntryVisibility is set, so only same-namespace waypoints are checked.
		name:           "wildcardSNIWaypointServiceEntryVisibilityPolicy",
		meshConfigFile: "testdata/wildcard-sni-mesh-se-visibility-policy.yaml",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-waypoint.yaml",
		},
		analyzer: &virtualservice.WildcardSNIWaypointAnalyzer{},
		expected: []message{
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/narrow"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/narrow"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb-ns/by-namespace"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/other-backend"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/exact-source-labels"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/exact-source-namespace"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/wildcard-and-own"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/broader-own"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/own-se-none"},
			{msg.WaypointWildcardSNIMatchIgnored, "VirtualService amb/own-se-namespace"},
		},
	},
	{
		// Visibility NONE: istiod does not configure the ServiceEntries, so no waypoint uses them.
		name:           "wildcardSNIWaypointServiceEntryVisibilityNone",
		meshConfigFile: "testdata/wildcard-sni-mesh-se-visibility-none.yaml",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-waypoint.yaml",
		},
		analyzer: &virtualservice.WildcardSNIWaypointAnalyzer{},
		expected: []message{},
	},
	{
		name: "wildcardSNIGatewayFlagOff",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-off.yaml",
			"testdata/wildcard-sni-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{},
	},
	{
		name: "wildcardSNIWaypointFlagOff",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-off.yaml",
			"testdata/wildcard-sni-waypoint.yaml",
		},
		analyzer: &virtualservice.WildcardSNIWaypointAnalyzer{},
		expected: []message{},
	},
	{
		// Another istiod revision without the flag: the flag state of each proxy is unknown.
		name: "wildcardSNIGatewayRevisionWithoutFlag",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-istiod-canary.yaml",
			"testdata/wildcard-sni-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{},
	},
	{
		name: "wildcardSNIWaypointRevisionWithoutFlag",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-istiod-canary.yaml",
			"testdata/wildcard-sni-waypoint.yaml",
		},
		analyzer: &virtualservice.WildcardSNIWaypointAnalyzer{},
		expected: []message{},
	},
	{
		name: "wildcardSNIGatewayNoIstiod",
		inputFiles: []string{
			"testdata/wildcard-sni-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{},
	},
	{
		name: "wildcardSNIWaypointNoIstiod",
		inputFiles: []string{
			"testdata/wildcard-sni-waypoint.yaml",
		},
		analyzer: &virtualservice.WildcardSNIWaypointAnalyzer{},
		expected: []message{},
	},
	{
		name: "wildcardSNIGatewayOtherNamespace",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-gateway-other-namespace.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/other-namespace"},
		},
	},
	{
		// defaultServiceExportTo ["."] hides the egress2 ServiceEntry from the istio-system gateway pod.
		name:           "wildcardSNIGatewayMeshDefaultExportTo",
		meshConfigFile: "testdata/wildcard-sni-mesh-exportto-local.yaml",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-gateway-other-namespace.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{},
	},
	{
		// serviceEntryVisibility with applyToSidecars limits the egress2 ServiceEntry to its own namespace, so the
		// istio-system gateway pod does not see it.
		name:           "wildcardSNIGatewayServiceEntryVisibility",
		meshConfigFile: "testdata/wildcard-sni-mesh-se-visibility-sidecars.yaml",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-gateway-other-namespace.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{},
	},
	{
		// The same setting keeps ServiceEntries in the gateway pod namespace visible.
		name:           "wildcardSNIGatewayServiceEntryVisibilitySameNamespace",
		meshConfigFile: "testdata/wildcard-sni-mesh-se-visibility-sidecars.yaml",
		inputFiles: []string{
			"testdata/wildcard-sni-istiod-on.yaml",
			"testdata/wildcard-sni-gateway.yaml",
		},
		analyzer: &virtualservice.WildcardSNIGatewayAnalyzer{},
		expected: []message{
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/outside"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/all-sni"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/subset"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/dot-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService istio-system/fqdn-gateway"},
			{msg.GatewayWildcardSNIHostsNotUnderHost, "VirtualService egress-cfg/scoped-cr"},
		},
	},
}

// TestWaypointWildcardSNIIgnoredPorts checks that IST0180 names the ports where the waypoint ignores the rule, since
// istiod picks TLS routes for each port on its own.
func TestWaypointWildcardSNIIgnoredPorts(t *testing.T) {
	cases := []struct {
		name       string
		inputFiles []string
		want       map[string]string
	}{
		{
			name:       "VirtualService",
			inputFiles: []string{"testdata/wildcard-sni-istiod-on.yaml", "testdata/wildcard-sni-waypoint-ports.yaml"},
			want: map[string]string{
				"VirtualService amb-p/split-ports":     "ignores TLS rule 0 on ports [8443].",
				"VirtualService amb-p/any-port-narrow": "ignores TLS rule 0 on ports [8443].",
			},
		},
		{
			name:       "TLSRoute",
			inputFiles: []string{"testdata/wildcard-sni-istiod-on.yaml", "testdata/wildcard-sni-tlsroute-waypoint.yaml"},
			want: map[string]string{
				"TLSRoute amb-t/w-narrow": "on ports [443].",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sa, err := setupAnalyzerForCase(testCase{
				name:       tc.name,
				inputFiles: tc.inputFiles,
				analyzer:   &virtualservice.WildcardSNIWaypointAnalyzer{},
			}, func(config.GroupVersionKind) {})
			if err != nil {
				t.Fatal(err)
			}
			result, err := runAnalyzer(sa)
			if err != nil {
				t.Fatal(err)
			}
			for origin, want := range tc.want {
				found := false
				for _, m := range result.Messages {
					if m.Resource != nil && m.Resource.Origin.FriendlyName() == origin {
						found = true
						if !strings.Contains(m.String(), want) {
							t.Errorf("%s: message %q does not contain %q", origin, m.String(), want)
						}
					}
				}
				if !found {
					t.Errorf("%s: no message", origin)
				}
			}
		})
	}
}

// TestWildcardSNIMessageText checks that the IST0179 and IST0180 texts say what istiod does: the gateway skips one
// match of a rule, and the waypoint needs SNI hosts exactly equal to the ServiceEntry host, whether the rule's hosts
// are narrower, wider or more than one.
func TestWildcardSNIMessageText(t *testing.T) {
	cases := []struct {
		name       string
		inputFiles []string
		analyzer   analysis.Analyzer
		want       map[string]string
	}{
		{
			name:       "gateway",
			inputFiles: []string{"testdata/wildcard-sni-istiod-on.yaml", "testdata/wildcard-sni-gateway.yaml"},
			analyzer:   &virtualservice.WildcardSNIGatewayAnalyzer{},
			want: map[string]string{
				"VirtualService istio-system/outside": "ignores a match in TLS rule 0: SNI hosts [en.wikipedia.org www.google.com] " +
					"must all be under *.wikipedia.org. Connections that only this match covers fail. " +
					"To route other hosts, give them their own ServiceEntry.",
			},
		},
		{
			name:       "waypoint",
			inputFiles: []string{"testdata/wildcard-sni-istiod-on.yaml", "testdata/wildcard-sni-tlsroute-waypoint.yaml"},
			analyzer:   &virtualservice.WildcardSNIWaypointAnalyzer{},
			want: map[string]string{
				"TLSRoute amb-t/w-narrow": "A waypoint uses a TLS match only if its SNI hosts are exactly [*.wikitls.example], " +
					"and this rule has [en.wikitls.example]. To route only some hosts, give them their own ServiceEntry.",
				"TLSRoute amb-t/w-wider":                "exactly [*.wikitls.example], and this rule has [*.example].",
				"TLSRoute amb-t/w-none-match":           "and this rule has [api.unrelated.example www.unrelated.example].",
				"TLSRoute amb-t/w-no-hostnames-overlap": "and this rule has [*.overlap.example *.sub.overlap.example].",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sa, err := setupAnalyzerForCase(testCase{name: tc.name, inputFiles: tc.inputFiles, analyzer: tc.analyzer}, func(config.GroupVersionKind) {})
			if err != nil {
				t.Fatal(err)
			}
			result, err := runAnalyzer(sa)
			if err != nil {
				t.Fatal(err)
			}
			for origin, want := range tc.want {
				found := false
				for _, m := range result.Messages {
					if m.Resource != nil && m.Resource.Origin.FriendlyName() == origin {
						found = true
						if !strings.Contains(m.String(), want) {
							t.Errorf("%s: message %q does not contain %q", origin, m.String(), want)
						}
					}
				}
				if !found {
					t.Errorf("%s: no message", origin)
				}
			}
		})
	}
}
