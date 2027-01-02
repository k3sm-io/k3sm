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

package policy

import (
	"context"
	"fmt"
	"strings"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	helmv1 "k3sm.io/apis/helm/v1"
	runtimev1 "k3sm.io/apis/runtime/v1"
)

const (
	// podBoundsLabel marks a namespace whose Pods, Services and Secrets are bounded. The
	// bindings select on the key alone, so a value nobody expected is bounded too.
	podBoundsLabel = "k3sm.io/pod-bounds"

	// requireSignatureLabel, on a namespace that carries podBoundsLabel, asks for
	// signed start programs. The rules read the key alone, as the bindings do.
	requireSignatureLabel = "k3sm.io/require-signature"

	namespacePodBoundsPolicyName      = "k3sm-namespace-pod-bounds"
	namespacePodBoundsBindingName     = "k3sm-namespace-pod-bounds-binding"
	namespaceServiceBoundsPolicyName  = "k3sm-namespace-service-bounds"
	namespaceServiceBoundsBindingName = "k3sm-namespace-service-bounds-binding"
	namespaceIngressBoundsPolicyName  = "k3sm-namespace-ingress-bounds"
	namespaceIngressBoundsBindingName = "k3sm-namespace-ingress-bounds-binding"
	namespaceChartBoundsPolicyName    = "k3sm-namespace-chart-bounds"
	namespaceChartBoundsBindingName   = "k3sm-namespace-chart-bounds-binding"
	namespaceSecretBoundsPolicyName   = "k3sm-namespace-secret-bounds"
	namespaceSecretBoundsBindingName  = "k3sm-namespace-secret-bounds-binding"
	namespaceTokenBoundsPolicyName    = "k3sm-namespace-token-bounds"
	namespaceTokenBoundsBindingName   = "k3sm-namespace-token-bounds-binding"

	// maxBoundedTokenSeconds is the longest lifetime a request for a ServiceAccount's
	// token may name in a bounded namespace: one day.
	maxBoundedTokenSeconds = 24 * 60 * 60

	// extendedTokenSeconds is the one lifetime the apiserver does not take as asked: it
	// issues a token that is bound to a Pod and meant for the apiserver for a year instead.
	// It is WarnOnlyBoundTokenExpirationSeconds of k8s.io/kubernetes/pkg/serviceaccount.
	extendedTokenSeconds = 60*60 + 7

	// nodesGroup is the group every node authenticates in.
	nodesGroup = "system:nodes"

	// namespacePodBoundsRequestCondition names the pod policy's match condition.
	namespacePodBoundsRequestCondition = "create-debug-or-image-or-annotation-edit"

	// dyldInsertLibrariesAnnotation is dyldInsertAnnotation of
	// pkg/provider/translate.go, written out again because this package does not
	// import the provider.
	dyldInsertLibrariesAnnotation = "k3sm.io/dyld-insert-libraries"

	// configSourceAnnotation and configMirrorAnnotation mark a static Pod and its
	// mirror. A node takes a Pod that carries either for a critical one, which it admits
	// under any pressure and never evicts. They are configSourceAnnotationKey and
	// configMirrorAnnotationKey of pkg/provider/eviction.go, written out again for the
	// same reason.
	configSourceAnnotation = "kubernetes.io/config.source"
	configMirrorAnnotation = "kubernetes.io/config.mirror"
)

// namespaceBound is one rule of a namespace bounds policy.
type namespaceBound struct {
	// id is stable: "P1" to "P11" for a Pod, "S1" to "S4" for a Service, "E1" for an
	// EndpointSlice, "I1" for an Ingress, "H1" for a Helm chart object, "K1" and "K2" for a
	// Secret, "K3" and "K4" for a token request. There is no P6:
	// EnsureNoForeignUserAdmission already refuses a foreign user in every namespace.
	id string
	// validation is the rule as provisioned.
	validation admissionregistrationv1.Validation
	// judge is the same rule in Go. Only a rule of namespacePodBounds has one.
	judge podJudge
}

// newNamespaceBound builds a rule. message is the text when messageExpression is
// empty or cannot render.
func newNamespaceBound(id, expression, message, messageExpression string) namespaceBound {
	return namespaceBound{id: id, validation: admissionregistrationv1.Validation{
		Expression:        expression,
		Message:           message,
		MessageExpression: messageExpression,
		Reason:            reasonInvalid(),
	}}
}

// newNamespacePodBound builds a rule of namespacePodBounds: the CEL that the apiserver
// evaluates, and judge, which must refuse what the CEL refuses on a CREATE.
func newNamespacePodBound(id string, judge podJudge, expression, message, messageExpression string) namespaceBound {
	b := newNamespaceBound(id, expression, message, messageExpression)
	b.judge = judge
	return b
}

// containerImagesExpr renders the CEL list of the images of object's containers and init
// containers. object, a CEL expression, must not be null.
func containerImagesExpr(object string) string {
	return fmt.Sprintf("(%[1]s.spec.containers + (has(%[1]s.spec.initContainers) ? %[1]s.spec.initContainers : [])).map(c, has(c.image) ? c.image : '')", object)
}

// namespacePodBoundsMatchConditions keeps a Pod UPDATE out of evaluation unless it
// changes an image or an annotation, so a finalizer, label or owner write on a Pod
// stored before its namespace was marked is never refused.
//
// The expression spells everything out because a match condition cannot read the
// policy's variables: the apiserver refuses to store a policy whose condition does. It
// gives a match condition no namespaceObject either.
func namespacePodBoundsMatchConditions() []admissionregistrationv1.MatchCondition {
	annotations := func(object string) string {
		return fmt.Sprintf("(has(%[1]s.metadata.annotations) ? %[1]s.metadata.annotations : {})", object)
	}
	return []admissionregistrationv1.MatchCondition{{
		Name: namespacePodBoundsRequestCondition,
		Expression: strings.Join([]string{
			"request.operation != 'UPDATE'",
			// request.subResource is absent, not empty, on a request to the pod itself.
			"(has(request.subResource) && request.subResource == 'ephemeralcontainers')",
			containerImagesExpr("object") + " != " + containerImagesExpr("oldObject"),
			annotations("object") + " != " + annotations("oldObject"),
		}, " || "),
	}}
}

// namespaceRequiresSignatureExpr renders the CEL that is true when the request's
// namespace asks for signed start programs. A validation and a mutation can read it, a
// match condition cannot.
func namespaceRequiresSignatureExpr() string {
	return fmt.Sprintf("has(namespaceObject.metadata.labels) && '%s' in namespaceObject.metadata.labels", requireSignatureLabel)
}

// refusedAnnotationKeys returns the Pod annotations a bounded namespace refuses, in the
// order in which P8 names them.
func refusedAnnotationKeys() []string {
	return []string{
		runtimev1.AnnotationXcodeToolchain,
		dyldInsertLibrariesAnnotation,
		runtimev1.AnnotationInternetEgress,
		configSourceAnnotation,
		configMirrorAnnotation,
	}
}

// refusedAnnotationKeysExpr renders refusedAnnotationKeys as a CEL list.
func refusedAnnotationKeysExpr() string {
	return "['" + strings.Join(refusedAnnotationKeys(), "', '") + "']"
}

// namespacePodBoundsVariables returns the variables the pod rules read, in
// dependency order.
func namespacePodBoundsVariables() []admissionregistrationv1.Variable {
	return []admissionregistrationv1.Variable{
		{Name: "isCreate", Expression: "request.operation == 'CREATE'"},
		{Name: "isEphemeralUpdate", Expression: "has(request.subResource) && request.subResource == 'ephemeralcontainers'"},
		{Name: "isStatusUpdate", Expression: "has(request.subResource) && request.subResource == 'status'"},
		{Name: "signed", Expression: namespaceRequiresSignatureExpr()},
		{Name: "containers", Expression: "object.spec.containers" +
			" + (has(object.spec.initContainers) ? object.spec.initContainers : [])" +
			" + (has(object.spec.ephemeralContainers) ? object.spec.ephemeralContainers : [])"},
		{Name: "images", Expression: "variables.containers.map(c, has(c.image) ? c.image : '')"},
		{Name: "volumes", Expression: "has(object.spec.volumes) ? object.spec.volumes : []"},
		{Name: "otherSources", Expression: "variables.volumes.filter(v, !has(v.configMap) && !has(v.secret) && !has(v.emptyDir) && !has(v.downwardAPI) && !has(v.projected) && !has(v.persistentVolumeClaim) && !has(v.hostPath)).map(v, v.name)"},
		{Name: "runtimeClass", Expression: "has(object.spec.runtimeClassName) ? object.spec.runtimeClassName : ''"},
		// A status write is held only to the keys it adds or gives another value: the
		// node writes the status of a Pod stored before the mark, keys included.
		{Name: "refusedAnnotations", Expression: refusedAnnotationKeysExpr() +
			".filter(k, has(object.metadata.annotations) && k in object.metadata.annotations" +
			" && !(variables.isStatusUpdate && has(oldObject.metadata.annotations) && k in oldObject.metadata.annotations" +
			" && oldObject.metadata.annotations[k] == object.metadata.annotations[k]))"},
	}
}

// namespacePodBounds returns the pod rules in order. The apiserver reports the first
// rule that refuses.
//
// P1 and P11 are the only rules on a hostPath volume, which P2 leaves to them. They admit
// a directory on a Pod that carries the bounds stamp and selects the nodes that enforce
// it, and no more than that: such a node mounts it only if a share its admin made names
// the namespace. Any other Pod is refused, because a node that does not know the stamp, or
// does not see it, gives the Pod the node-wide shares too. P1 says nothing of a Pod
// that names its node, which D4 refuses: its judge reads stored Pods, and they all do.
//
// P1 to P9 and P11 judge Pod CREATE, except that P8 also judges an UPDATE of the Pod and
// of its status, which can write annotations too. P10 judges every request but a status
// write, because an image edit and an ephemeral container each start a new program.
//
// Each rule also has its judge, which PodBoundRefusals runs on a stored Pod.
func namespacePodBounds() []namespaceBound {
	falseOrUnset := func(field string) string {
		return fmt.Sprintf("(!has(object.spec.%[1]s) || !object.spec.%[1]s)", field)
	}
	return []namespaceBound{
		newNamespacePodBound("P1", judgeHostPath, onCreate("!variables.volumes.exists(v, has(v.hostPath)) || "+
			"("+annotationIsExpr("object", boundsStampAnnotation, boundsStampVersion)+" && "+selectsNodesExpr("object", boundsCapableLabel, boundsCapableValue)+")"),
			"this namespace has pod bounds: a hostPath volume is refused on a pod without the bounds stamp and its node selector", ""),
		newNamespacePodBound("P2", judgeVolumeSources, onCreate("variables.otherSources.size() == 0"),
			"this namespace has pod bounds: a volume uses a source that is refused here",
			`"this namespace has pod bounds: volume " + variables.otherSources[0] + " uses a source that is refused here"`),
		newNamespacePodBound("P3", judgeHostNamespaces, onCreate("("+falseOrUnset("hostNetwork")+" && "+falseOrUnset("hostPID")+" && "+falseOrUnset("hostIPC")+")"),
			"this namespace has pod bounds: hostNetwork, hostPID and hostIPC are refused", ""),
		newNamespacePodBound("P4", judgeHostPorts, onCreate("!variables.containers.exists(c, has(c.ports) && c.ports.exists(p, has(p.hostPort) && p.hostPort != 0))"),
			"this namespace has pod bounds: hostPort is refused", ""),
		newNamespacePodBound("P5", judgeRuntimeClass, onCreate(fmt.Sprintf("variables.runtimeClass == '' || (!variables.signed && variables.runtimeClass == '%s')", runtimev1.HandlerVM)),
			"this namespace has pod bounds: this runtimeClassName is refused",
			`variables.signed ? "this namespace requires signed start programs: a RuntimeClass is refused" : "this namespace has pod bounds: runtimeClassName " + variables.runtimeClass + " is refused"`),
		newNamespacePodBound("P7", judgeTokenVolumes, onCreate("!variables.volumes.exists(v, has(v.projected) && has(v.projected.sources) && v.projected.sources.exists(s, has(s.serviceAccountToken)))"),
			"this namespace has pod bounds: an API token is refused; set automountServiceAccountToken: false on the Pod or on its ServiceAccount", ""),
		newNamespacePodBound("P8", judgeAnnotations, "variables.isEphemeralUpdate || variables.refusedAnnotations.size() == 0",
			"this namespace has pod bounds: an annotation on this Pod is refused",
			`"this namespace has pod bounds: annotation " + variables.refusedAnnotations[0] + " is refused"`),
		newNamespacePodBound("P9", judgePriorityClass, onCreate("!has(object.spec.priorityClassName) || !object.spec.priorityClassName.startsWith('system-')"),
			"this namespace has pod bounds: system priority classes are refused", ""),
		newNamespacePodBound("P10", judgeImages, fmt.Sprintf("variables.isStatusUpdate || !variables.signed || !variables.images.exists(i, i == '' || i == '%s' || i.startsWith('/'))", vmPodFitNativeImage),
			"this namespace requires signed start programs: a host binary image is refused", ""),
		newNamespacePodBound("P11", judgeHostPathType, onCreate("!variables.volumes.exists(v, has(v.hostPath) && has(v.hostPath.type) && !(v.hostPath.type in ['', 'Directory']))"),
			"this namespace has pod bounds: a hostPath volume must be a directory", ""),
	}
}

// namespaceServiceBoundsVariables returns the variables the Service rules read.
func namespaceServiceBoundsVariables() []admissionregistrationv1.Variable {
	return []admissionregistrationv1.Variable{
		// The Service has listeners outside the cluster, one for each of its ports.
		{Name: "publishes", Expression: "(has(object.spec.type) && object.spec.type in ['LoadBalancer', 'NodePort'])" +
			" || (has(object.spec.externalIPs) && object.spec.externalIPs.size() > 0)"},
		{Name: "ports", Expression: "has(object.spec.ports) ? object.spec.ports : []"},
		{Name: "oldPorts", Expression: "oldObject != null && has(oldObject.spec.ports) ? oldObject.spec.ports : []"},
	}
}

// namespaceServiceBounds returns the Service rules in order. They judge CREATE and
// UPDATE, and an UPDATE may keep what the stored Service already publishes but add
// nothing: the type may stay as it is, an external IP may stay or go, and so may a port.
// A Service that is older than its namespace's mark can still lose a finalizer or take
// an annotation. Its selector and target ports are not judged here, so a rollout can
// still move it to other Pods; namespaceServicePortsRules judges its target ports, and
// refuses only the control-plane ports of a node.
func namespaceServiceBounds() []namespaceBound {
	protocol := func(port string) string { return fmt.Sprintf("(has(%[1]s.protocol) ? %[1]s.protocol : 'TCP')", port) }
	nodePort := func(port string) string { return fmt.Sprintf("(has(%[1]s.nodePort) ? %[1]s.nodePort : 0)", port) }
	return []namespaceBound{
		newNamespaceBound("S1", "!has(object.spec.type) || !(object.spec.type in ['LoadBalancer', 'NodePort'])"+
			" || (request.operation == 'UPDATE' && has(oldObject.spec.type) && oldObject.spec.type == object.spec.type)",
			"this namespace has pod bounds: Services of type LoadBalancer and NodePort are refused", ""),
		newNamespaceBound("S2", "!has(object.spec.externalIPs) || object.spec.externalIPs.all(ip, "+
			"request.operation == 'UPDATE' && has(oldObject.spec.externalIPs) && ip in oldObject.spec.externalIPs)",
			"this namespace has pod bounds: externalIPs are refused", ""),
		// Equal lists are admitted first, so a metadata write on a Service with very many
		// ports does not pay for the comparison of each with each.
		newNamespaceBound("S3", "request.operation != 'UPDATE' || !variables.publishes || variables.ports == variables.oldPorts"+
			" || variables.ports.all(p, variables.oldPorts.exists(o, o.port == p.port"+
			" && "+protocol("o")+" == "+protocol("p")+" && "+nodePort("o")+" == "+nodePort("p")+"))",
			"this namespace has pod bounds: a Service that publishes outside the cluster can take no new port", ""),
	}
}

// namespaceIngressBounds returns the Ingress rule: none is created, and a stored one
// takes only metadata writes, so its finalizers can still be removed.
func namespaceIngressBounds() []namespaceBound {
	return []namespaceBound{
		newNamespaceBound("I1", "request.operation == 'UPDATE' && object.spec == oldObject.spec",
			"this namespace has pod bounds: an Ingress is refused", ""),
	}
}

// namespaceChartBounds returns the rule on the Helm chart objects, which refuses every
// request the policy matches. The helm controller binds a ServiceAccount in a chart's
// namespace to cluster-admin before it runs the install, so whoever can use that
// account could remove the mark. The install itself would be refused here in any case:
// its Pod mounts an API token.
func namespaceChartBounds() []namespaceBound {
	return []namespaceBound{
		newNamespaceBound("H1", "false",
			"this namespace has pod bounds: HelmChart and HelmChartConfig are refused", ""),
	}
}

// namespaceSecretBoundsVariables returns the variables the Secret rules read.
func namespaceSecretBoundsVariables() []admissionregistrationv1.Variable {
	isToken := func(object string) string {
		return fmt.Sprintf("has(%[1]s.type) && %[1]s.type == '%[2]s'", object, corev1.SecretTypeServiceAccountToken)
	}
	return []admissionregistrationv1.Variable{
		{Name: "isToken", Expression: isToken("object")},
		{Name: "wasToken", Expression: "oldObject != null && " + isToken("oldObject")},
		{Name: "annotations", Expression: "has(object.metadata.annotations) ? object.metadata.annotations : {}"},
		{Name: "oldAnnotations", Expression: "oldObject != null && has(oldObject.metadata.annotations) ? oldObject.metadata.annotations : {}"},
	}
}

// namespaceSecretBounds returns the Secret rules in order. The token controller fills a
// Secret of the token type with an API token that does not expire, for the ServiceAccount
// its annotations name, and a Pod can mount it as a plain Secret volume. No such Secret
// is created, and a stored one keeps its ServiceAccount; every other write to a stored
// one passes, so it can still be finalized and deleted. The apiserver itself refuses a
// change of a Secret's type, and K1 keeps that should it ever be relaxed.
func namespaceSecretBounds() []namespaceBound {
	return []namespaceBound{
		newNamespaceBound("K1", "!variables.isToken || (request.operation == 'UPDATE' && variables.wasToken)",
			"this namespace has pod bounds: a ServiceAccount token Secret is refused", ""),
		newNamespaceBound("K2", fmt.Sprintf("!variables.isToken || !variables.wasToken || ['%s', '%s'].all(k, "+
			"(k in variables.annotations) == (k in variables.oldAnnotations)"+
			" && (!(k in variables.annotations) || variables.annotations[k] == variables.oldAnnotations[k]))",
			corev1.ServiceAccountNameKey, corev1.ServiceAccountUIDKey),
			"this namespace has pod bounds: the ServiceAccount of a token Secret cannot be changed", ""),
	}
}

// namespaceTokenBounds returns the rules on a request for a ServiceAccount's token. The
// apiserver sets no maximum lifetime of its own, since one would clamp every projected
// token in the cluster. A request that names no lifetime is admitted: the apiserver gives
// it one hour, and does so before admission, but the field is null in an object that skipped
// that default.
//
// K4 refuses the request the apiserver would answer with a token of a year, which K3 sees
// as one of an hour. A node is exempt: it sends that request for the token that the
// apiserver adds to a Pod, and P7 leaves only the Pods older than the mark with one. An
// unbound request is admitted, since its token is not extended; its boundObjectRef is null,
// not absent, so K4 tests for both.
func namespaceTokenBounds() []namespaceBound {
	return []namespaceBound{
		newNamespaceBound("K3", fmt.Sprintf("!has(object.spec.expirationSeconds) || object.spec.expirationSeconds == null || object.spec.expirationSeconds <= %d", maxBoundedTokenSeconds),
			fmt.Sprintf("this namespace has pod bounds: a ServiceAccount token may be requested for at most %d seconds", maxBoundedTokenSeconds), ""),
		newNamespaceBound("K4", fmt.Sprintf("!has(object.spec.expirationSeconds) || object.spec.expirationSeconds != %d"+
			" || !has(object.spec.boundObjectRef) || object.spec.boundObjectRef == null"+
			" || !has(object.spec.boundObjectRef.kind) || object.spec.boundObjectRef.kind != 'Pod'"+
			" || (has(request.userInfo.groups) && '%s' in request.userInfo.groups)", extendedTokenSeconds, nodesGroup),
			fmt.Sprintf("this namespace has pod bounds: a ServiceAccount token bound to a Pod cannot be requested for exactly %d seconds, which the apiserver extends to a year", extendedTokenSeconds), ""),
	}
}

// ProvisionNamespaceBounds idempotently provisions the six ValidatingAdmissionPolicies
// that bound a namespace labelled k3sm.io/pod-bounds, each with its binding. In such a
// namespace a Pod that asks for a listed grant of the host is refused, and so is a
// Service that publishes outside the cluster, an Ingress, a Helm chart, a ServiceAccount
// token Secret and a request for a ServiceAccount token that would last more than a day.
// No user, group or ServiceAccount is exempt, but for a node in one token rule (K4). Safe
// to call on every server start (create-or-update; an unchanged spec is not rewritten).
//
// The policies do not depend on each other, so a failure of one does not keep the
// others from being provisioned; the returned error carries them all.
//
// The bounds withhold grants. They are not isolation:
//   - a Pod created before its namespace was marked is not checked again, though an
//     edit of its images or annotations is; this holds for a Pod that has not started
//     yet, too. A Service created before then keeps its type, its external IPs and its
//     ports until they are changed, and can be pointed at other Pods; an Ingress
//     created before then keeps publishing, and a Helm chart keeps its ServiceAccount;
//   - what a Pod can reach on the network is unchanged;
//   - a token Secret created before then can still be mounted as a plain volume, and so
//     can a Secret of another type that somebody copied an API token into;
//   - whoever may request a ServiceAccount's token from the API still gets one, for at
//     most a day, and can ask again. A token issued before then keeps its lifetime. A
//     request bound to a Pod for exactly 3607 seconds, which the apiserver extends to a
//     year, is refused unless a node sends it. A node does so for a Pod created before
//     then, and that token lasts up to a year, or until the Pod is gone;
//   - whoever may impersonate a ServiceAccount of the namespace acts as it with no token;
//   - a Pod created before then with a projected token of more than a day gets no new one,
//     so its token expires;
//   - a PersistentVolume made by a cluster admin can still point at a host path;
//   - a stamped Pod may ask for a directory of the host. Whether it gets it is the node's
//     decision, from the shares its admin made, which admission does not read;
//   - while the stamp-check policy could not be provisioned, a Pod that writes the
//     stamp, the selector and its node by hand is admitted with a hostPath volume, and a
//     node that ignores the stamp gives it any share that admits its namespace;
//   - whoever may create a namespace can use one that is not marked.
func ProvisionNamespaceBounds(ctx context.Context, cs kubernetes.Interface) error {
	return ensureBoundsObjects(ctx, cs, namespaceBoundsObjects())
}

// namespaceBoundsObjects returns the objects of ProvisionNamespaceBounds.
func namespaceBoundsObjects() []boundsObjects {
	create, update := admissionregistrationv1.Create, admissionregistrationv1.Update
	return []boundsObjects{
		newBoundsObjects(namespacePodBoundsPolicyName, namespacePodBoundsBindingName, podBoundsLabel,
			admissionregistrationv1.ValidatingAdmissionPolicySpec{
				MatchConstraints: &admissionregistrationv1.MatchResources{
					ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{
						namespaceBoundsMatch("pods", create, update),
						namespaceBoundsMatch("pods/ephemeralcontainers", update),
						namespaceBoundsMatch("pods/status", update),
					},
				},
				MatchConditions: namespacePodBoundsMatchConditions(),
				Variables:       namespacePodBoundsVariables(),
			}, namespacePodBounds()),
		newBoundsObjects(namespaceServiceBoundsPolicyName, namespaceServiceBoundsBindingName, podBoundsLabel,
			admissionregistrationv1.ValidatingAdmissionPolicySpec{
				MatchConstraints: &admissionregistrationv1.MatchResources{
					ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{
						namespaceBoundsMatch("services", create, update),
					},
				},
				Variables: namespaceServiceBoundsVariables(),
			}, namespaceServiceBounds()),
		newBoundsObjects(namespaceIngressBoundsPolicyName, namespaceIngressBoundsBindingName, podBoundsLabel,
			admissionregistrationv1.ValidatingAdmissionPolicySpec{
				MatchConstraints: &admissionregistrationv1.MatchResources{
					ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{
						namespaceBoundsGroupMatch(networkingv1.GroupName, "ingresses", create, update),
					},
				},
			}, namespaceIngressBounds()),
		newBoundsObjects(namespaceChartBoundsPolicyName, namespaceChartBoundsBindingName, podBoundsLabel,
			admissionregistrationv1.ValidatingAdmissionPolicySpec{
				MatchConstraints: &admissionregistrationv1.MatchResources{
					ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{
						namespaceBoundsGroupMatch(helmv1.GroupName, "helmcharts", create),
						namespaceBoundsGroupMatch(helmv1.GroupName, "helmchartconfigs", create),
					},
				},
			}, namespaceChartBounds()),
		newBoundsObjects(namespaceSecretBoundsPolicyName, namespaceSecretBoundsBindingName, podBoundsLabel,
			admissionregistrationv1.ValidatingAdmissionPolicySpec{
				MatchConstraints: &admissionregistrationv1.MatchResources{
					ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{
						namespaceBoundsMatch("secrets", create, update),
					},
				},
				Variables: namespaceSecretBoundsVariables(),
			}, namespaceSecretBounds()),
		newBoundsObjects(namespaceTokenBoundsPolicyName, namespaceTokenBoundsBindingName, podBoundsLabel,
			admissionregistrationv1.ValidatingAdmissionPolicySpec{
				MatchConstraints: &admissionregistrationv1.MatchResources{
					ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{
						// The object is a TokenRequest of authentication.k8s.io, but the
						// resource it is sent to is in the core group.
						namespaceBoundsMatch("serviceaccounts/token", create),
					},
				},
			}, namespaceTokenBounds()),
	}
}

// namespaceBoundsMatch matches ops on one core-group resource.
func namespaceBoundsMatch(resource string, ops ...admissionregistrationv1.OperationType) admissionregistrationv1.NamedRuleWithOperations {
	return namespaceBoundsGroupMatch("", resource, ops...)
}

// namespaceBoundsGroupMatch matches ops on one resource of the API group, at v1.
func namespaceBoundsGroupMatch(group, resource string, ops ...admissionregistrationv1.OperationType) admissionregistrationv1.NamedRuleWithOperations {
	return admissionregistrationv1.NamedRuleWithOperations{
		RuleWithOperations: admissionregistrationv1.RuleWithOperations{
			Operations: ops,
			Rule: admissionregistrationv1.Rule{
				APIGroups:   []string{group},
				APIVersions: []string{"v1"},
				Resources:   []string{resource},
			},
		},
	}
}

// namespacesLabelled selects the namespaces that carry the label key, whatever its value.
func namespacesLabelled(key string) *admissionregistrationv1.MatchResources {
	return &admissionregistrationv1.MatchResources{
		NamespaceSelector: &metav1.LabelSelector{
			MatchExpressions: []metav1.LabelSelectorRequirement{{
				Key: key, Operator: metav1.LabelSelectorOpExists,
			}},
		},
	}
}

// newBoundsObjects returns one policy, with failurePolicy Fail and the validations of
// bounds, and a Deny binding that selects the namespaces labelled selectLabel, or every
// namespace when selectLabel is empty.
func newBoundsObjects(policyName, bindingName, selectLabel string, spec admissionregistrationv1.ValidatingAdmissionPolicySpec, bounds []namespaceBound) boundsObjects {
	failFail := admissionregistrationv1.Fail
	spec.FailurePolicy = &failFail
	for _, b := range bounds {
		spec.Validations = append(spec.Validations, b.validation)
	}
	policy := &admissionregistrationv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:   policyName,
			Labels: map[string]string{managedLabel: "true"},
		},
		Spec: spec,
	}
	binding := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:   bindingName,
			Labels: map[string]string{managedLabel: "true"},
		},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName:        policyName,
			ValidationActions: []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny},
		},
	}
	if selectLabel != "" {
		binding.Spec.MatchResources = namespacesLabelled(selectLabel)
	}
	return boundsObjects{validating: policy, validatingBinding: binding}
}
