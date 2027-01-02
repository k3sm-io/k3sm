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

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	// boundsStampAnnotation and boundsStampVersion are the Pod annotation, and its only
	// value, that tell a node to deny the Pod the node's own control-plane ports, and to
	// mount it only the host shares that name its namespace. They repeat
	// podBoundsLabel and podBoundsVersion, so that a later version of the mark maps to a
	// stamp of the same version. The node side declares them again, because this package
	// does not import the provider, so a change belongs in both.
	boundsStampAnnotation = "k3sm.io/pod-bounds"
	boundsStampVersion    = "v1"

	// boundsCapableLabel and boundsCapableValue are the Node label that a node which
	// enforces the stamp advertises, and the nodeSelector entry that keeps a stamped Pod
	// off every other node. It is not signatureCapableLabel: a node that carries only that
	// one would run the Pod with the ports open. The value names what the node enforces: a
	// node built before it checked a stamped Pod's host shares says "true", and is given no
	// such Pod. The node side declares both again too.
	boundsCapableLabel = "k3sm.io/pod-bounds-capable"
	boundsCapableValue = "shares"

	// bindBoundedPodsVerb is the verb, on the core namespaces resource and the namespace's
	// name, that lets a client other than the scheduler bind the Pods of a namespace that
	// carries pod bounds. It is not bindSignedPodsVerb: a grant for one kind of namespace
	// must not count in the other. No role is provisioned for it, as for that one.
	bindBoundedPodsVerb = "bind-bounded-pods"

	boundsBindingSenderPolicyName    = "k3sm-namespace-bounds-binding-sender"
	boundsBindingSenderBindingName   = "k3sm-namespace-bounds-binding-sender-binding"
	boundsStampPolicyName            = "k3sm-namespace-bounds-stamp"
	boundsStampBindingName           = "k3sm-namespace-bounds-stamp-binding"
	boundsStampRequiredPolicyName    = "k3sm-namespace-bounds-stamp-required"
	boundsStampRequiredBindingName   = "k3sm-namespace-bounds-stamp-required-binding"
	boundsStampCheckPolicyName       = "k3sm-namespace-bounds-stamp-check"
	boundsStampCheckBindingName      = "k3sm-namespace-bounds-stamp-check-binding"
	boundsStampCheckRequestCondition = "carries-or-carried-the-bounds-stamp"
)

// namespaceMarkedExpr renders the CEL that is true when the request's namespace carries
// pod bounds, whatever the label's value, as the bindings select it. A validation and a
// mutation can read it, a match condition cannot.
func namespaceMarkedExpr() string {
	return fmt.Sprintf("has(namespaceObject.metadata.labels) && '%s' in namespaceObject.metadata.labels", podBoundsLabel)
}

// boundsStampPatchExpr renders the patch that stamps a Pod whose namespace carries pod
// bounds. boundsStampRequiredRules refuses a Pod whose author asked for other nodes.
func boundsStampPatchExpr() string {
	return stampPatchExpr(namespaceMarkedExpr(),
		boundsStampAnnotation, boundsStampVersion, boundsCapableLabel, boundsCapableValue)
}

// boundsStampRequiredVariables returns the variables the rule that needs the stamp reads.
func boundsStampRequiredVariables() []admissionregistrationv1.Variable {
	return []admissionregistrationv1.Variable{
		{Name: "stampedValid", Expression: annotationIsExpr("object", boundsStampAnnotation, boundsStampVersion)},
		{Name: "selectsCapable", Expression: selectsNodesExpr("object", boundsCapableLabel, boundsCapableValue)},
		{Name: "selectsOthers", Expression: fmt.Sprintf("has(object.spec.nodeSelector) && '%[1]s' in object.spec.nodeSelector"+
			" && object.spec.nodeSelector['%[1]s'] != '%[2]s'", boundsCapableLabel, boundsCapableValue)},
	}
}

// boundsStampRequiredRules returns the rule that needs the stamp. Its policy matches only
// a CREATE, and its binding selects the namespaces that carry pod bounds, so a fault in it
// cannot refuse a Pod of another namespace. The mutation leaves a nodeSelector entry the
// author wrote as it is, and the message then names the entry.
func boundsStampRequiredRules() []namespaceBound {
	const absent = "this namespace has pod bounds: the pod was not stamped (is the stamp policy installed?)"
	conflict := fmt.Sprintf("this namespace has pod bounds: the pod's nodeSelector entry %s conflicts with them; remove it", boundsCapableLabel)
	return []namespaceBound{
		newNamespaceBound("D1", "variables.stampedValid && variables.selectsCapable", absent,
			fmt.Sprintf("variables.stampedValid && variables.selectsOthers ? %q : %q", conflict, absent)),
	}
}

// boundsStampCheckMatchConditions keeps a Pod out of evaluation unless it carries the
// stamp or, on an UPDATE, carried it. The policy covers every namespace, so this is what
// keeps its rules off every other Pod in the cluster.
func boundsStampCheckMatchConditions() []admissionregistrationv1.MatchCondition {
	return []admissionregistrationv1.MatchCondition{{
		Name: boundsStampCheckRequestCondition,
		Expression: hasAnnotationExpr("object", boundsStampAnnotation) +
			" || (oldObject != null && " + hasAnnotationExpr("oldObject", boundsStampAnnotation) + ")",
	}}
}

// boundsStampCheckVariables returns the variables the rules on a stamp read.
func boundsStampCheckVariables() []admissionregistrationv1.Variable {
	return []admissionregistrationv1.Variable{
		{Name: "isCreate", Expression: "request.operation == 'CREATE'"},
		{Name: "stamped", Expression: hasAnnotationExpr("object", boundsStampAnnotation)},
		// Read on an UPDATE only: oldObject is null on a CREATE.
		{Name: "wasStamped", Expression: hasAnnotationExpr("oldObject", boundsStampAnnotation)},
		{Name: "stampedValid", Expression: annotationIsExpr("object", boundsStampAnnotation, boundsStampVersion)},
	}
}

// boundsStampCheckRules returns the rules on a stamp that is there, or was, in order.
//
// A stamp an author sets in a namespace that carries no bounds is admitted: it only
// tightens. Such a Pod need not select the nodes that enforce the stamp.
//
// D4 refuses a new stamped Pod that names its node, since only a scheduler reads the
// nodeSelector. It judges CREATE alone: every later request on a placed Pod carries the
// name of its node.
func boundsStampCheckRules() []namespaceBound {
	return []namespaceBound{
		newNamespaceBound("D2", onCreate("!variables.stamped || variables.stampedValid"),
			fmt.Sprintf(`annotation %s must be "%s"`, boundsStampAnnotation, boundsStampVersion), ""),
		// Only the one key is compared, so any other write to the Pod passes.
		newNamespaceBound("D3", fmt.Sprintf("variables.isCreate || (variables.stamped == variables.wasStamped"+
			" && (!variables.stamped || object.metadata.annotations['%[1]s'] == oldObject.metadata.annotations['%[1]s']))", boundsStampAnnotation),
			fmt.Sprintf("annotation %s cannot be changed after the pod is created", boundsStampAnnotation), ""),
		// A stamp with another value is D2's to refuse.
		newNamespaceBound("D4", onCreate("!variables.stampedValid || !has(object.spec.nodeName) || object.spec.nodeName == ''"),
			"this namespace has pod bounds: a pod that names its node is refused", ""),
	}
}

// boundsBindingSenderRules returns the rule on who may send a Binding in a namespace that
// carries pod bounds, which its binding selects. It is bindingSenderRules with a verb and
// a message of its own, and for the same reason: a Binding names a node without a look at
// the Pod's nodeSelector, and admission cannot read that node's labels.
//
// As there, the authorizer is asked with no namespace, so a Role inside the namespace does
// not answer it: the verb must come from a ClusterRoleBinding.
func boundsBindingSenderRules() []namespaceBound {
	return []namespaceBound{
		newNamespaceBound("D5", fmt.Sprintf("request.userInfo.username == '%s' || authorizer.group('').resource('namespaces').name(request.namespace).check('%s').allowed()",
			schedulerUsername, bindBoundedPodsVerb),
			fmt.Sprintf("this namespace has pod bounds: only the scheduler, or a holder of the %s verb on this namespace, may bind a pod to a node", bindBoundedPodsVerb), ""),
	}
}

// ProvisionNamespaceBoundsStamp idempotently provisions what carries the
// k3sm.io/pod-bounds label of a namespace to the node that runs its Pods:
//
//   - a MutatingAdmissionPolicy that stamps each new Pod of such a namespace with the
//     annotation k3sm.io/pod-bounds: v1, because a node reads the Pod and never its
//     namespace, and has the Pod select the nodes labelled k3sm.io/pod-bounds-capable,
//     which are the ones that enforce the stamp;
//   - a ValidatingAdmissionPolicy that refuses, in such a namespace, a new Pod that is not
//     stamped or does not select those nodes. With no mutating policy it refuses every new
//     Pod there;
//   - a ValidatingAdmissionPolicy that refuses, in every namespace, an unknown stamp, a
//     change of the stamp, and a new stamped Pod that names its node itself;
//   - a ValidatingAdmissionPolicy that refuses, in such a namespace, a Binding from any
//     client but the scheduler and a holder of the bind-bounded-pods verb. Any other client
//     that may create Pod bindings could put a stamped Pod on a node that ignores the stamp.
//
// A cluster with a second scheduler must grant it that verb on each namespace with pod
// bounds. In a namespace that also carries k3sm.io/require-signature the sender policy of
// ProvisionNamespaceMark judges the Binding too, so the sender needs the bind-signed-pods
// verb as well.
//
// Safe to call on every server start (create-or-update; an unchanged spec is not
// rewritten). A failure of one policy does not keep the others from being provisioned;
// the returned error carries them all.
//
// The stamp only asks the node for the denies. It does not reach:
//   - a Pod created before its namespace was marked, until it is created again. Its node
//     gives it the node-wide host shares too, and denies it no further port;
//   - a Pod with the vm RuntimeClass. It is stamped and admitted, but its guest does not
//     run under the sandbox profile that holds the denies. Only a namespace that also
//     carries k3sm.io/require-signature refuses the class;
//   - a Pod that a holder of the bind-bounded-pods verb puts on a node that ignores the
//     stamp, which then mounts it any share that admits its namespace;
//   - a namespace that was deleted and created again under the same name. A host share
//     names a namespace by its name alone, so the new one inherits the share. Without the
//     mark its Pods are not stamped, and get the node-wide shares as well;
//   - a Pod stamped by hand in a namespace with no bounds, if a node that ignores the
//     stamp runs it. Nothing there judges who sends a Binding.
//
// The capable label is the node's own statement, not a proof: any node credential can set
// it on its own Node. With no node that carries it, the Pods stay Pending.
func ProvisionNamespaceBoundsStamp(ctx context.Context, cs kubernetes.Interface) error {
	return ensureBoundsObjects(ctx, cs, namespaceBoundsStampObjects())
}

// namespaceBoundsStampObjects returns the objects of ProvisionNamespaceBoundsStamp.
func namespaceBoundsStampObjects() []boundsObjects {
	create, update := admissionregistrationv1.Create, admissionregistrationv1.Update
	return []boundsObjects{
		newStampObjects(boundsStampPolicyName, boundsStampBindingName, podBoundsLabel, boundsStampPatchExpr()),
		newBoundsObjects(boundsStampRequiredPolicyName, boundsStampRequiredBindingName, podBoundsLabel,
			admissionregistrationv1.ValidatingAdmissionPolicySpec{
				MatchConstraints: &admissionregistrationv1.MatchResources{
					ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{
						namespaceBoundsMatch("pods", create),
					},
				},
				Variables: boundsStampRequiredVariables(),
			}, boundsStampRequiredRules()),
		newBoundsObjects(boundsStampCheckPolicyName, boundsStampCheckBindingName, "",
			admissionregistrationv1.ValidatingAdmissionPolicySpec{
				MatchConstraints: &admissionregistrationv1.MatchResources{
					ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{
						namespaceBoundsMatch("pods", create, update),
						// A status write takes the Pod's annotations too.
						namespaceBoundsMatch("pods/status", update),
					},
				},
				MatchConditions: boundsStampCheckMatchConditions(),
				Variables:       boundsStampCheckVariables(),
			}, boundsStampCheckRules()),
		newBoundsObjects(boundsBindingSenderPolicyName, boundsBindingSenderBindingName, podBoundsLabel,
			admissionregistrationv1.ValidatingAdmissionPolicySpec{
				MatchConstraints: &admissionregistrationv1.MatchResources{
					ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{
						namespaceBoundsMatch("pods/binding", create),
						// The older path to the same write.
						namespaceBoundsMatch("bindings", create),
					},
				},
			}, boundsBindingSenderRules()),
	}
}
