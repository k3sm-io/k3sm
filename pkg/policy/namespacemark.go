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
	"errors"
	"fmt"
	"strings"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	// podBoundsVersion and requireSignatureSigned are the only values the two
	// namespace labels take.
	podBoundsVersion       = "v1"
	requireSignatureSigned = "signed"

	// relaxPodBoundsVerb is the verb, on the core namespaces resource and the
	// namespace's name, that lets a user remove or change either label. No role is
	// provisioned for it: cluster-admin holds every verb, admin and edit do not hold
	// this one.
	relaxPodBoundsVerb = "relax-pod-bounds"

	// bindSignedPodsVerb is the verb, on the core namespaces resource and the
	// namespace's name, that lets a client other than the scheduler bind the Pods of a
	// namespace that asks for signatures. No role is provisioned for it, as for
	// relaxPodBoundsVerb.
	bindSignedPodsVerb = "bind-signed-pods"

	// schedulerUsername is the user the scheduler authenticates as. It is schedulerCN of
	// pkg/executor/supervised.go, the name in the scheduler's client certificate, written
	// out again because this package does not import the executor. A test holds the two
	// equal.
	schedulerUsername = "system:kube-scheduler"

	// signatureStampAnnotation and signatureStampSigned are the Pod annotation, and
	// its only value, that tell a node the Pod's start programs must be signed. The
	// node side reads them as signaturePolicyAnnotation and signaturePolicySigned in
	// pkg/provider/signaturestamp.go. They are written out in both places because this
	// package does not import the provider, so a change belongs in both.
	signatureStampAnnotation = "k3sm.io/signature-policy"
	signatureStampSigned     = "signed"

	// signatureCapableLabel and signatureCapableValue are the Node label that a node
	// which enforces the stamp advertises, and the nodeSelector entry that keeps a
	// stamped Pod off every other node. pkg/provider/signaturestamp.go declares both
	// under the same names, for the same reason, and a test holds the pairs equal.
	signatureCapableLabel = "k3sm.io/signature-policy-capable"
	signatureCapableValue = "true"

	namespaceMarkPolicyName                = "k3sm-namespace-bounds-mark"
	namespaceMarkBindingName               = "k3sm-namespace-bounds-mark-binding"
	signatureStampPolicyName               = "k3sm-namespace-signature-stamp"
	signatureStampBindingName              = "k3sm-namespace-signature-stamp-binding"
	signatureStampRequiredPolicyName       = "k3sm-namespace-signature-stamp-required"
	signatureStampRequiredBindingName      = "k3sm-namespace-signature-stamp-required-binding"
	signatureStampCheckPolicyName          = "k3sm-namespace-signature-stamp-check"
	signatureStampCheckBindingName         = "k3sm-namespace-signature-stamp-check-binding"
	bindingCheckPolicyName                 = "k3sm-namespace-binding-check"
	bindingCheckBindingName                = "k3sm-namespace-binding-check-binding"
	bindingSenderPolicyName                = "k3sm-namespace-binding-sender"
	bindingSenderBindingName               = "k3sm-namespace-binding-sender-binding"
	bindingCheckRequestCondition           = "carries-annotations"
	namespaceMarkRequestCondition          = "carries-or-carried-a-mark"
	signatureStampRequiredRequestCondition = "create-or-new-program"
	signatureStampCheckRequestCondition    = "carries-or-carried-the-stamp"

	// protectedNamespacePrefix begins the name of every Kubernetes system namespace.
	protectedNamespacePrefix = "kube-"
)

// protectedNamespaces are the namespaces k3sm creates for its own workloads:
// registrysvc.AdvertisementNamespace and builder.DefaultNamespace. A test holds the
// names to those constants. There is no rule on the k3sm- prefix, which would keep a
// namespace of that name that somebody else made from being marked.
var protectedNamespaces = []string{"k3sm-builder", "k3sm-registry"}

// protectedNamespaceExpr renders the CEL that is true when name, itself a CEL
// expression, is a namespace that must not carry pod bounds: its own Pods need the
// grants the bounds withhold.
func protectedNamespaceExpr(name string) string {
	return fmt.Sprintf("(%[1]s.startsWith('%[2]s') || %[1]s in ['%[3]s'])",
		name, protectedNamespacePrefix, strings.Join(protectedNamespaces, "', '"))
}

// hasLabelExpr renders the CEL that is true when object, which must not be null,
// carries the label key.
func hasLabelExpr(object, key string) string {
	return fmt.Sprintf("(has(%[1]s.metadata.labels) && '%[2]s' in %[1]s.metadata.labels)", object, key)
}

// hasAnnotationExpr is hasLabelExpr for an annotation.
func hasAnnotationExpr(object, key string) string {
	return fmt.Sprintf("(has(%[1]s.metadata.annotations) && '%[2]s' in %[1]s.metadata.annotations)", object, key)
}

// namespaceMarkMatchConditions keeps every namespace out of evaluation but one that
// carries either label, or carried one before this request.
func namespaceMarkMatchConditions() []admissionregistrationv1.MatchCondition {
	either := func(object string) string {
		return "(" + hasLabelExpr(object, podBoundsLabel) + " || " + hasLabelExpr(object, requireSignatureLabel) + ")"
	}
	return []admissionregistrationv1.MatchCondition{{
		Name:       namespaceMarkRequestCondition,
		Expression: either("object") + " || (oldObject != null && " + either("oldObject") + ")",
	}}
}

// namespaceMarkVariables returns the variables the mark rules read, in dependency
// order.
func namespaceMarkVariables() []admissionregistrationv1.Variable {
	// Either label was added, removed or given another value.
	changed := func(key string) string {
		return fmt.Sprintf("('%[1]s' in variables.labels) != ('%[1]s' in variables.oldLabels)"+
			" || ('%[1]s' in variables.labels && variables.labels['%[1]s'] != variables.oldLabels['%[1]s'])", key)
	}
	// Either label was there and is now gone or has another value.
	relaxed := func(key string) string {
		return fmt.Sprintf("('%[1]s' in variables.oldLabels"+
			" && (!('%[1]s' in variables.labels) || variables.labels['%[1]s'] != variables.oldLabels['%[1]s']))", key)
	}
	return []admissionregistrationv1.Variable{
		{Name: "name", Expression: "has(object.metadata.name) ? object.metadata.name : ''"},
		{Name: "labels", Expression: "has(object.metadata.labels) ? object.metadata.labels : {}"},
		{Name: "oldLabels", Expression: "oldObject != null && has(oldObject.metadata.labels) ? oldObject.metadata.labels : {}"},
		{Name: "changed", Expression: changed(podBoundsLabel) + " || " + changed(requireSignatureLabel)},
		{Name: "relaxed", Expression: relaxed(podBoundsLabel) + " || " + relaxed(requireSignatureLabel)},
	}
}

// namespaceMarkRules returns the rules on the two labels in order. N1 to N3 judge a
// request that changes a label, so a namespace that already holds a bad value, set
// while nothing checked it, can still be finalized and deleted. N4 asks the authorizer
// only when a label was removed or changed, so the namespace controller, whose writes
// change neither, needs no extra verb. To add a label needs none either: it only
// tightens.
func namespaceMarkRules() []namespaceBound {
	onChange := func(rule string) string { return "!variables.changed || " + rule }
	return []namespaceBound{
		newNamespaceBound("N1", onChange(fmt.Sprintf("!('%[1]s' in variables.labels) || variables.labels['%[1]s'] == '%[2]s'", podBoundsLabel, podBoundsVersion)),
			fmt.Sprintf(`label %s must be "%s"`, podBoundsLabel, podBoundsVersion), ""),
		newNamespaceBound("N2", onChange(fmt.Sprintf("!('%[1]s' in variables.labels) || (variables.labels['%[1]s'] == '%[2]s' && '%[3]s' in variables.labels)",
			requireSignatureLabel, requireSignatureSigned, podBoundsLabel)),
			fmt.Sprintf(`label %s must be "%s" and needs %s`, requireSignatureLabel, requireSignatureSigned, podBoundsLabel), ""),
		newNamespaceBound("N3", onChange(fmt.Sprintf("!('%s' in variables.labels || '%s' in variables.labels) || !%s",
			podBoundsLabel, requireSignatureLabel, protectedNamespaceExpr("variables.name"))),
			"this namespace cannot carry pod bounds",
			`"namespace " + variables.name + " cannot carry pod bounds"`),
		newNamespaceBound("N4", fmt.Sprintf("!variables.relaxed || authorizer.group('').resource('namespaces').name(variables.name).check('%s').allowed()", relaxPodBoundsVerb),
			fmt.Sprintf("removing or changing pod bounds needs the %s verb on this namespace", relaxPodBoundsVerb), ""),
	}
}

// signatureStampPatchExpr renders the patch that stamps a Pod whose namespace asks for
// signatures. signatureStampCheckRules refuses a Pod whose author asked for other nodes.
func signatureStampPatchExpr() string {
	return stampPatchExpr(namespaceRequiresSignatureExpr(),
		signatureStampAnnotation, signatureStampSigned, signatureCapableLabel, signatureCapableValue)
}

// stampPatchExpr renders the JSONPatch list that sets a stamp, which is the annotation
// stamp with the value stampValue, and the nodeSelector entry label: labelValue for a node
// that enforces it, and nothing else, on a Pod for which the CEL asks is true. A Pod with
// no annotations, or no nodeSelector, gets the whole map, since JSON Patch cannot add a key
// to a map that is absent. "add" replaces a stamp the author wrote. A nodeSelector entry
// the author wrote is left as it is: the author asked for other nodes, so a validating
// policy must refuse the Pod instead.
func stampPatchExpr(asks, stamp, stampValue, label, labelValue string) string {
	return fmt.Sprintf(`!(%[1]s) ? [] : (has(object.metadata.annotations) ? `+
		`[JSONPatch{op: "add", path: "/metadata/annotations/" + jsonpatch.escapeKey("%[2]s"), value: "%[3]s"}] : `+
		`[JSONPatch{op: "add", path: "/metadata/annotations", value: {"%[2]s": "%[3]s"}}])`+
		` + (!has(object.spec.nodeSelector) ? `+
		`[JSONPatch{op: "add", path: "/spec/nodeSelector", value: {"%[4]s": "%[5]s"}}] : `+
		`"%[4]s" in object.spec.nodeSelector ? [] : `+
		`[JSONPatch{op: "add", path: "/spec/nodeSelector/" + jsonpatch.escapeKey("%[4]s"), value: "%[5]s"}])`,
		asks, stamp, stampValue, label, labelValue)
}

// selectsCapableNodeExpr renders the CEL that is true when object, a Pod that must not be
// null, selects the nodes that enforce the stamp.
func selectsCapableNodeExpr(object string) string {
	return selectsNodesExpr(object, signatureCapableLabel, signatureCapableValue)
}

// selectsNodesExpr renders the CEL that is true when object, a Pod that must not be null,
// has the nodeSelector entry label: value.
func selectsNodesExpr(object, label, value string) string {
	return fmt.Sprintf("(has(%[1]s.spec.nodeSelector) && '%[2]s' in %[1]s.spec.nodeSelector && %[1]s.spec.nodeSelector['%[2]s'] == '%[3]s')",
		object, label, value)
}

// signedStampExpr renders the CEL that is true when object, which must not be null,
// carries the stamp with its one valid value.
func signedStampExpr(object string) string {
	return annotationIsExpr(object, signatureStampAnnotation, signatureStampSigned)
}

// annotationIsExpr renders the CEL that is true when object, which must not be null,
// carries the annotation key with the given value.
func annotationIsExpr(object, key, value string) string {
	return fmt.Sprintf("(%s && %s.metadata.annotations['%s'] == '%s')",
		hasAnnotationExpr(object, key), object, key, value)
}

// signatureStampRequiredMatchConditions keeps a Pod UPDATE out of evaluation unless it
// gives the Pod a new program: another image, or an ephemeral container more. A
// finalizer, label or annotation write on a Pod that is older than its namespace's
// signature label is never refused.
func signatureStampRequiredMatchConditions() []admissionregistrationv1.MatchCondition {
	images := func(object string) string {
		return fmt.Sprintf("(%s + (has(%[2]s.spec.ephemeralContainers) ? %[2]s.spec.ephemeralContainers.map(c, has(c.image) ? c.image : '') : []))",
			containerImagesExpr(object), object)
	}
	return []admissionregistrationv1.MatchCondition{{
		Name:       signatureStampRequiredRequestCondition,
		Expression: "request.operation != 'UPDATE' || " + images("object") + " != " + images("oldObject"),
	}}
}

// signatureStampRequiredVariables returns the variables the rules that need the stamp
// read.
func signatureStampRequiredVariables() []admissionregistrationv1.Variable {
	return []admissionregistrationv1.Variable{
		{Name: "isCreate", Expression: "request.operation == 'CREATE'"},
		{Name: "stampedSigned", Expression: signedStampExpr("object")},
		// Read on an UPDATE only: oldObject is null on a CREATE.
		{Name: "wasStampedSigned", Expression: signedStampExpr("oldObject")},
	}
}

// signatureStampRequiredRules returns the rules that need the stamp in order. Their
// binding selects the namespaces that ask for signatures, so a fault in one cannot
// refuse a Pod of another namespace. T4 reads the stored Pod, so a request cannot bring
// the stamp along with its new program.
func signatureStampRequiredRules() []namespaceBound {
	return []namespaceBound{
		newNamespaceBound("T1", onCreate("variables.stampedSigned"),
			"this namespace requires signed start programs: the pod was not stamped (is the stamp policy installed?)", ""),
		newNamespaceBound("T4", "variables.isCreate || variables.wasStampedSigned",
			"this pod predates the namespace's signature requirement: recreate it to change an image or add an ephemeral container", ""),
	}
}

// signatureStampCheckMatchConditions keeps a Pod out of evaluation unless it carries the
// stamp or, on an UPDATE, carried it. The policy covers every namespace, so this is what
// keeps its rules off every other Pod in the cluster.
func signatureStampCheckMatchConditions() []admissionregistrationv1.MatchCondition {
	return []admissionregistrationv1.MatchCondition{{
		Name: signatureStampCheckRequestCondition,
		Expression: hasAnnotationExpr("object", signatureStampAnnotation) +
			" || (oldObject != null && " + hasAnnotationExpr("oldObject", signatureStampAnnotation) + ")",
	}}
}

// signatureStampCheckVariables returns the variables the stamp rules read, in
// dependency order.
func signatureStampCheckVariables() []admissionregistrationv1.Variable {
	return []admissionregistrationv1.Variable{
		{Name: "isCreate", Expression: "request.operation == 'CREATE'"},
		{Name: "stamped", Expression: hasAnnotationExpr("object", signatureStampAnnotation)},
		// Read on an UPDATE only: oldObject is null on a CREATE.
		{Name: "wasStamped", Expression: hasAnnotationExpr("oldObject", signatureStampAnnotation)},
		{Name: "stampedSigned", Expression: signedStampExpr("object")},
		{Name: "selectsCapable", Expression: selectsCapableNodeExpr("object")},
		// Read on an UPDATE only, as wasStamped is.
		{Name: "selectedCapable", Expression: selectsCapableNodeExpr("oldObject")},
	}
}

// signatureStampCheckRules returns the rules on a stamp that is there, or was, in
// order. A stamp an author sets in a namespace that does not ask for one is admitted if
// the author also selects the nodes that enforce it, which the mutation does only in a
// namespace that asks: it only tightens.
//
// T6 repeats what the apiserver already holds: a Pod's nodeSelector is immutable, except
// that a Pod with scheduling gates may gain entries, never lose or change one. T6 keeps
// the entry should that ever be relaxed. It compares with the stored Pod, so a Pod stored
// without the entry can still be finalized and deleted.
//
// T7 refuses a new stamped Pod that names its node, since only a scheduler reads the
// nodeSelector. It judges CREATE alone: every later request on a placed Pod carries the
// name of its node.
func signatureStampCheckRules() []namespaceBound {
	return []namespaceBound{
		newNamespaceBound("T2", onCreate("!variables.stamped || variables.stampedSigned"),
			fmt.Sprintf(`annotation %s must be "%s"`, signatureStampAnnotation, signatureStampSigned), ""),
		// Only the one key is compared, so any other write to the Pod passes.
		newNamespaceBound("T3", fmt.Sprintf("variables.isCreate || (variables.stamped == variables.wasStamped"+
			" && (!variables.stamped || object.metadata.annotations['%[1]s'] == oldObject.metadata.annotations['%[1]s']))", signatureStampAnnotation),
			fmt.Sprintf("annotation %s cannot be changed after the pod is created", signatureStampAnnotation), ""),
		// A stamp with another value is T2's to refuse.
		newNamespaceBound("T5", onCreate("!variables.stampedSigned || variables.selectsCapable"),
			fmt.Sprintf(`a pod that requires signed start programs must have the nodeSelector entry %s: "%s"`, signatureCapableLabel, signatureCapableValue), ""),
		newNamespaceBound("T6", "variables.isCreate || !variables.selectedCapable || variables.selectsCapable",
			fmt.Sprintf("nodeSelector entry %s cannot be removed or changed after the pod is created", signatureCapableLabel), ""),
		newNamespaceBound("T7", onCreate("!variables.stampedSigned || !has(object.spec.nodeName) || object.spec.nodeName == ''"),
			"a pod that requires signed start programs cannot set spec.nodeName: the scheduler must place it", ""),
	}
}

// bindingCheckMatchConditions keeps a Binding with no annotations, which is what the
// scheduler sends, out of evaluation.
func bindingCheckMatchConditions() []admissionregistrationv1.MatchCondition {
	return []admissionregistrationv1.MatchCondition{{
		Name:       bindingCheckRequestCondition,
		Expression: "has(object.metadata.annotations)",
	}}
}

// bindingCheckVariables returns the variables the Binding rules read. The object they
// read is a Binding, which has metadata and a target and no spec.
func bindingCheckVariables() []admissionregistrationv1.Variable {
	return []admissionregistrationv1.Variable{
		{Name: "bounded", Expression: fmt.Sprintf("has(namespaceObject.metadata.labels) && '%s' in namespaceObject.metadata.labels", podBoundsLabel)},
		{Name: "refusedAnnotations", Expression: refusedAnnotationKeysExpr() + ".filter(k, has(object.metadata.annotations) && k in object.metadata.annotations)"},
	}
}

// bindingCheckRules returns the rules on a Binding in order. The apiserver merges a
// Binding's annotations into the Pod it assigns without a Pod UPDATE that a policy
// could judge. B1 and B4, one for each stamp, hold in every namespace, as the rules on the
// stamps do, and refuse any value: a Pod that needs a stamp already has it.
func bindingCheckRules() []namespaceBound {
	return []namespaceBound{
		newNamespaceBound("B1", "!"+hasAnnotationExpr("object", signatureStampAnnotation),
			fmt.Sprintf("annotation %s cannot be set by a Binding", signatureStampAnnotation), ""),
		newNamespaceBound("B2", "!variables.bounded || variables.refusedAnnotations.size() == 0",
			"this namespace has pod bounds: an annotation on this Binding is refused",
			`"this namespace has pod bounds: annotation " + variables.refusedAnnotations[0] + " is refused"`),
		// The key is not in refusedAnnotationKeysExpr, which the Pod rules read too: they
		// would refuse every stamped Pod.
		newNamespaceBound("B4", "!"+hasAnnotationExpr("object", boundsStampAnnotation),
			fmt.Sprintf("annotation %s cannot be set by a Binding", boundsStampAnnotation), ""),
	}
}

// bindingSenderRules returns the rule on who may send a Binding. A Binding names a node
// without a look at the Pod's nodeSelector, and admission cannot read that node's labels,
// so in a namespace that asks for signatures the rule judges the sender instead. Its
// binding selects those namespaces.
//
// The authorizer is asked with no namespace, as in N4, so a Role inside the namespace does
// not answer it, not even one that holds every verb on every resource: the verb must come
// from a ClusterRoleBinding. A cluster with a second scheduler must grant it the verb.
func bindingSenderRules() []namespaceBound {
	return []namespaceBound{
		newNamespaceBound("B3", fmt.Sprintf("request.userInfo.username == '%s' || authorizer.group('').resource('namespaces').name(request.namespace).check('%s').allowed()",
			schedulerUsername, bindSignedPodsVerb),
			fmt.Sprintf("this namespace requires signed start programs: only the scheduler, or a holder of the %s verb on this namespace, may bind a pod to a node", bindSignedPodsVerb), ""),
	}
}

// ProvisionNamespaceMark idempotently provisions what protects the two namespace
// labels ProvisionNamespaceBounds reads, and what carries the signature one to a node:
//
//   - a ValidatingAdmissionPolicy on namespaces that checks the labels' values, keeps
//     them off the system's own namespaces, and lets only a holder of the
//     relax-pod-bounds verb remove or change one;
//   - a MutatingAdmissionPolicy that stamps each new Pod of a namespace labelled
//     k3sm.io/require-signature with k3sm.io/signature-policy: signed, because a node
//     reads the Pod and never its namespace, and has the Pod select the nodes labelled
//     k3sm.io/signature-policy-capable, which are the ones that enforce the stamp;
//   - a ValidatingAdmissionPolicy that refuses, in such a namespace, a new Pod the
//     stamp is missing from, and a new image or ephemeral container on a stored Pod it
//     is missing from. With no mutating policy it refuses every new Pod there;
//   - a ValidatingAdmissionPolicy that refuses, in every namespace, an unknown stamp, a
//     change of the stamp, and a new stamped Pod that does not select those nodes or
//     that names its node itself;
//   - a ValidatingAdmissionPolicy that refuses a Binding which would write this stamp, the
//     one of ProvisionNamespaceBoundsStamp, or in a bounded namespace a refused
//     annotation, onto the Pod it assigns;
//   - a ValidatingAdmissionPolicy that refuses, in a namespace labelled
//     k3sm.io/require-signature, a Binding from any client but the scheduler and a holder
//     of the bind-signed-pods verb.
//
// Safe to call on every server start (create-or-update; an unchanged spec is not
// rewritten). A failure of one policy does not keep the others from being provisioned;
// the returned error carries them all.
//
// A node whose build does not know the stamp ignores it, and does not set the label, so the
// scheduler places no new stamped Pod on it: with no node that carries the label the Pod
// stays Pending. The label is the node's own statement, not a proof: any node credential
// can set it on its own Node, and one set by hand on another node is believed too.
//
// The label is read when a Pod is placed and not again. A node moved to a build without
// this feature keeps the stamped Pods already bound to it and runs them with no check, and
// it carries the old label until its first Node update. Drain the stamped Pods from a node
// before such a move.
//
// The scheduler is not the only way to a node. A client that may create Pod bindings can bind a Pod to any node, whatever
// the Pod selects. In a namespace that asks for signatures only the scheduler and a holder
// of the bind-signed-pods verb can do that. A Pod stamped by hand in any other namespace is
// not covered: whoever may create Pod bindings there can put it on a node that ignores the
// stamp. The stamp covers a container's start program, not a library it loads or a process
// it starts.
func ProvisionNamespaceMark(ctx context.Context, cs kubernetes.Interface) error {
	create, update := admissionregistrationv1.Create, admissionregistrationv1.Update
	err := errors.Join(
		provisionNamespaceBoundsPolicy(ctx, cs, namespaceMarkPolicyName, namespaceMarkBindingName, "",
			admissionregistrationv1.ValidatingAdmissionPolicySpec{
				MatchConstraints: &admissionregistrationv1.MatchResources{
					ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{
						namespaceBoundsMatch("namespaces", create, update),
						// Both subresources take a whole Namespace, labels included.
						namespaceBoundsMatch("namespaces/status", create, update),
						namespaceBoundsMatch("namespaces/finalize", create, update),
					},
				},
				MatchConditions: namespaceMarkMatchConditions(),
				Variables:       namespaceMarkVariables(),
			}, namespaceMarkRules()),
		provisionStampPolicy(ctx, cs, signatureStampPolicyName, signatureStampBindingName, requireSignatureLabel, signatureStampPatchExpr()),
		provisionNamespaceBoundsPolicy(ctx, cs, signatureStampRequiredPolicyName, signatureStampRequiredBindingName, requireSignatureLabel,
			admissionregistrationv1.ValidatingAdmissionPolicySpec{
				MatchConstraints: &admissionregistrationv1.MatchResources{
					ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{
						namespaceBoundsMatch("pods", create, update),
						namespaceBoundsMatch("pods/ephemeralcontainers", update),
					},
				},
				MatchConditions: signatureStampRequiredMatchConditions(),
				Variables:       signatureStampRequiredVariables(),
			}, signatureStampRequiredRules()),
		provisionNamespaceBoundsPolicy(ctx, cs, signatureStampCheckPolicyName, signatureStampCheckBindingName, "",
			admissionregistrationv1.ValidatingAdmissionPolicySpec{
				MatchConstraints: &admissionregistrationv1.MatchResources{
					ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{
						namespaceBoundsMatch("pods", create, update),
						// A status write takes the Pod's annotations too.
						namespaceBoundsMatch("pods/status", update),
					},
				},
				MatchConditions: signatureStampCheckMatchConditions(),
				Variables:       signatureStampCheckVariables(),
			}, signatureStampCheckRules()),
		provisionNamespaceBoundsPolicy(ctx, cs, bindingCheckPolicyName, bindingCheckBindingName, "",
			admissionregistrationv1.ValidatingAdmissionPolicySpec{
				MatchConstraints: &admissionregistrationv1.MatchResources{
					ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{
						namespaceBoundsMatch("pods/binding", create),
						// The older path to the same write.
						namespaceBoundsMatch("bindings", create),
					},
				},
				MatchConditions: bindingCheckMatchConditions(),
				Variables:       bindingCheckVariables(),
			}, bindingCheckRules()),
		provisionNamespaceBoundsPolicy(ctx, cs, bindingSenderPolicyName, bindingSenderBindingName, requireSignatureLabel,
			admissionregistrationv1.ValidatingAdmissionPolicySpec{
				MatchConstraints: &admissionregistrationv1.MatchResources{
					ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{
						namespaceBoundsMatch("pods/binding", create),
						// The older path to the same write.
						namespaceBoundsMatch("bindings", create),
					},
				},
			}, bindingSenderRules()),
	)
	if err != nil {
		return fmt.Errorf("namespace bounds are not enforced: %w", err)
	}
	return nil
}

// provisionStampPolicy provisions one mutating policy, which applies patchExpr to each new
// Pod, and its binding. The binding selects the namespaces labelled selectLabel although
// the patch tests the same label: under failurePolicy Fail, a fault in the policy must not
// refuse the Pods of every other namespace.
func provisionStampPolicy(ctx context.Context, cs kubernetes.Interface, policyName, bindingName, selectLabel, patchExpr string) error {
	failFail := admissionregistrationv1.Fail
	policy := &admissionregistrationv1.MutatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:   policyName,
			Labels: map[string]string{managedLabel: "true"},
		},
		Spec: admissionregistrationv1.MutatingAdmissionPolicySpec{
			FailurePolicy: &failFail,
			MatchConstraints: &admissionregistrationv1.MatchResources{
				ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{
					namespaceBoundsMatch("pods", admissionregistrationv1.Create),
				},
			},
			Mutations: []admissionregistrationv1.Mutation{{
				PatchType: admissionregistrationv1.PatchTypeJSONPatch,
				JSONPatch: &admissionregistrationv1.JSONPatch{Expression: patchExpr},
			}},
			ReinvocationPolicy: admissionregistrationv1.NeverReinvocationPolicy,
		},
	}
	if err := ensureMutatingAdmissionPolicy(ctx, cs, policy); err != nil {
		return fmt.Errorf("%s policy: %w", policyName, err)
	}
	binding := &admissionregistrationv1.MutatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:   bindingName,
			Labels: map[string]string{managedLabel: "true"},
		},
		Spec: admissionregistrationv1.MutatingAdmissionPolicyBindingSpec{
			PolicyName:     policyName,
			MatchResources: namespacesLabelled(selectLabel),
		},
	}
	if err := ensureMutatingAdmissionPolicyBinding(ctx, cs, binding); err != nil {
		return fmt.Errorf("%s binding: %w", policyName, err)
	}
	return nil
}
