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
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	registryNamespacePolicyName  = "k3sm-guard-registry-namespace"
	registryNamespaceBindingName = "k3sm-guard-registry-namespace-binding"

	// registryNamespace is the cluster registry's own namespace. It is
	// registrysvc.AdvertisementNamespace, written out again because this package does not
	// import the registry. A test holds the two equal.
	registryNamespace = "k3sm-registry"

	// clusterAdminGroup is the group of the cluster admin credential. Everything k3sm
	// itself creates in the registry namespace is created with that credential, so it is
	// the only k3sm identity that needs to create anything there:
	//   - the namespace, its Roles, its RoleBinding and the builder ServiceAccount, at each
	//     server start (pkg/rbac ensureRegistryAdvertReaderRBAC, ensureRegistryBuilderRBAC);
	//   - the registry's Service, EndpointSlice and advertisement ConfigMaps, while the
	//     server runs (cmd/k3sm startIngestRegistry), none of which this policy matches.
	// No Pod of k3sm's own runs there: the registry is a process of the server.
	clusterAdminGroup = "system:masters"

	// nodeGroup is the group every node authenticates in. A node asks for the token of a Pod
	// it runs (pkg/provider kubeResolver.ServiceAccountToken), and the apiserver holds it to
	// the ServiceAccounts of the Pods placed on it.
	nodeGroup = "system:nodes"

	// garbageCollectorUsername is the garbage collector of kube-controller-manager. It
	// removes the finalizer of a foreground deletion, and edits owner references, on Pods,
	// RoleBindings and Roles. Refusing that would leave such an object terminating for ever.
	garbageCollectorUsername = "system:serviceaccount:kube-system:generic-garbage-collector"

	// jobControllerUsername is the Job controller of kube-controller-manager. It removes
	// the tracking finalizer of a Job's Pods, without which a Pod stored before this policy
	// existed could not be deleted.
	jobControllerUsername = "system:serviceaccount:kube-system:job-controller"
)

// registryNamespaceVariables returns the variables the registry namespace rules read.
//
// isAdmin also holds for a user whose grant covers every verb on every resource of every
// group in the whole cluster, as the cluster-admin ClusterRole does. Such a user can change
// this policy, so refusing one would protect nothing. The question names no namespace, so a
// RoleBinding cannot answer it, and a role that lists its verbs does not either.
func registryNamespaceVariables() []admissionregistrationv1.Variable {
	inGroup := func(group string) string {
		return fmt.Sprintf("(has(request.userInfo.groups) && '%s' in request.userInfo.groups)", group)
	}
	return []admissionregistrationv1.Variable{
		{Name: "isAdmin", Expression: inGroup(clusterAdminGroup) + " || authorizer.group('*').resource('*').check('*').allowed()"},
		{Name: "isNode", Expression: inGroup(nodeGroup)},
	}
}

// registryNamespaceValidations returns the rules, one for each resource the policy matches:
// Pods, RoleBindings, Roles and token requests.
//
// The token rule cannot name who may ask: the Role k3sm:registry-builder-token exists so
// that an admin can let any user do so. It asks the authorizer about a token with no
// ServiceAccount named instead. That Role names the builder ServiceAccount, so its holder
// is not allowed the unnamed request. The built-in edit and admin roles name none, so
// theirs is, and the rule refuses it. The rule on Roles keeps that Role as k3sm wrote it.
func registryNamespaceValidations() []admissionregistrationv1.Validation {
	rule := func(resource, unless, message string) admissionregistrationv1.Validation {
		return admissionregistrationv1.Validation{
			Expression: fmt.Sprintf("request.resource.resource != '%s' || variables.isAdmin || %s", resource, unless),
			Message:    "namespace " + registryNamespace + " is reserved for the cluster registry: " + message,
			Reason:     reasonInvalid(),
		}
	}
	// metadataUpdateBy admits an update by one of usernames that leaves every one of fields,
	// which are all an object of the kind has beside its metadata and status, as it was.
	metadataUpdateBy := func(usernames []string, fields ...string) string {
		// request.subResource is absent, not empty, on a request to the object itself.
		clauses := []string{"request.operation == 'UPDATE'", "!has(request.subResource)",
			fmt.Sprintf("request.userInfo.username in ['%s']", strings.Join(usernames, "', '"))}
		for _, f := range fields {
			clauses = append(clauses, fmt.Sprintf("has(object.%[1]s) == has(oldObject.%[1]s) && (!has(object.%[1]s) || object.%[1]s == oldObject.%[1]s)", f))
		}
		return "(" + strings.Join(clauses, " && ") + ")"
	}
	garbageCollector := []string{garbageCollectorUsername}
	return []admissionregistrationv1.Validation{
		rule("pods", metadataUpdateBy([]string{garbageCollectorUsername, jobControllerUsername}, "spec"),
			"run this Pod in another namespace"),
		rule("rolebindings", metadataUpdateBy(garbageCollector, "subjects", "roleRef"),
			"ask a cluster admin to make this RoleBinding"),
		rule("roles", metadataUpdateBy(garbageCollector, "rules"),
			"ask a cluster admin to make this Role"),
		rule("serviceaccounts", "variables.isNode || "+
			"!authorizer.group('').resource('serviceaccounts').subresource('token').namespace(request.namespace).check('create').allowed()",
			"ask for this token as a user whose only right to create tokens there is the Role k3sm:registry-builder-token"),
	}
}

// registryNamespaceMatch matches ops on one resource of the API group, at v1.
func registryNamespaceMatch(group, resource string, ops ...admissionregistrationv1.OperationType) admissionregistrationv1.NamedRuleWithOperations {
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

// EnsureRegistryNamespaceGuard idempotently provisions the ValidatingAdmissionPolicy that
// reserves the cluster registry's namespace, and its binding. The builder ServiceAccount
// there may push to every repository of the registry, so whoever can run a Pod as it, or
// get its token, can too. In that namespace the policy refuses, unless a cluster admin
// sends it:
//   - the create or update of a Pod, an added ephemeral container included;
//   - the create or update of a RoleBinding or a Role;
//   - a request for a ServiceAccount's token, unless a node sends it or the sender holds
//     only a grant that names the ServiceAccount.
//
// A Deployment, a Job or another workload is accepted, as it is by the other Pod policies,
// but the controller that creates its Pods is refused, whoever created the workload.
//
// A cluster admin is a member of system:masters, or a user bound cluster-wide to the
// cluster-admin ClusterRole or to another with the same rights. Two controllers of
// kube-controller-manager may still change the metadata of a stored object, and nothing
// else of it. The policy judges new requests alone, so a Pod, a RoleBinding or a Role stored
// before it existed stays; the server warns of those at start (pkg/rbac
// ForeignRegistryObjects). It does not cover the following:
//   - exec and attach into a Pod that a cluster admin runs there;
//   - a token that was issued before;
//   - a Pod that a controller with the cluster admin credential creates for an object
//     somebody else made, as the MLX operator does for a sharded MLXModel.
//
// failurePolicy is Fail, and the binding selects the one namespace, so a fault in the
// policy cannot refuse a request in any other. Safe to call on every server start
// (create-or-update; an unchanged spec is not rewritten).
func EnsureRegistryNamespaceGuard(ctx context.Context, cs kubernetes.Interface) error {
	create, update := admissionregistrationv1.Create, admissionregistrationv1.Update
	failFail := admissionregistrationv1.Fail
	policy := &admissionregistrationv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:   registryNamespacePolicyName,
			Labels: map[string]string{managedLabel: "true"},
		},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicySpec{
			FailurePolicy: &failFail,
			MatchConstraints: &admissionregistrationv1.MatchResources{
				ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{
					registryNamespaceMatch("", "pods", create, update),
					registryNamespaceMatch("", "pods/ephemeralcontainers", update),
					registryNamespaceMatch(rbacv1.GroupName, "rolebindings", create, update),
					registryNamespaceMatch(rbacv1.GroupName, "roles", create, update),
					// The object is a TokenRequest of authentication.k8s.io, but the resource
					// it is sent to is in the core group.
					registryNamespaceMatch("", "serviceaccounts/token", create),
				},
			},
			Variables:   registryNamespaceVariables(),
			Validations: registryNamespaceValidations(),
		},
	}
	if err := ensureValidatingAdmissionPolicy(ctx, cs, policy); err != nil {
		return fmt.Errorf("registry namespace admission policy: %w", err)
	}

	binding := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:   registryNamespaceBindingName,
			Labels: map[string]string{managedLabel: "true"},
		},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName:        registryNamespacePolicyName,
			ValidationActions: []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny},
			MatchResources: &admissionregistrationv1.MatchResources{
				// The apiserver sets this label on every namespace and lets nobody change it.
				NamespaceSelector: &metav1.LabelSelector{
					MatchLabels: map[string]string{corev1.LabelMetadataName: registryNamespace},
				},
			},
		},
	}
	if err := ensureValidatingAdmissionPolicyBinding(ctx, cs, binding); err != nil {
		return fmt.Errorf("registry namespace admission binding: %w", err)
	}
	return nil
}
