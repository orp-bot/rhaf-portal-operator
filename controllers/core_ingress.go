// Copyright 2026 The RHAF Portal Operator Authors
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	rhafv1alpha1 "github.com/rhaf-ai/rhaf-portal-operator/api/v1alpha1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
)

type coreIngress struct {
	serviceName string
	portName    string
	condition   string
	spec        *rhafv1alpha1.RHAFPortalCoreIngressSpec
	desired     *networkingv1.IngressSpec
	blocker     *networkingv1.Ingress
	err         error
}

func (target coreIngress) enabled() bool {
	return target.spec == nil || target.spec.Enabled == nil || *target.spec.Enabled
}

func (r *RHAFPortalCoreReconciler) reconcileIngresses(ctx context.Context, core *rhafv1alpha1.RHAFPortalCore, canEnable bool) error {
	mcp := coreIngress{
		serviceName: coreMCPServiceName, portName: mcpPortName,
		condition: rhafv1alpha1.ConditionIngressConfigured, spec: core.Spec.MCP.Ingress,
	}
	management := coreIngress{
		serviceName: coreManagementServiceName, portName: managementPortName,
		condition: rhafv1alpha1.ConditionManagementIngressConfigured, spec: core.Spec.Management.Ingress,
	}
	mcp.desired, mcp.err = r.desiredCoreIngress(ctx, mcp, canEnable)
	management.desired, management.err = r.desiredCoreIngress(ctx, management, canEnable)
	if ingressHostsOverlap(mcp.desired, management.desired) {
		management.err = errors.New("management and MCP Ingresses share a host in the same ingress class")
		mcp.err = management.err
	}

	// A peer may keep its current routes when its new configuration is invalid.
	// Use the API reader so a successful delete with finalizers still blocks acquisition.
	r.findBlockingPeer(ctx, &mcp, management.serviceName)
	r.findBlockingPeer(ctx, &management, mcp.serviceName)
	first, second := &mcp, &management
	if mcp.blocker != nil {
		first, second = &management, &mcp
	}
	if first.blocker != nil && second.blocker != nil &&
		metav1.IsControlledBy(first.blocker, core) && metav1.IsControlledBy(second.blocker, core) {
		// In a swap neither final spec can be written first. Release the contested
		// routes on the second Ingress, retaining its independently available hosts.
		first.err = r.releaseForSwap(ctx, core, second, first.blocker)
		if first.err == nil {
			r.findBlockingPeer(ctx, first, second.serviceName)
		}
	}
	firstErr := r.reconcileServiceIngress(ctx, core, *first)
	if second.blocker != nil && firstErr == nil {
		r.findBlockingPeer(ctx, second, first.serviceName)
	}
	secondErr := r.reconcileServiceIngress(ctx, core, *second)

	return errors.Join(firstErr, secondErr)
}

// findBlockingPeer records the live peer if it still serves a desired route.
func (r *RHAFPortalCoreReconciler) findBlockingPeer(ctx context.Context, target *coreIngress, peerName string) {
	target.blocker = nil
	if target.desired == nil || target.err != nil {
		return
	}
	peer := &networkingv1.Ingress{}
	if err := r.APIReader.Get(ctx, client.ObjectKey{Namespace: r.WorkloadNamespace, Name: peerName}, peer); err != nil {
		if client.IgnoreNotFound(err) != nil {
			target.err = fmt.Errorf("check hosts on %s Ingress: %w", peerName, err)
		}

		return
	}
	className, err := r.resolveIngressClass(ctx, peer.Spec.IngressClassName)
	if err != nil {
		// If class discovery fails, disjoint host lists are still safe to apply.
		if ingressRuleHostsOverlap(target.desired, &peer.Spec) {
			target.err = err
		}

		return
	}
	peer.Spec.IngressClassName = className
	if ingressHostsOverlap(target.desired, &peer.Spec) {
		target.blocker = peer
	}
}

func (r *RHAFPortalCoreReconciler) releaseForSwap(ctx context.Context, core *rhafv1alpha1.RHAFPortalCore, target *coreIngress, current *networkingv1.Ingress) error {
	var hosts []string
	for _, rule := range target.desired.Rules {
		if !ingressHasHost(&target.blocker.Spec, rule.Host) {
			hosts = append(hosts, rule.Host)
		}
	}
	if len(hosts) == 0 {
		return r.deleteCoreIngress(ctx, core, current)
	}

	return r.applyCoreIngress(ctx, core, current, newCoreIngressSpec(*target, target.desired.IngressClassName, hosts))
}

func (r *RHAFPortalCoreReconciler) reconcileServiceIngress(ctx context.Context, core *rhafv1alpha1.RHAFPortalCore, target coreIngress) error {
	err := target.err
	ingress := &networkingv1.Ingress{Name: target.serviceName, Namespace: r.WorkloadNamespace}
	switch {
	case err != nil:
	case target.blocker != nil:
		err = fmt.Errorf("%s Ingress still serves a host requested by %s", target.blocker.Name, target.serviceName)
	case !target.enabled():
		err = r.deleteCoreIngress(ctx, core, ingress)
	case target.desired != nil:
		err = r.applyCoreIngress(ctx, core, ingress, *target.desired)
	default:
		return nil
	}

	switch {
	case err != nil:
		setCondition(core, target.condition, metav1.ConditionFalse, reasonReconcileError, err.Error())
	case target.enabled():
		setCondition(core, target.condition, metav1.ConditionTrue, "Configured", target.serviceName+" HTTPS Ingress is configured")
	default:
		setCondition(core, target.condition, metav1.ConditionFalse, "Disabled", target.serviceName+" HTTPS Ingress is disabled")
	}

	return err
}

func (r *RHAFPortalCoreReconciler) desiredCoreIngress(ctx context.Context, target coreIngress, canEnable bool) (*networkingv1.IngressSpec, error) {
	if !canEnable || !target.enabled() {
		return nil, nil
	}
	if target.spec == nil || len(target.spec.Hosts) == 0 {
		return nil, fmt.Errorf("%s Ingress requires at least one host", target.serviceName)
	}
	for _, host := range target.spec.Hosts {
		validateHost := validation.IsDNS1123Subdomain
		if strings.HasPrefix(host, "*.") {
			validateHost = validation.IsWildcardDNS1123Subdomain
		}
		if problems := validateHost(host); len(problems) != 0 {
			return nil, fmt.Errorf("%s Ingress host %q is invalid: %s", target.serviceName, host, strings.Join(problems, ", "))
		}
	}
	className, err := r.resolveIngressClass(ctx, target.spec.ClassName)
	if err != nil {
		return nil, err
	}
	hosts := slices.Sorted(slices.Values(target.spec.Hosts))
	desired := newCoreIngressSpec(target, className, hosts)

	return &desired, nil
}

func ingressHostsOverlap(left, right *networkingv1.IngressSpec) bool {
	return left != nil && right != nil && reflect.DeepEqual(left.IngressClassName, right.IngressClassName) &&
		ingressRuleHostsOverlap(left, right)
}

func ingressRuleHostsOverlap(left, right *networkingv1.IngressSpec) bool {
	return slices.ContainsFunc(left.Rules, func(rule networkingv1.IngressRule) bool {
		return ingressHasHost(right, rule.Host)
	})
}

func ingressHasHost(spec *networkingv1.IngressSpec, host string) bool {
	return slices.ContainsFunc(spec.Rules, func(rule networkingv1.IngressRule) bool { return rule.Host == host })
}

func (r *RHAFPortalCoreReconciler) applyCoreIngress(ctx context.Context, core *rhafv1alpha1.RHAFPortalCore, ingress *networkingv1.Ingress, desired networkingv1.IngressSpec) error {
	operation, err := controllerutil.CreateOrUpdate(ctx, r.Client, ingress, func() error {
		if ingress.ResourceVersion != "" && !metav1.IsControlledBy(ingress, core) {
			return errors.New("existing Ingress is not owned by this Core installation")
		}
		ingress.Labels = labels.Merge(ingress.Labels, coreLabels(core))
		ingress.Spec = desired

		return controllerutil.SetControllerReference(core, ingress, r.Scheme())
	})
	if err != nil {
		return fmt.Errorf("apply %s Ingress: %w", ingress.Name, err)
	}
	logWorkloadChange(ctx, "Ingress", ingress.Name, operation)

	return nil
}

func (r *RHAFPortalCoreReconciler) deleteCoreIngress(ctx context.Context, core *rhafv1alpha1.RHAFPortalCore, ingress *networkingv1.Ingress) error {
	if err := r.Get(ctx, client.ObjectKeyFromObject(ingress), ingress); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !metav1.IsControlledBy(ingress, core) {
		return nil
	}

	if err := r.Delete(ctx, ingress, client.Preconditions{UID: &ingress.UID, ResourceVersion: &ingress.ResourceVersion}); err != nil {
		return client.IgnoreNotFound(err)
	}
	logWorkloadChange(ctx, "Ingress", ingress.Name, "delete requested")

	return nil
}

func newCoreIngressSpec(target coreIngress, className *string, hosts []string) networkingv1.IngressSpec {
	path := networkingv1.HTTPIngressPath{
		Path:     "/",
		PathType: new(networkingv1.PathTypePrefix),
		Backend: networkingv1.IngressBackend{Service: &networkingv1.IngressServiceBackend{
			Name: target.serviceName, Port: networkingv1.ServiceBackendPort{Name: target.portName},
		}},
	}
	rules := make([]networkingv1.IngressRule, 0, len(hosts))
	for _, host := range hosts {
		rules = append(rules, networkingv1.IngressRule{
			Host: host,
			HTTP: &networkingv1.HTTPIngressRuleValue{Paths: []networkingv1.HTTPIngressPath{path}},
		})
	}

	// A single empty TLS entry asks the controller to use its default certificate.
	tls := networkingv1.IngressTLS{}
	if target.spec.TLS != nil && target.spec.TLS.SecretName != nil {
		tls.SecretName = *target.spec.TLS.SecretName
		tls.Hosts = hosts
	}

	return networkingv1.IngressSpec{IngressClassName: className, Rules: rules, TLS: []networkingv1.IngressTLS{tls}}
}

func (r *RHAFPortalCoreReconciler) resolveIngressClass(ctx context.Context, explicit *string) (*string, error) {
	if explicit != nil {
		return explicit, nil
	}

	classes := &networkingv1.IngressClassList{}
	if err := r.APIReader.List(ctx, classes); err != nil {
		return nil, fmt.Errorf("list IngressClasses: %w", err)
	}
	// Follow defaulting in Kubernetes: the newest default wins, with name as
	// the tie-breaker. Resolving it explicitly also makes clearing an override work.
	var preferred *networkingv1.IngressClass
	for i := range classes.Items {
		class := &classes.Items[i]
		if class.Annotations[networkingv1.AnnotationIsDefaultIngressClass] != "true" {
			continue
		}
		if preferred == nil || class.CreationTimestamp.After(preferred.CreationTimestamp.Time) ||
			(class.CreationTimestamp.Equal(&preferred.CreationTimestamp) && class.Name < preferred.Name) {
			preferred = class
		}
	}
	if preferred == nil {
		return nil, nil
	}

	return &preferred.Name, nil
}
