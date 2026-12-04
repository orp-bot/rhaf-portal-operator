// Copyright 2026 The RHAF Portal Operator Authors
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	rhafv1alpha1 "github.com/rhaf-ai/rhaf-portal-operator/api/v1alpha1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestCoreIngressLifecycle(t *testing.T) {
	core := testCore()
	defaultClass := &networkingv1.IngressClass{ObjectMeta: metav1.ObjectMeta{
		Name: "nginx", Annotations: map[string]string{networkingv1.AnnotationIsDefaultIngressClass: "true"},
	}}
	reconciler, kube := newCoreReconciler(t, core, defaultClass)
	key := client.ObjectKey{Namespace: reconciler.WorkloadNamespace, Name: coreMCPServiceName}
	getIngress := func() *networkingv1.Ingress {
		t.Helper()
		ingress := &networkingv1.Ingress{}
		if err := kube.Get(t.Context(), key, ingress); err != nil {
			t.Fatal(err)
		}
		return ingress
	}

	reconcileCore(t, reconciler, core)
	ingress := getIngress()
	if !metav1.IsControlledBy(ingress, core) || ingress.Spec.IngressClassName == nil || *ingress.Spec.IngressClassName != "nginx" {
		t.Fatalf("Ingress owner/class = %v/%v", ingress.OwnerReferences, ingress.Spec.IngressClassName)
	}
	if len(ingress.Spec.Rules) != 1 || ingress.Spec.Rules[0].Host != "mcp.example.test" ||
		!reflect.DeepEqual(ingress.Spec.TLS, []networkingv1.IngressTLS{{}}) {
		t.Fatalf("default Ingress spec = %+v, want mcp.example.test with the default certificate", ingress.Spec)
	}
	path := ingress.Spec.Rules[0].HTTP.Paths[0]
	if path.Path != "/" || *path.PathType != networkingv1.PathTypePrefix || path.Backend.Service.Name != "rhaf-core-mcp" ||
		path.Backend.Service.Port.Name != "mcp" || ingress.Spec.DefaultBackend != nil {
		t.Fatalf("unexpected route to Core: %+v", path)
	}
	assertCondition(t, getCore(t, kube, core.Name), rhafv1alpha1.ConditionIngressConfigured, metav1.ConditionTrue, "Configured")
	reconcileCore(t, reconciler, core)
	if current := getIngress(); current.ResourceVersion != ingress.ResourceVersion {
		t.Fatal("reconciling the default Ingress rewrote it")
	}

	ingress.Labels = map[string]string{"custom": "keep", "app.kubernetes.io/managed-by": "old-value"}
	if err := kube.Update(t.Context(), ingress); err != nil {
		t.Fatal(err)
	}
	reconcileCore(t, reconciler, core)
	ingress = getIngress()
	assertOperatorLabels(t, "existing Ingress", ingress.Labels)
	if ingress.Labels["custom"] != "keep" {
		t.Fatalf("lost unrelated Ingress label: %v", ingress.Labels)
	}

	updateSpec := func(spec *rhafv1alpha1.RHAFPortalCoreIngressSpec) {
		t.Helper()
		current := getCore(t, kube, core.Name)
		current.Spec.MCP.Ingress = spec
		if err := kube.Update(t.Context(), current); err != nil {
			t.Fatal(err)
		}
		reconcileCore(t, reconciler, core)
	}
	updateSpec(&rhafv1alpha1.RHAFPortalCoreIngressSpec{
		ClassName: new("chosen"), Hosts: []string{"two.example.test", "one.example.test"},
		TLS: &rhafv1alpha1.RHAFPortalCoreIngressTLSSpec{SecretName: new("core-custom-tls")},
	})
	ingress = getIngress()
	if *ingress.Spec.IngressClassName != "chosen" || ingress.Spec.Rules[0].Host != "one.example.test" ||
		ingress.Spec.Rules[1].Host != "two.example.test" || ingress.Spec.TLS[0].SecretName != "core-custom-tls" ||
		!reflect.DeepEqual(ingress.Spec.TLS[0].Hosts, []string{"one.example.test", "two.example.test"}) {
		t.Fatalf("custom Ingress spec = %+v", ingress.Spec)
	}
	updateSpec(core.Spec.MCP.Ingress.DeepCopy())
	ingress = getIngress()
	if *ingress.Spec.IngressClassName != "nginx" || ingress.Spec.Rules[0].Host != "mcp.example.test" ||
		!reflect.DeepEqual(ingress.Spec.TLS, []networkingv1.IngressTLS{{}}) {
		t.Fatalf("reset Ingress spec = %+v", ingress.Spec)
	}
	updateSpec(&rhafv1alpha1.RHAFPortalCoreIngressSpec{Enabled: new(false)})
	if err := kube.Get(t.Context(), key, &networkingv1.Ingress{}); !apierrors.IsNotFound(err) {
		t.Fatalf("Ingress remaining after disabling, get error = %v", err)
	}
	assertCondition(t, getCore(t, kube, core.Name), rhafv1alpha1.ConditionIngressConfigured, metav1.ConditionFalse, "Disabled")
}

func TestEnabledCoreIngressRequiresHosts(t *testing.T) {
	for _, tc := range []struct {
		name string
		spec *rhafv1alpha1.RHAFPortalCoreIngressSpec
	}{
		{"missing-ingress", nil},
		{"default-enabled", &rhafv1alpha1.RHAFPortalCoreIngressSpec{}},
		{"explicit-enabled", &rhafv1alpha1.RHAFPortalCoreIngressSpec{Enabled: new(true), Hosts: []string{}}},
		{"one-empty-host", &rhafv1alpha1.RHAFPortalCoreIngressSpec{Hosts: []string{"valid.example.test", ""}}},
		{"bare-wildcard", &rhafv1alpha1.RHAFPortalCoreIngressSpec{Hosts: []string{"*"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core := testCore()
			core.Spec.Management.Ingress = tc.spec
			core.Spec.MCP.Ingress = &rhafv1alpha1.RHAFPortalCoreIngressSpec{Enabled: new(false)}
			reconciler, kube := newCoreReconciler(t, core)
			if _, err := reconciler.Reconcile(t.Context(), requestFor(core)); err == nil {
				t.Fatal("accepted enabled management Ingress without valid hosts")
			}
			key := client.ObjectKey{Namespace: reconciler.WorkloadNamespace, Name: coreManagementServiceName}
			if err := kube.Get(t.Context(), key, &networkingv1.Ingress{}); !apierrors.IsNotFound(err) {
				t.Fatalf("unexpected management Ingress, get error = %v", err)
			}
			assertCondition(t, getCore(t, kube, core.Name), rhafv1alpha1.ConditionManagementIngressConfigured, metav1.ConditionFalse, reasonReconcileError)
		})
	}
}

func TestCoreIngressPreservesExistingUnownedResource(t *testing.T) {
	core := testCore()
	foreign := &networkingv1.Ingress{Name: coreMCPServiceName, Namespace: "test"}
	reconciler, kube := newCoreReconciler(t, core, foreign)
	if _, err := reconciler.Reconcile(t.Context(), requestFor(core)); err == nil {
		t.Fatal("expected ownership conflict")
	}
	current := getCore(t, kube, core.Name)
	assertCondition(t, current, rhafv1alpha1.ConditionIngressConfigured, metav1.ConditionFalse, reasonReconcileError)
	current.Spec.MCP.Ingress = &rhafv1alpha1.RHAFPortalCoreIngressSpec{Enabled: new(false)}
	if err := kube.Update(t.Context(), current); err != nil {
		t.Fatal(err)
	}
	reconcileCore(t, reconciler, core)
	actual := &networkingv1.Ingress{}
	if err := kube.Get(t.Context(), client.ObjectKeyFromObject(foreign), actual); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(actual.Spec, foreign.Spec) || !reflect.DeepEqual(actual.Labels, foreign.Labels) || len(actual.OwnerReferences) > 0 {
		t.Fatalf("modified an existing, unowned Ingress: %+v", actual)
	}
}

func TestCoreIngressRoutesEachServiceIndependently(t *testing.T) {
	core := testCore()
	reconciler, kube := newCoreReconciler(t, core)
	mcpKey := client.ObjectKey{Namespace: "test", Name: "rhaf-core-mcp"}
	managementKey := client.ObjectKey{Namespace: "test", Name: "rhaf-core-management"}
	reconcileCore(t, reconciler, core)
	management := &networkingv1.Ingress{}
	if err := kube.Get(t.Context(), managementKey, management); err != nil {
		t.Fatal(err)
	}
	rule := management.Spec.Rules[0]
	if rule.Host != "management.example.test" || rule.HTTP.Paths[0].Backend.Service.Name != managementKey.Name ||
		rule.HTTP.Paths[0].Backend.Service.Port.Name != "management" || !reflect.DeepEqual(management.Spec.TLS, []networkingv1.IngressTLS{{}}) {
		t.Fatalf("unexpected default management Ingress: %+v", management.Spec)
	}

	core = getCore(t, kube, core.Name)
	core.Spec.Management.Ingress = &rhafv1alpha1.RHAFPortalCoreIngressSpec{Enabled: new(false)}
	if err := kube.Update(t.Context(), core); err != nil {
		t.Fatal(err)
	}
	reconcileCore(t, reconciler, core)
	if err := kube.Get(t.Context(), managementKey, &networkingv1.Ingress{}); !apierrors.IsNotFound(err) {
		t.Fatalf("management Ingress remained after disabling, get error = %v", err)
	}
	if err := kube.Get(t.Context(), mcpKey, &networkingv1.Ingress{}); err != nil {
		t.Fatalf("disabling management removed the MCP Ingress: %v", err)
	}

	core = getCore(t, kube, core.Name)
	core.Spec.Management.Ingress = &rhafv1alpha1.RHAFPortalCoreIngressSpec{}
	core.Spec.Management.Ingress.Hosts = []string{"management.example.test"}
	core.Spec.Management.Ingress.TLS = &rhafv1alpha1.RHAFPortalCoreIngressTLSSpec{SecretName: new("management-tls")}
	if err := kube.Update(t.Context(), core); err != nil {
		t.Fatal(err)
	}
	reconcileCore(t, reconciler, core)
	for _, tc := range []struct {
		key        client.ObjectKey
		port       string
		wantHost   string
		wantSecret string
	}{
		{mcpKey, "mcp", "mcp.example.test", ""},
		{managementKey, "management", "management.example.test", "management-tls"},
	} {
		ingress := &networkingv1.Ingress{}
		if err := kube.Get(t.Context(), tc.key, ingress); err != nil {
			t.Fatal(err)
		}
		rule := ingress.Spec.Rules[0]
		backend := rule.HTTP.Paths[0].Backend.Service
		if backend.Name != tc.key.Name || backend.Port.Name != tc.port || rule.Host != tc.wantHost ||
			ingress.Spec.TLS[0].SecretName != tc.wantSecret {
			t.Fatalf("unexpected Ingress %s: %+v", tc.key.Name, ingress.Spec)
		}
	}
	assertCondition(t, getCore(t, kube, core.Name), rhafv1alpha1.ConditionManagementIngressConfigured, metav1.ConditionTrue, "Configured")

	core = getCore(t, kube, core.Name)
	core.Spec.MCP.Ingress = &rhafv1alpha1.RHAFPortalCoreIngressSpec{Enabled: new(false)}
	if err := kube.Update(t.Context(), core); err != nil {
		t.Fatal(err)
	}
	reconcileCore(t, reconciler, core)
	if err := kube.Get(t.Context(), mcpKey, &networkingv1.Ingress{}); !apierrors.IsNotFound(err) {
		t.Fatalf("MCP Ingress remained enabled, get error = %v", err)
	}
	if err := kube.Get(t.Context(), managementKey, management); err != nil {
		t.Fatalf("disabling MCP removed the management Ingress: %v", err)
	}
	if len(management.Spec.Rules) != 1 || management.Spec.Rules[0].Host != "management.example.test" {
		t.Fatalf("disabling MCP changed the management hosts: %+v", management.Spec.Rules)
	}
}

func TestCoreIngressRejectsSharedExplicitHost(t *testing.T) {
	core := testCore()
	core.Spec.MCP.Ingress = &rhafv1alpha1.RHAFPortalCoreIngressSpec{Hosts: []string{"shared.example.test"}}
	core.Spec.Management.Ingress = core.Spec.MCP.Ingress.DeepCopy()
	reconciler, kube := newCoreReconciler(t, core)
	if _, err := reconciler.Reconcile(t.Context(), requestFor(core)); err == nil {
		t.Fatal("expected an error for the same explicit host")
	}
	current := getCore(t, kube, core.Name)
	assertCondition(t, current, rhafv1alpha1.ConditionManagementIngressConfigured, metav1.ConditionFalse, reasonReconcileError)
	assertCondition(t, current, rhafv1alpha1.ConditionIngressConfigured, metav1.ConditionFalse, reasonReconcileError)
}

func TestCoreIngressOverlapPreservesExistingIngresses(t *testing.T) {
	core := testCore()
	reconciler, kube := newCoreReconciler(t, core)
	reconcileCore(t, reconciler, core)

	getIngress := func(name string) *networkingv1.Ingress {
		t.Helper()
		ingress := &networkingv1.Ingress{}
		if err := kube.Get(t.Context(), client.ObjectKey{Namespace: reconciler.WorkloadNamespace, Name: name}, ingress); err != nil {
			t.Fatal(err)
		}
		return ingress
	}
	setHosts := func(mcp, management string) {
		t.Helper()
		current := getCore(t, kube, core.Name)
		current.Spec.MCP.Ingress.Hosts = []string{mcp}
		current.Spec.Management.Ingress.Hosts = []string{management}
		if err := kube.Update(t.Context(), current); err != nil {
			t.Fatal(err)
		}
	}

	mcp := getIngress(coreMCPServiceName)
	management := getIngress(coreManagementServiceName)
	setHosts("shared.example.test", "shared.example.test")
	if _, err := reconciler.Reconcile(t.Context(), requestFor(core)); err == nil {
		t.Fatal("expected a host overlap error")
	}
	for _, before := range []*networkingv1.Ingress{mcp, management} {
		after := getIngress(before.Name)
		if after.ResourceVersion != before.ResourceVersion || !reflect.DeepEqual(after.Spec, before.Spec) {
			t.Errorf("%s changed on overlap: version %s -> %s, rules %v -> %v",
				before.Name, before.ResourceVersion, after.ResourceVersion, before.Spec.Rules, after.Spec.Rules)
		}
	}

	setHosts("shared.example.test", "admin.example.test")
	reconcileCore(t, reconciler, core)
	for name, host := range map[string]string{coreMCPServiceName: "shared.example.test", coreManagementServiceName: "admin.example.test"} {
		if rules := getIngress(name).Spec.Rules; len(rules) != 1 || rules[0].Host != host {
			t.Errorf("%s rules after resolving overlap = %v, want host %s", name, rules, host)
		}
	}
}

func TestCoreIngressHostsUseResolvedClasses(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		mcp, management      *string
		addDefault, conflict bool
	}{
		{"distinct explicit classes", new("public"), new("private"), false, false},
		{"same explicit class", new("public"), new("public"), false, true},
		{"default matches explicit", nil, new("public"), true, true},
		{"default differs from explicit", nil, new("private"), true, false},
		{"both unspecified", nil, nil, false, true},
		{"unspecified and explicit", nil, new("private"), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core := testCore()
			core.Spec.Management.Ingress.Hosts = slices.Clone(core.Spec.MCP.Ingress.Hosts)
			core.Spec.MCP.Ingress.ClassName = tc.mcp
			core.Spec.Management.Ingress.ClassName = tc.management
			var objects []client.Object
			if tc.addDefault {
				objects = append(objects, &networkingv1.IngressClass{ObjectMeta: metav1.ObjectMeta{
					Name: "public", Annotations: map[string]string{networkingv1.AnnotationIsDefaultIngressClass: "true"},
				}})
			}
			r, kube := newCoreReconciler(t, objects...)
			err := r.reconcileIngresses(t.Context(), core, true)
			if (err != nil) != tc.conflict {
				t.Fatalf("reconcile error = %v, want conflict = %v", err, tc.conflict)
			}
			for _, name := range []string{coreMCPServiceName, coreManagementServiceName} {
				if exists(t, kube, name, &networkingv1.Ingress{}) == tc.conflict {
					t.Errorf("unexpected Ingress presence for %s", name)
				}
			}
		})
	}
}

func TestCoreIngressHostTransfers(t *testing.T) {
	const (
		mcp      = coreMCPServiceName
		mgmt     = coreManagementServiceName
		mcpHost  = "mcp.example.test"
		mgmtHost = "management.example.test"
		newHost  = "new.example.test"
	)
	for _, tc := range []struct {
		name                            string
		mcpHost, mgmtHost               string
		disableManagement, holdDeletion bool
		failWrite                       string
		wantWrites                      []string
		wantMCP, wantManagement         string
		wantErr                         bool
	}{
		{name: "management moves first", mcpHost: mgmtHost, mgmtHost: newHost,
			wantWrites: []string{"update " + mgmt, "update " + mcp}, wantMCP: mgmtHost, wantManagement: newHost},
		{name: "MCP moves first", mcpHost: newHost, mgmtHost: mcpHost,
			wantWrites: []string{"update " + mcp, "update " + mgmt}, wantMCP: newHost, wantManagement: mcpHost},
		{name: "failed move blocks acquisition", mcpHost: mgmtHost, mgmtHost: newHost, failWrite: "update " + mgmt,
			wantWrites: []string{"update " + mgmt}, wantMCP: mcpHost, wantManagement: mgmtHost, wantErr: true},
		{name: "failed delete blocks acquisition", mcpHost: mgmtHost, disableManagement: true, failWrite: "delete " + mgmt,
			wantWrites: []string{"delete " + mgmt}, wantMCP: mcpHost, wantManagement: mgmtHost, wantErr: true},
		{name: "pending deletion blocks acquisition", mcpHost: mgmtHost, disableManagement: true, holdDeletion: true,
			wantWrites: []string{"delete " + mgmt}, wantMCP: mcpHost, wantManagement: mgmtHost, wantErr: true},
		{name: "delete releases host", mcpHost: mgmtHost, disableManagement: true,
			wantWrites: []string{"delete " + mgmt, "update " + mcp}, wantMCP: mgmtHost},
		{name: "invalid management keeps its host", mcpHost: mgmtHost, mgmtHost: "",
			wantMCP: mcpHost, wantManagement: mgmtHost, wantErr: true},
		{name: "invalid MCP permits independent management update", mcpHost: "", mgmtHost: newHost,
			wantWrites: []string{"update " + mgmt}, wantMCP: mcpHost, wantManagement: newHost, wantErr: true},
		{name: "failed update permits independent management update", mcpHost: "other.example.test", mgmtHost: newHost, failWrite: "update " + mcp,
			wantWrites: []string{"update " + mcp, "update " + mgmt}, wantMCP: mcpHost, wantManagement: newHost, wantErr: true},
		{name: "swap releases before reacquiring", mcpHost: mgmtHost, mgmtHost: mcpHost,
			wantWrites: []string{"delete " + mcp, "update " + mgmt, "create " + mcp}, wantMCP: mgmtHost, wantManagement: mcpHost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			core := testCore()
			var writes []string
			record := func(operation string, obj client.Object) error {
				write := operation + " " + obj.GetName()
				writes = append(writes, write)
				if write == tc.failWrite {
					return errors.New("injected write failure")
				}
				return nil
			}
			kube := fake.NewClientBuilder().WithScheme(coreTestScheme(t)).Build()
			r := &RHAFPortalCoreReconciler{Client: kube, APIReader: kube, WorkloadNamespace: "test"}
			if err := r.reconcileIngresses(t.Context(), core, true); err != nil {
				t.Fatal(err)
			}
			if tc.holdDeletion {
				peer := &networkingv1.Ingress{}
				if !exists(t, kube, mgmt, peer) {
					t.Fatal("management Ingress missing")
				}
				peer.Finalizers = []string{"example.test/hold"}
				if err := kube.Update(t.Context(), peer); err != nil {
					t.Fatal(err)
				}
			}
			r.Client = interceptor.NewClient(kube, interceptor.Funcs{
				Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
					if err := record("update", obj); err != nil {
						return err
					}
					return c.Update(ctx, obj, opts...)
				},
				Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
					if err := record("delete", obj); err != nil {
						return err
					}
					return c.Delete(ctx, obj, opts...)
				},
				Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					if err := record("create", obj); err != nil {
						return err
					}
					return c.Create(ctx, obj, opts...)
				},
			})
			core.Spec.MCP.Ingress.Hosts = []string{tc.mcpHost}
			core.Spec.Management.Ingress.Hosts = []string{tc.mgmtHost}
			core.Spec.Management.Ingress.Enabled = new(!tc.disableManagement)
			err := r.reconcileIngresses(t.Context(), core, true)
			if (err != nil) != tc.wantErr || !slices.Equal(writes, tc.wantWrites) {
				t.Fatalf("writes = %v, error = %v; want %v, error = %v", writes, err, tc.wantWrites, tc.wantErr)
			}
			for name, want := range map[string]string{mcp: tc.wantMCP, mgmt: tc.wantManagement} {
				ing := &networkingv1.Ingress{}
				present := exists(t, kube, name, ing)
				if present != (want != "") || present && (len(ing.Spec.Rules) != 1 || ing.Spec.Rules[0].Host != want) {
					t.Errorf("%s present = %t, rules = %v, want host %q", name, present, ing.Spec.Rules, want)
				}
			}
		})
	}
}

func TestCoreIngressSwapRetainsIndependentHost(t *testing.T) {
	core := testCore()
	const kept = "kept.example.test"
	core.Spec.MCP.Ingress.Hosts = append(core.Spec.MCP.Ingress.Hosts, kept)
	core.Spec.MCP.Ingress.TLS = &rhafv1alpha1.RHAFPortalCoreIngressTLSSpec{SecretName: new("mcp-tls")}
	kube := fake.NewClientBuilder().WithScheme(coreTestScheme(t)).Build()
	r := &RHAFPortalCoreReconciler{Client: kube, APIReader: kube, WorkloadNamespace: "test"}
	if err := r.reconcileIngresses(t.Context(), core, true); err != nil {
		t.Fatal(err)
	}

	var mcpUpdates [][]string
	r.Client = interceptor.NewClient(kube, interceptor.Funcs{Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
		if ing, ok := obj.(*networkingv1.Ingress); ok && ing.Name == coreMCPServiceName {
			var hosts []string
			for _, rule := range ing.Spec.Rules {
				hosts = append(hosts, rule.Host)
			}
			if !slices.Equal(ing.Spec.TLS[0].Hosts, hosts) {
				t.Errorf("TLS hosts %v do not match rules %v", ing.Spec.TLS[0].Hosts, hosts)
			}
			mcpUpdates = append(mcpUpdates, hosts)
		}
		return c.Update(ctx, obj, opts...)
	}})
	core.Spec.MCP.Ingress.Hosts[0], core.Spec.Management.Ingress.Hosts[0] = core.Spec.Management.Ingress.Hosts[0], core.Spec.MCP.Ingress.Hosts[0]
	if err := r.reconcileIngresses(t.Context(), core, true); err != nil {
		t.Fatal(err)
	}
	if want := [][]string{{kept}, {kept, "management.example.test"}}; !reflect.DeepEqual(mcpUpdates, want) {
		t.Fatalf("MCP host updates = %v, want %v", mcpUpdates, want)
	}
}
