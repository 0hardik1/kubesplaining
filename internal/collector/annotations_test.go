package collector

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0hardik1/kubesplaining/internal/models"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
)

// The tests write the key as a literal, not through lastAppliedAnnotation. A wrong
// value in the constant then fails the tests.
const (
	testLastAppliedKey = "kubectl.kubernetes.io/last-applied-configuration"
	testKeepKey        = "example.com/keep"
)

// lastAppliedValue returns what `kubectl apply` writes into the annotation: the
// applied manifest as one line of JSON.
func lastAppliedValue(t *testing.T, manifest map[string]any) string {
	t.Helper()
	encoded, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return string(encoded) + "\n"
}

// writtenSnapshot returns the bytes that `kubesplaining download` writes for the
// snapshot.
func writtenSnapshot(t *testing.T, snapshot models.Snapshot) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "snapshot.json")
	if err := WriteSnapshot(path, snapshot); err != nil {
		t.Fatalf("WriteSnapshot: %v", err)
	}
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	return string(written)
}

func TestLastAppliedAnnotationKey(t *testing.T) {
	t.Parallel()

	if lastAppliedAnnotation != testLastAppliedKey {
		t.Fatalf("lastAppliedAnnotation = %q, want %q", lastAppliedAnnotation, testLastAppliedKey)
	}
}

func TestWithoutLastApplied(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   map[string]string
		want map[string]string
	}{
		{name: "nil map", in: nil, want: nil},
		{name: "key absent", in: map[string]string{testKeepKey: "yes"}, want: map[string]string{testKeepKey: "yes"}},
		{name: "only the key", in: map[string]string{testLastAppliedKey: "{}"}, want: nil},
		{
			name: "key and other annotations",
			in: map[string]string{
				testLastAppliedKey:                   `{"stringData":{"password":"value"}}`,
				testKeepKey:                          "yes",
				"kubernetes.io/service-account.name": "builder",
			},
			want: map[string]string{
				testKeepKey:                          "yes",
				"kubernetes.io/service-account.name": "builder",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			before := maps.Clone(tt.in)
			got := withoutLastApplied(tt.in)

			if !maps.Equal(got, tt.want) {
				t.Errorf("withoutLastApplied() = %v, want %v", got, tt.want)
			}
			if (got == nil) != (tt.want == nil) {
				t.Errorf("withoutLastApplied() is nil = %t, want %t", got == nil, tt.want == nil)
			}
			if !maps.Equal(tt.in, before) {
				t.Errorf("the input map changed: got %v, want %v", tt.in, before)
			}
		})
	}
}

func TestUnstructuredWithoutLastApplied(t *testing.T) {
	t.Parallel()

	newObject := func(annotations map[string]any) unstructured.Unstructured {
		return unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "kyverno.io/v1",
			"kind":       "ClusterPolicy",
			"metadata": map[string]any{
				"name":        "require-labels",
				"annotations": annotations,
			},
			"spec": map[string]any{"background": true},
		}}
	}

	t.Run("key and other annotations", func(t *testing.T) {
		t.Parallel()

		in := newObject(map[string]any{testLastAppliedKey: "{}", testKeepKey: "yes"})
		got := unstructuredWithoutLastApplied(in)

		if want := map[string]string{testKeepKey: "yes"}; !maps.Equal(got.GetAnnotations(), want) {
			t.Errorf("annotations = %v, want %v", got.GetAnnotations(), want)
		}
		if got.GetName() != "require-labels" {
			t.Errorf("name = %q, the rest of the object must stay", got.GetName())
		}
		if _, ok := in.GetAnnotations()[testLastAppliedKey]; !ok {
			t.Error("the input object lost the annotation: the function must work on a copy")
		}
	})

	t.Run("only the key", func(t *testing.T) {
		t.Parallel()

		got := unstructuredWithoutLastApplied(newObject(map[string]any{testLastAppliedKey: "{}"}))

		if _, found, _ := unstructured.NestedFieldNoCopy(got.Object, "metadata", "annotations"); found {
			t.Error("an empty annotations field must be removed")
		}
	})

	t.Run("key absent", func(t *testing.T) {
		t.Parallel()

		got := unstructuredWithoutLastApplied(newObject(map[string]any{testKeepKey: "yes"}))

		if want := map[string]string{testKeepKey: "yes"}; !maps.Equal(got.GetAnnotations(), want) {
			t.Errorf("annotations = %v, want %v", got.GetAnnotations(), want)
		}
	})
}

// A sanitize helper gets a copy of the object struct, but the annotation map in
// that copy is the map of the object that the client returned. The helpers must
// not change that map.
func TestSanitizeDoesNotChangeTheClientObject(t *testing.T) {
	t.Parallel()

	annotations := func() map[string]string {
		return map[string]string{testLastAppliedKey: "{}", testKeepKey: "yes"}
	}
	kept := map[string]string{testKeepKey: "yes"}

	pod := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web", Annotations: annotations()}}
	if got := sanitizePod(pod, false); !maps.Equal(got.Annotations, kept) {
		t.Errorf("sanitizePod annotations = %v, want %v", got.Annotations, kept)
	}
	if !maps.Equal(pod.Annotations, annotations()) {
		t.Errorf("sanitizePod changed the client object: %v", pod.Annotations)
	}

	csr := certificatesv1.CertificateSigningRequest{ObjectMeta: metav1.ObjectMeta{Name: "client", Annotations: annotations()}}
	if got := sanitizeCSR(csr); !maps.Equal(got.Annotations, kept) {
		t.Errorf("sanitizeCSR annotations = %v, want %v", got.Annotations, kept)
	}
	if !maps.Equal(csr.Annotations, annotations()) {
		t.Errorf("sanitizeCSR changed the client object: %v", csr.Annotations)
	}
}

// This is the reported bug. `kubectl apply` puts the Secret values and the
// ConfigMap values into the last-applied-configuration annotation, and the
// collector copied that annotation into the snapshot.
func TestCollect_DropsLastAppliedFromSecretsAndConfigMaps(t *testing.T) {
	t.Parallel()

	const (
		secretValue    = "secretcanary7f3a9c2e"
		configMapValue = "configmapcanary51d8b0"
		privateKey     = "-----BEGIN PRIVATE KEY-----\n" + secretValue + "\n-----END PRIVATE KEY-----\n"
		caCertificate  = "-----BEGIN CERTIFICATE-----\n" + configMapValue + "\n-----END CERTIFICATE-----\n"
	)

	typed := []runtime.Object{
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "ingress-tls",
				Namespace: "app",
				Annotations: map[string]string{
					testLastAppliedKey: lastAppliedValue(t, map[string]any{
						"apiVersion": "v1",
						"kind":       "Secret",
						"metadata":   map[string]any{"annotations": map[string]any{}, "name": "ingress-tls", "namespace": "app"},
						"stringData": map[string]any{"tls.key": privateKey},
						"type":       "kubernetes.io/tls",
					}),
					"cert-manager.io/not-after": "2024-01-01T00:00:00Z",
				},
			},
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.key": []byte(privateKey)},
		},
		// istio-ca-root-cert is a named trust bundle: the collector reads its
		// certificates and keeps a summary. The value itself must stay out.
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "istio-ca-root-cert",
				Namespace: "app",
				Annotations: map[string]string{
					testLastAppliedKey: lastAppliedValue(t, map[string]any{
						"apiVersion": "v1",
						"kind":       "ConfigMap",
						"metadata":   map[string]any{"annotations": map[string]any{}, "name": "istio-ca-root-cert", "namespace": "app"},
						"data":       map[string]any{"root-cert.pem": caCertificate},
					}),
					testKeepKey: "yes",
				},
			},
			Data: map[string]string{"root-cert.pem": caCertificate},
		},
	}

	snapshot := collectForTest(t, Options{}, typed, nil)
	written := writtenSnapshot(t, snapshot)

	for _, forbidden := range []string{
		"last-applied-configuration",
		secretValue,
		configMapValue,
		"BEGIN PRIVATE KEY",
		"BEGIN CERTIFICATE",
	} {
		if strings.Contains(written, forbidden) {
			t.Errorf("the snapshot JSON contains %q", forbidden)
		}
	}

	if len(snapshot.Resources.SecretsMetadata) != 1 {
		t.Fatalf("secrets in snapshot = %d, want 1", len(snapshot.Resources.SecretsMetadata))
	}
	secret := snapshot.Resources.SecretsMetadata[0]
	if want := map[string]string{"cert-manager.io/not-after": "2024-01-01T00:00:00Z"}; !maps.Equal(secret.Annotations, want) {
		t.Errorf("Secret annotations = %v, want %v", secret.Annotations, want)
	}

	if len(snapshot.Resources.ConfigMaps) != 1 {
		t.Fatalf("configmaps in snapshot = %d, want 1", len(snapshot.Resources.ConfigMaps))
	}
	configMap := snapshot.Resources.ConfigMaps[0]
	if want := map[string]string{testKeepKey: "yes"}; !maps.Equal(configMap.Annotations, want) {
		t.Errorf("ConfigMap annotations = %v, want %v", configMap.Annotations, want)
	}
	if want := map[string]string{"root-cert.pem": ""}; !maps.Equal(configMap.Data, want) {
		t.Errorf("ConfigMap data = %v, want %v", configMap.Data, want)
	}
}

// Every object kind that the collector stores loses the annotation and keeps its
// other annotations. Each object below carries both.
func TestCollect_DropsLastAppliedFromEveryKind(t *testing.T) {
	t.Parallel()

	const secretValue = "everykindcanary93b1e4"

	// keepValues records one value for each object that the snapshot stores with
	// its annotations. The value in the snapshot proves two things: the collector
	// stored the object, and it kept the other annotation.
	var keepValues []string
	annotationsFor := func(kind string) (string, map[string]string) {
		keep := "keep-" + strings.ToLower(kind)
		return keep, map[string]string{
			testLastAppliedKey: lastAppliedValue(t, map[string]any{
				"kind":       kind,
				"stringData": map[string]any{"password": secretValue},
			}),
			testKeepKey: keep,
		}
	}
	meta := func(kind, namespace string) metav1.ObjectMeta {
		keep, annotations := annotationsFor(kind)
		keepValues = append(keepValues, keep)
		return metav1.ObjectMeta{Name: "fixture-" + strings.ToLower(kind), Namespace: namespace, Annotations: annotations}
	}
	// dynamicObject builds an object for the dynamic client. keepsAnnotations is
	// false for the kinds that the snapshot reduces to a summary.
	dynamicObject := func(apiVersion, kind, namespace string, keepsAnnotations bool) *unstructured.Unstructured {
		keep, annotations := annotationsFor(kind)
		if keepsAnnotations {
			keepValues = append(keepValues, keep)
		}
		metadata := map[string]any{
			"name": "fixture-" + strings.ToLower(kind),
			"annotations": map[string]any{
				testLastAppliedKey: annotations[testLastAppliedKey],
				testKeepKey:        annotations[testKeepKey],
			},
		}
		if namespace != "" {
			metadata["namespace"] = namespace
		}
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": apiVersion,
			"kind":       kind,
			"metadata":   metadata,
		}}
	}

	typed := []runtime.Object{
		&corev1.Namespace{ObjectMeta: meta("Namespace", "")},
		&corev1.ServiceAccount{ObjectMeta: meta("ServiceAccount", "app")},
		&rbacv1.Role{ObjectMeta: meta("Role", "app")},
		&rbacv1.ClusterRole{ObjectMeta: meta("ClusterRole", "")},
		&rbacv1.RoleBinding{ObjectMeta: meta("RoleBinding", "app")},
		&rbacv1.ClusterRoleBinding{ObjectMeta: meta("ClusterRoleBinding", "")},
		&corev1.Pod{ObjectMeta: meta("Pod", "app")},
		&appsv1.Deployment{ObjectMeta: meta("Deployment", "app")},
		&appsv1.DaemonSet{ObjectMeta: meta("DaemonSet", "app")},
		&appsv1.StatefulSet{ObjectMeta: meta("StatefulSet", "app")},
		&batchv1.Job{ObjectMeta: meta("Job", "app")},
		&batchv1.CronJob{ObjectMeta: meta("CronJob", "app")},
		&corev1.Secret{ObjectMeta: meta("Secret", "app"), Data: map[string][]byte{"password": []byte(secretValue)}},
		&corev1.ConfigMap{ObjectMeta: meta("ConfigMap", "app"), Data: map[string]string{"password": secretValue}},
		&corev1.Node{ObjectMeta: meta("Node", "")},
		&corev1.PersistentVolume{ObjectMeta: meta("PersistentVolume", "")},
		&corev1.PersistentVolumeClaim{ObjectMeta: meta("PersistentVolumeClaim", "app")},
		&corev1.Service{ObjectMeta: meta("Service", "app")},
		&networkingv1.NetworkPolicy{ObjectMeta: meta("NetworkPolicy", "app")},
		&certificatesv1.CertificateSigningRequest{
			ObjectMeta: meta("CertificateSigningRequest", ""),
			Spec:       certificatesv1.CertificateSigningRequestSpec{Request: []byte(secretValue)},
		},
		&admissionregistrationv1.ValidatingWebhookConfiguration{ObjectMeta: meta("ValidatingWebhookConfiguration", "")},
		&admissionregistrationv1.MutatingWebhookConfiguration{ObjectMeta: meta("MutatingWebhookConfiguration", "")},
		&admissionregistrationv1.ValidatingAdmissionPolicy{ObjectMeta: meta("ValidatingAdmissionPolicy", "")},
		&admissionregistrationv1.ValidatingAdmissionPolicyBinding{ObjectMeta: meta("ValidatingAdmissionPolicyBinding", "")},
		&admissionregistrationv1.MutatingAdmissionPolicy{ObjectMeta: meta("MutatingAdmissionPolicy", "")},
		&admissionregistrationv1.MutatingAdmissionPolicyBinding{ObjectMeta: meta("MutatingAdmissionPolicyBinding", "")},
	}
	dynamicObjects := []runtime.Object{
		dynamicObject("kyverno.io/v1", "ClusterPolicy", "", true),
		dynamicObject("kyverno.io/v1", "Policy", "app", true),
		dynamicObject("templates.gatekeeper.sh/v1", "ConstraintTemplate", "", true),
		dynamicObject("apiregistration.k8s.io/v1", "APIService", "", false),
		dynamicObject("cert-manager.io/v1", "Certificate", "app", false),
	}

	// The collector lists the Kyverno, Gatekeeper and cert-manager kinds only when
	// discovery reports their API groups.
	snapshot := collectForTest(t, Options{}, typed, dynamicObjects,
		"kyverno.io/v1", "templates.gatekeeper.sh/v1", "cert-manager.io/v1")
	written := writtenSnapshot(t, snapshot)

	for _, forbidden := range []string{"last-applied-configuration", secretValue} {
		if count := strings.Count(written, forbidden); count != 0 {
			t.Errorf("the snapshot JSON contains %q %d times, want 0", forbidden, count)
		}
	}
	for _, keep := range keepValues {
		if count := strings.Count(written, `"`+keep+`"`); count != 1 {
			t.Errorf("the snapshot JSON contains the annotation value %q %d times, want 1", keep, count)
		}
	}

	// The two summary kinds have no annotations in the snapshot. Check that the
	// collector stored them, so the checks above cover them.
	if len(snapshot.Resources.APIServices) != 1 {
		t.Errorf("APIServices in snapshot = %d, want 1", len(snapshot.Resources.APIServices))
	}
	if len(snapshot.Resources.CertManagerCertificates) != 1 {
		t.Errorf("cert-manager Certificates in snapshot = %d, want 1", len(snapshot.Resources.CertManagerCertificates))
	}
}
