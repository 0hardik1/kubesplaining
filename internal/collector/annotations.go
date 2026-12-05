package collector

import (
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// lastAppliedAnnotation is the annotation key
// kubectl.kubernetes.io/last-applied-configuration.
//
// Client-side `kubectl apply` writes the full applied manifest of an object into
// this annotation, as one JSON string. For a Secret, that manifest includes `data`
// or `stringData`. For a ConfigMap, it includes `data`. For a
// CertificateSigningRequest, it includes `spec.request`. The collector keeps those
// fields out of the snapshot, so the annotation must stay out too. If it does not,
// the values come back into the snapshot through the annotation.
//
// No analyzer reads this annotation. For the kinds that the collector stores in
// full (Pods, Roles, and so on), the annotation is only a second copy of the
// object, so it is removed there too. This keeps one simple rule: no object in a
// snapshot carries this annotation.
const lastAppliedAnnotation = corev1.LastAppliedConfigAnnotation

// withoutLastApplied returns the annotations of an object without the
// lastAppliedAnnotation key. All other annotations stay, because analyzers read
// them (for example the ServiceAccount annotations on token Secrets and the IRSA
// role annotation on ServiceAccounts).
//
// The function never changes its input. The input map belongs to the object that
// the client returned, even when the caller holds a copy of the object struct. When
// the key is present, the result is a new map. When the key is absent, the result
// is the input map, as before. When the key is the only one, the result is nil, so
// the JSON output has no empty `annotations` field.
//
// Every place where the collector stores an object must call this function, or
// unstructuredWithoutLastApplied for an object from the dynamic client.
func withoutLastApplied(annotations map[string]string) map[string]string {
	if _, ok := annotations[lastAppliedAnnotation]; !ok {
		return annotations
	}
	if len(annotations) == 1 {
		return nil
	}

	kept := make(map[string]string, len(annotations)-1)
	for key, value := range annotations {
		if key != lastAppliedAnnotation {
			kept[key] = value
		}
	}
	return kept
}

// unstructuredWithoutLastApplied is withoutLastApplied for an object from the
// dynamic client (Kyverno policies and Gatekeeper templates). It never changes its
// input: when the annotation is present, the result is a deep copy without it.
func unstructuredWithoutLastApplied(obj unstructured.Unstructured) unstructured.Unstructured {
	annotations := obj.GetAnnotations()
	if _, ok := annotations[lastAppliedAnnotation]; !ok {
		return obj
	}

	cleaned := obj.DeepCopy()
	// SetAnnotations(nil) removes the `annotations` field.
	cleaned.SetAnnotations(withoutLastApplied(annotations))
	return *cleaned
}

// unstructuredItemsWithoutLastApplied applies unstructuredWithoutLastApplied to
// each item and returns the results in a new slice.
func unstructuredItemsWithoutLastApplied(items []unstructured.Unstructured) []unstructured.Unstructured {
	if len(items) == 0 {
		return items
	}

	cleaned := make([]unstructured.Unstructured, 0, len(items))
	for _, item := range items {
		cleaned = append(cleaned, unstructuredWithoutLastApplied(item))
	}
	return cleaned
}
