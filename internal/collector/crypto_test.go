package collector

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/0hardik1/kubesplaining/internal/cryptoinfo"
	"github.com/0hardik1/kubesplaining/internal/cryptoinfo/cryptotest"
	"github.com/0hardik1/kubesplaining/internal/models"
	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	fakediscovery "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
)

// newProbeServer starts a TLS server and returns a rest.Config that trusts it.
// configure can narrow the server's TLS settings.
func newProbeServer(t *testing.T, configure func(*tls.Config)) *rest.Config {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"gitVersion":"v1.35.0"}`))
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	if configure != nil {
		configure(server.TLS)
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	return &rest.Config{Host: server.URL, TLSClientConfig: rest.TLSClientConfig{CAData: ca}}
}

func TestProbeAPIServerTLS_NegotiatesHybridGroup(t *testing.T) {
	t.Parallel()
	observation, err := probeAPIServerTLS(context.Background(), newProbeServer(t, nil))
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if observation == nil {
		t.Fatal("probe returned no observation for an HTTPS endpoint")
	}
	if observation.Version != "TLS 1.3" {
		t.Errorf("version = %q, want TLS 1.3", observation.Version)
	}
	// A Go server with default settings picks the hybrid group the probe offers.
	if observation.KeyExchangeGroup != "X25519MLKEM768" {
		t.Errorf("group = %q, want X25519MLKEM768", observation.KeyExchangeGroup)
	}
	if observation.CipherSuite == "" || len(observation.OfferedGroups) != len(probeGroups) {
		t.Errorf("observation is incomplete: %+v", observation)
	}
	// The second handshake offers only the ML-KEM-1024 hybrid. A current Go
	// server accepts it, though it picked X25519MLKEM768 in the first one.
	if !observation.MLKEM1024Probed || observation.MLKEM1024Group != "SecP384r1MLKEM1024" {
		t.Errorf("ML-KEM-1024 probe = %v %q, want true SecP384r1MLKEM1024", observation.MLKEM1024Probed, observation.MLKEM1024Group)
	}
	if !observation.ChainVerified || len(observation.Chain) == 0 {
		t.Fatalf("expected a verified chain, got %+v", observation)
	}
	if observation.Chain[0].Key.Algorithm == "" || observation.Chain[0].Fingerprint == "" {
		t.Errorf("chain entry is not summarized: %+v", observation.Chain[0])
	}
}

func TestProbeAPIServerTLS_ClassicalOnlyServer(t *testing.T) {
	t.Parallel()
	config := newProbeServer(t, func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} })
	observation, err := probeAPIServerTLS(context.Background(), config)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if observation.KeyExchangeGroup != "X25519" {
		t.Errorf("group = %q, want X25519 (the server offers no hybrid group)", observation.KeyExchangeGroup)
	}
	// The refusal of the second handshake is a result, not an error.
	if !observation.MLKEM1024Probed || observation.MLKEM1024Group != "" {
		t.Errorf("ML-KEM-1024 probe = %v %q, want true and no group", observation.MLKEM1024Probed, observation.MLKEM1024Group)
	}
}

// A server like kube-apiserver built with Go 1.24 or 1.25: it has the
// X25519MLKEM768 hybrid and no ML-KEM-1024 group.
func TestProbeAPIServerTLS_HybridWithoutMLKEM1024(t *testing.T) {
	t.Parallel()
	config := newProbeServer(t, func(c *tls.Config) {
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}
	})
	observation, err := probeAPIServerTLS(context.Background(), config)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if observation.KeyExchangeGroup != "X25519MLKEM768" {
		t.Errorf("group = %q, want X25519MLKEM768", observation.KeyExchangeGroup)
	}
	if !observation.MLKEM1024Probed || observation.MLKEM1024Group != "" {
		t.Errorf("ML-KEM-1024 probe = %v %q, want true and no group", observation.MLKEM1024Probed, observation.MLKEM1024Group)
	}
}

func TestProbeAPIServerTLS_TLS12Server(t *testing.T) {
	t.Parallel()
	config := newProbeServer(t, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 })
	observation, err := probeAPIServerTLS(context.Background(), config)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if observation.Version != "TLS 1.2" {
		t.Errorf("version = %q, want TLS 1.2", observation.Version)
	}
	// Below TLS 1.3 there are no hybrid groups, so there is no second handshake.
	if observation.MLKEM1024Probed {
		t.Error("the ML-KEM-1024 handshake ran against a TLS 1.2 endpoint")
	}
}

func TestProbeAPIServerTLS_InsecureSkipsVerification(t *testing.T) {
	t.Parallel()
	config := newProbeServer(t, nil)
	config.CAData = nil
	config.Insecure = true
	observation, err := probeAPIServerTLS(context.Background(), config)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if observation.ChainVerified {
		t.Error("ChainVerified = true under Insecure")
	}
	if len(observation.Chain) == 0 {
		t.Error("the presented chain should still be summarized")
	}
}

func TestProbeAPIServerTLS_PlainHTTPAndFailure(t *testing.T) {
	t.Parallel()
	observation, err := probeAPIServerTLS(context.Background(), &rest.Config{Host: "http://127.0.0.1:1"})
	if observation != nil || err != nil {
		t.Errorf("plain HTTP: got (%v, %v), want (nil, nil)", observation, err)
	}

	// An endpoint that does not trust the server certificate: the handshake fails
	// and the probe reports an error, not a partial observation.
	config := newProbeServer(t, nil)
	config.CAData = cryptotest.CertPEM(t, cryptotest.P256, "another-ca", true)
	if observation, err := probeAPIServerTLS(context.Background(), config); err == nil {
		t.Errorf("expected a handshake error, got %+v", observation)
	}
}

func TestIsTrustBundleConfigMap(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		namespace, name string
		want            bool
	}{
		{"default", "kube-root-ca.crt", true},
		{"kube-system", "extension-apiserver-authentication", true},
		{"default", "extension-apiserver-authentication", false},
		{"istio-system", "istio-ca-root-cert", true},
		{"default", "app-config", false},
		{"kube-system", "coredns", false},
	} {
		if got := isTrustBundleConfigMap(tc.namespace, tc.name); got != tc.want {
			t.Errorf("isTrustBundleConfigMap(%q, %q) = %v, want %v", tc.namespace, tc.name, got, tc.want)
		}
	}
}

// collectForTest runs Collect against fake clients that hold the given objects.
func collectForTest(t *testing.T, opts Options, typed []runtime.Object, dynamicObjects []runtime.Object, groups ...string) models.Snapshot {
	t.Helper()
	client := fake.NewClientset(typed...)
	discovery, ok := client.Discovery().(*fakediscovery.FakeDiscovery)
	if !ok {
		t.Fatal("fake clientset has no fake discovery")
	}
	for _, group := range groups {
		discovery.Resources = append(discovery.Resources, &metav1.APIResourceList{GroupVersion: group})
	}

	listKinds := map[schema.GroupVersionResource]string{
		{Group: "apiregistration.k8s.io", Version: "v1", Resource: "apiservices"}: "APIServiceList",
		certManagerCertificatesGVR: "CertificateList",

		// The policy engine kinds. The collector lists them only when a test
		// reports their API groups.
		{Group: "kyverno.io", Version: "v1", Resource: "clusterpolicies"}:                  "ClusterPolicyList",
		{Group: "kyverno.io", Version: "v1", Resource: "policies"}:                         "PolicyList",
		{Group: "templates.gatekeeper.sh", Version: "v1", Resource: "constrainttemplates"}: "ConstraintTemplateList",
	}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, dynamicObjects...)

	snapshot, err := New(client, dyn, &rest.Config{Host: "http://127.0.0.1:1"}, opts).Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	return snapshot
}

func cryptoFixtureObjects(t *testing.T) (typed, dynamicObjects []runtime.Object) {
	t.Helper()
	clusterCA := cryptotest.CertPEM(t, cryptotest.RSA2048, "kubernetes", true)
	leaf := cryptotest.CertPEM(t, cryptotest.P256, "app.example.com", false)
	aggregatorCA := cryptotest.CertPEM(t, cryptotest.P384, "aggregator", true)

	typed = []runtime.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-a"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-b"}},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "kube-root-ca.crt", Namespace: "team-a"},
			Data:       map[string]string{"ca.crt": string(clusterCA)},
		},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "kube-root-ca.crt", Namespace: "team-b"},
			Data:       map[string]string{"ca.crt": string(clusterCA)},
		},
		// Not on the trust-bundle list: its certificate must not be summarized.
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "app-config", Namespace: "team-a"},
			Data:       map[string]string{"bundle.pem": string(aggregatorCA)},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "app-tls", Namespace: "team-a"},
			Type:       corev1.SecretTypeTLS,
			Data:       map[string][]byte{"tls.crt": leaf, "tls.key": []byte("-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----\n")},
		},
		&certificatesv1.CertificateSigningRequest{
			ObjectMeta: metav1.ObjectMeta{Name: "csr-node"},
			Spec: certificatesv1.CertificateSigningRequestSpec{
				Request:    cryptotest.CSRPEM(t, cryptotest.P256, "system:node:n1"),
				SignerName: "kubernetes.io/kube-apiserver-client-kubelet",
				Username:   "system:node:n1",
			},
		},
	}

	apiService := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apiregistration.k8s.io/v1",
		"kind":       "APIService",
		"metadata":   map[string]any{"name": "v1beta1.metrics.k8s.io"},
		"spec": map[string]any{
			"caBundle": base64.StdEncoding.EncodeToString(aggregatorCA),
			"service":  map[string]any{"namespace": "kube-system", "name": "metrics-server"},
		},
	}}
	certificate := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cert-manager.io/v1",
		"kind":       "Certificate",
		"metadata":   map[string]any{"name": "web", "namespace": "team-a"},
		"spec": map[string]any{
			"secretName": "web-tls",
			"issuerRef":  map[string]any{"name": "internal-ca", "kind": "ClusterIssuer"},
			"privateKey": map[string]any{"algorithm": "ECDSA", "size": int64(256)},
		},
	}}
	return typed, []runtime.Object{apiService, certificate}
}

func findCertificate(snapshot models.Snapshot, kind, name string) *models.CertificateSummary {
	for i, cert := range snapshot.Crypto.Certificates {
		for _, source := range cert.Sources {
			if source.Kind == kind && source.Name == name {
				return &snapshot.Crypto.Certificates[i]
			}
		}
	}
	return nil
}

func TestCollect_DerivesCertificateSummaries(t *testing.T) {
	t.Parallel()
	typed, dynamicObjects := cryptoFixtureObjects(t)
	snapshot := collectForTest(t, Options{}, typed, dynamicObjects, "cert-manager.io/v1")

	rootCA := findCertificate(snapshot, "ConfigMap", "kube-root-ca.crt")
	if rootCA == nil {
		t.Fatalf("kube-root-ca.crt was not summarized: %+v", snapshot.Crypto.Certificates)
	}
	if rootCA.Key.Label() != "RSA-2048" || !rootCA.IsCA {
		t.Errorf("cluster CA summary wrong: %+v", rootCA)
	}
	if len(rootCA.Sources) != 2 {
		t.Errorf("the CA is in two namespaces, got %d sources: %+v", len(rootCA.Sources), rootCA.Sources)
	}

	if aggregator := findCertificate(snapshot, "APIService", "v1beta1.metrics.k8s.io"); aggregator == nil || aggregator.Key.Label() != "ECDSA P-384" {
		t.Errorf("APIService CA bundle summary wrong: %+v", aggregator)
	}
	if got := findCertificate(snapshot, "ConfigMap", "app-config"); got != nil {
		t.Errorf("a ConfigMap that is not a named trust bundle was summarized: %+v", got)
	}

	// The opt-in is off, so no Secret value is read.
	if got := findCertificate(snapshot, "Secret", "app-tls"); got != nil {
		t.Errorf("a TLS Secret was summarized without the opt-in: %+v", got)
	}
	if snapshot.Crypto.TLSSecretsInspected {
		t.Error("TLSSecretsInspected = true without the opt-in")
	}

	if len(snapshot.Resources.CertificateSigningRequests) != 1 {
		t.Fatalf("got %d CSRs, want 1", len(snapshot.Resources.CertificateSigningRequests))
	}
	if key := snapshot.Resources.CertificateSigningRequests[0].RequestKey; key == nil || key.Label() != "ECDSA P-256" {
		t.Errorf("CSR request key = %+v, want ECDSA P-256", key)
	}

	if len(snapshot.Resources.CertManagerCertificates) != 1 {
		t.Fatalf("got %d cert-manager Certificates, want 1", len(snapshot.Resources.CertManagerCertificates))
	}
	got := snapshot.Resources.CertManagerCertificates[0]
	want := models.CertManagerCertificate{Name: "web", Namespace: "team-a", SecretName: "web-tls", IssuerName: "internal-ca", IssuerKind: "ClusterIssuer", KeyAlgorithm: "ECDSA", KeySize: 256}
	if got != want {
		t.Errorf("cert-manager Certificate = %+v, want %+v", got, want)
	}
}

// A TLS Secret whose tls.crt holds no certificate block is counted, so the
// collector can warn that it is missing from the inventory.
func TestIndexTLSSecretCertificates_CountsUnreadableSecrets(t *testing.T) {
	t.Parallel()
	secret := func(name, crt string) corev1.Secret {
		return corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "web", Name: name},
			Type:       corev1.SecretTypeTLS,
			Data:       map[string][]byte{corev1.TLSCertKey: []byte(crt), corev1.TLSPrivateKeyKey: []byte("not read")},
		}
	}
	for name, tc := range map[string]struct {
		crt        string
		wantFailed int
		wantListed int
	}{
		"real certificate":   {string(cryptotest.CertPEM(t, cryptotest.RSA2048, "a.example.com", false)), 0, 1},
		"placeholder text":   {"-----BEGIN CERTIFICATE-----\nplaceholder\n-----END CERTIFICATE-----\n", 1, 0},
		"not PEM at all":     {"hello", 1, 0},
		"empty":              {"", 0, 0},
		"block is not X.509": {"-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n", 1, 0},
	} {
		index := cryptoinfo.NewIndex()
		if got := indexTLSSecretCertificates(index, secret("s", tc.crt)); got != tc.wantFailed {
			t.Errorf("%s: failed = %d, want %d", name, got, tc.wantFailed)
		}
		if got := len(index.List()); got != tc.wantListed {
			t.Errorf("%s: listed %d certificates, want %d", name, got, tc.wantListed)
		}
	}
}

func TestCollect_TLSSecretOptIn(t *testing.T) {
	t.Parallel()
	typed, dynamicObjects := cryptoFixtureObjects(t)
	snapshot := collectForTest(t, Options{InspectTLSSecrets: true}, typed, dynamicObjects)

	leaf := findCertificate(snapshot, "Secret", "app-tls")
	if leaf == nil {
		t.Fatalf("the TLS Secret certificate was not summarized: %+v", snapshot.Crypto.Certificates)
	}
	if leaf.Key.Label() != "ECDSA P-256" || leaf.Sources[0].Role != models.CertRoleLeaf || leaf.Sources[0].Field != "tls.crt" {
		t.Errorf("leaf summary wrong: %+v", leaf)
	}
	if !snapshot.Crypto.TLSSecretsInspected {
		t.Error("TLSSecretsInspected = false with the opt-in")
	}
	// cert-manager.io is not served in this run, so the list is skipped.
	if len(snapshot.Resources.CertManagerCertificates) != 0 {
		t.Errorf("cert-manager Certificates collected without the API group: %+v", snapshot.Resources.CertManagerCertificates)
	}
}

// The privacy contract: a snapshot holds summaries, never certificate bytes,
// key material or ConfigMap values.
func TestCollect_SnapshotHoldsNoCertificateBytes(t *testing.T) {
	t.Parallel()
	typed, dynamicObjects := cryptoFixtureObjects(t)
	snapshot := collectForTest(t, Options{InspectTLSSecrets: true}, typed, dynamicObjects, "cert-manager.io/v1")

	encoded, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	text := string(encoded)
	for _, marker := range []string{"BEGIN CERTIFICATE", "BEGIN PRIVATE KEY", "BEGIN CERTIFICATE REQUEST", "secret\\n"} {
		if strings.Contains(text, marker) {
			t.Errorf("snapshot JSON contains %q", marker)
		}
	}
	for _, cm := range snapshot.Resources.ConfigMaps {
		for key, value := range cm.Data {
			if value != "" {
				t.Errorf("ConfigMap %s/%s key %q kept its value", cm.Namespace, cm.Name, key)
			}
		}
	}
}

// The HTTP result of the probe request does not matter. An endpoint that
// refuses an anonymous GET /version still completed the handshake.
func TestProbeAPIServerTLS_KeepsObservationOnHTTPError(t *testing.T) {
	t.Parallel()
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError} {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
		}))
		server.StartTLS()
		t.Cleanup(server.Close)
		ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})

		observation, err := probeAPIServerTLS(context.Background(), &rest.Config{Host: server.URL, TLSClientConfig: rest.TLSClientConfig{CAData: ca}})
		if err != nil || observation == nil {
			t.Fatalf("status %d: probe = (%v, %v), want an observation", status, observation, err)
		}
		if observation.KeyExchangeGroup != "X25519MLKEM768" || len(observation.Chain) == 0 {
			t.Errorf("status %d: observation is incomplete: %+v", status, observation)
		}
	}
}

// A rest.Config with no TLS settings makes rest.TLSConfigFor return nil. The
// probe then verifies against the system roots. The test server is not in
// them, so the handshake fails: the point is that the probe reports a
// verification error and does not use a nil TLS config.
func TestProbeAPIServerTLS_NoTLSSettings(t *testing.T) {
	t.Parallel()
	config := newProbeServer(t, nil)
	config.TLSClientConfig = rest.TLSClientConfig{}
	if tlsConfig, err := rest.TLSConfigFor(config); err != nil || tlsConfig != nil {
		t.Fatalf("precondition: rest.TLSConfigFor = (%v, %v), want (nil, nil)", tlsConfig, err)
	}
	observation, err := probeAPIServerTLS(context.Background(), config)
	if err == nil {
		t.Fatalf("expected a certificate verification error, got %+v", observation)
	}
	if !strings.Contains(err.Error(), "certificate") {
		t.Errorf("error = %v, want a certificate verification error", err)
	}
}

// jwksDocument builds a JWKS with one RSA key and one P-384 key.
func jwksDocument(t *testing.T) []byte {
	t.Helper()
	modulus := cryptotest.RSAModulus(t, cryptotest.RSA2048)
	doc := map[string]any{"keys": []map[string]any{
		{"kty": "RSA", "kid": "rsa-key", "use": "sig", "alg": "RS256", "n": base64.RawURLEncoding.EncodeToString(modulus.Bytes()), "e": "AQAB"},
		{"kty": "EC", "kid": "ec-key", "use": "sig", "alg": "ES384", "crv": "P-384", "x": "AA", "y": "AA"},
	}}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal JWKS: %v", err)
	}
	return data
}

// The live path over a real connection: a real clientset against a TLS server
// that serves /version and the issuer JWKS. Every other request gets a 404,
// which the collector records as a warning. This covers what the fake
// clientset cannot: the JWKS request, the Go version of the server and the
// handshake probe inside Collect.
func TestCollect_CryptographyOverRealConnection(t *testing.T) {
	t.Parallel()
	jwks := jwksDocument(t)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/version":
			_, _ = w.Write([]byte(`{"major":"1","minor":"35","gitVersion":"v1.35.0","goVersion":"go1.25.3","platform":"linux/amd64"}`))
		case serviceAccountJWKSPath:
			_, _ = w.Write(jwks)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`))
		}
	}))
	server.StartTLS()
	t.Cleanup(server.Close)

	config := &rest.Config{
		Host:            server.URL,
		TLSClientConfig: rest.TLSClientConfig{CAData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})},
	}
	client, err := kubernetes.NewForConfig(config)
	if err != nil {
		t.Fatalf("clientset: %v", err)
	}
	dyn, err := dynamic.NewForConfig(config)
	if err != nil {
		t.Fatalf("dynamic client: %v", err)
	}

	snapshot, err := New(client, dyn, config, Options{Parallelism: 4}).Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}

	if snapshot.Metadata.ClusterVersion != "v1.35.0" || snapshot.Metadata.APIServerGoVersion != "go1.25.3" {
		t.Errorf("version = %q, Go version = %q", snapshot.Metadata.ClusterVersion, snapshot.Metadata.APIServerGoVersion)
	}

	observed := snapshot.Crypto.APIServerTLS
	if observed == nil {
		t.Fatalf("no handshake observation; warnings: %v", snapshot.Metadata.CollectionWarnings)
	}
	if observed.Version != "TLS 1.3" || observed.KeyExchangeGroup != "X25519MLKEM768" || !observed.ChainVerified || !observed.MLKEM1024Probed {
		t.Errorf("handshake observation = %+v", observed)
	}

	if !snapshot.Crypto.ServiceAccountKeysObserved || len(snapshot.Crypto.ServiceAccountKeys) != 2 {
		t.Fatalf("token keys = %+v (observed %v); warnings: %v", snapshot.Crypto.ServiceAccountKeys, snapshot.Crypto.ServiceAccountKeysObserved, snapshot.Metadata.CollectionWarnings)
	}
	labels := map[string]string{}
	for _, key := range snapshot.Crypto.ServiceAccountKeys {
		labels[key.KeyID] = key.Algorithm + " " + key.Key.Label()
	}
	if labels["rsa-key"] != "RS256 RSA-2048" || labels["ec-key"] != "ES384 ECDSA P-384" {
		t.Errorf("token keys = %v", labels)
	}
}

// An API server that does not serve issuer discovery (404), or that refuses
// the request (403), must not fail the scan.
func TestCollect_JWKSUnavailable(t *testing.T) {
	t.Parallel()
	for _, status := range []int{http.StatusNotFound, http.StatusForbidden} {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/version" {
				_, _ = w.Write([]byte(`{"gitVersion":"v1.35.0","goVersion":"go1.25.3"}`))
				return
			}
			code := http.StatusNotFound
			reason := "NotFound"
			if r.URL.Path == serviceAccountJWKSPath && status == http.StatusForbidden {
				code, reason = http.StatusForbidden, "Forbidden"
			}
			w.WriteHeader(code)
			_, _ = fmt.Fprintf(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":%q,"code":%d}`, reason, code)
		}))
		server.StartTLS()
		t.Cleanup(server.Close)

		config := &rest.Config{
			Host:            server.URL,
			TLSClientConfig: rest.TLSClientConfig{CAData: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})},
		}
		client, err := kubernetes.NewForConfig(config)
		if err != nil {
			t.Fatalf("clientset: %v", err)
		}
		dyn, err := dynamic.NewForConfig(config)
		if err != nil {
			t.Fatalf("dynamic client: %v", err)
		}
		snapshot, err := New(client, dyn, config, Options{Parallelism: 4}).Collect(context.Background())
		if err != nil {
			t.Fatalf("status %d: Collect: %v", status, err)
		}
		if snapshot.Crypto.ServiceAccountKeysObserved || len(snapshot.Crypto.ServiceAccountKeys) != 0 {
			t.Errorf("status %d: token keys recorded without a JWKS: %+v", status, snapshot.Crypto)
		}
		if snapshot.Crypto.APIServerTLS == nil {
			t.Errorf("status %d: the handshake observation was lost", status)
		}
	}
}
