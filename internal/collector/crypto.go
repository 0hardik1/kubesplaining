// Cryptography collection: the inputs of the pqc analyzer.
//
// Everything here produces a derived summary. The collector reads public
// certificate fields in memory, keeps the algorithm, key size, validity dates
// and a fingerprint, and drops the bytes. See the "Privacy posture for
// snapshots" section of the README for the contract.
package collector

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"time"

	"github.com/0hardik1/kubesplaining/internal/cryptoinfo"
	"github.com/0hardik1/kubesplaining/internal/models"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
)

// trustBundleConfigMaps names the ConfigMaps whose values are public CA
// bundles. The collector parses the certificates in them and keeps a summary.
// The list is fixed and short on purpose: a named carve-out is easy to audit,
// and a general "parse every ConfigMap" rule would pull in public web root
// stores with more than a hundred certificates each.
//
// An empty namespace means "in every namespace".
var trustBundleConfigMaps = []struct {
	Namespace string
	Name      string
}{
	// The cluster CA that every pod uses to verify the API server.
	{Name: "kube-root-ca.crt"},
	// The client CA and the front-proxy CA of the API server.
	{Namespace: "kube-system", Name: "extension-apiserver-authentication"},
	// Service mesh and platform root certificates.
	{Name: "istio-ca-root-cert"},
	{Name: "linkerd-identity-trust-roots"},
	{Name: "openshift-service-ca.crt"},
}

// isTrustBundleConfigMap reports whether the ConfigMap is one of the named
// public CA bundles.
func isTrustBundleConfigMap(namespace, name string) bool {
	for _, entry := range trustBundleConfigMaps {
		if entry.Name == name && (entry.Namespace == "" || entry.Namespace == namespace) {
			return true
		}
	}
	return false
}

// IndexConfigMapCertificates adds the certificates of a trust-bundle ConfigMap
// to the index. It returns the count of certificate blocks that did not parse.
// It is exported because the manifest loader derives the same summaries.
func IndexConfigMapCertificates(index *cryptoinfo.Index, item corev1.ConfigMap) int {
	if !isTrustBundleConfigMap(item.Namespace, item.Name) {
		return 0
	}
	failed := 0
	for key, value := range item.Data {
		failed += index.AddPEM([]byte(value), models.CertificateSource{
			Kind:      "ConfigMap",
			Namespace: item.Namespace,
			Name:      item.Name,
			Field:     key,
			Role:      models.CertRoleTrustAnchor,
		}, false)
	}
	return failed
}

// indexTLSSecretCertificates adds the public certificates of a
// kubernetes.io/tls Secret to the index: the leaf from tls.crt, and the CA
// certificates from ca.crt when that key is present. The tls.key value is never
// read. It returns the count of certificate blocks that did not parse.
func indexTLSSecretCertificates(index *cryptoinfo.Index, item corev1.Secret) int {
	if item.Type != corev1.SecretTypeTLS {
		return 0
	}
	failed := 0
	if value, ok := item.Data[corev1.TLSCertKey]; ok {
		summaries, unparsed := cryptoinfo.CertificatesFromPEM(value)
		failed += unparsed
		// tls.crt of a TLS Secret must be a PEM certificate. Content with no
		// certificate block at all (a placeholder, a truncated file) counts as
		// one failure, so the snapshot warning shows that a Secret is missing
		// from the inventory.
		if len(summaries) == 0 && unparsed == 0 && strings.TrimSpace(string(value)) != "" {
			failed++
		}
		// The first certificate is the leaf. The rest of the chain is not
		// listed for a Secret.
		if len(summaries) > 0 {
			index.Add(summaries[0], models.CertificateSource{
				Kind:      "Secret",
				Namespace: item.Namespace,
				Name:      item.Name,
				Field:     corev1.TLSCertKey,
				Role:      models.CertRoleLeaf,
			})
		}
	}
	if value, ok := item.Data[corev1.ServiceAccountRootCAKey]; ok {
		failed += index.AddPEM(value, models.CertificateSource{
			Kind:      "Secret",
			Namespace: item.Namespace,
			Name:      item.Name,
			Field:     corev1.ServiceAccountRootCAKey,
			Role:      models.CertRoleTrustAnchor,
		}, false)
	}
	return failed
}

// IndexAPIServiceCertificates adds the certificates of an APIService
// spec.caBundle to the index. The dynamic client returns the bundle as a
// base64 string. It returns the count of certificate blocks that did not parse.
// It is exported because the manifest loader derives the same summaries.
func IndexAPIServiceCertificates(index *cryptoinfo.Index, raw map[string]any) int {
	encoded, found, err := unstructured.NestedString(raw, "spec", "caBundle")
	if !found || err != nil || encoded == "" {
		return 0
	}
	bundle, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return 1
	}
	obj := unstructured.Unstructured{Object: raw}
	return index.AddPEM(bundle, models.CertificateSource{
		Kind:  "APIService",
		Name:  obj.GetName(),
		Field: "spec.caBundle",
		Role:  models.CertRoleTrustAnchor,
	}, false)
}

// certManagerCertificatesGVR is the cert-manager Certificate resource.
var certManagerCertificatesGVR = schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}

// probeGroups are the key-exchange groups the first handshake offers: the
// three hybrid post-quantum groups, then the classical groups. The list is set
// explicitly so the result does not depend on the Go defaults or on a GODEBUG
// setting in the environment of the scanner.
//
// The order is not a preference the server must follow. A Go server (and so
// kube-apiserver) picks by its own order, and it prefers X25519MLKEM768
// whenever the client offers it.
var probeGroups = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.X25519,
	tls.CurveP256,
	tls.CurveP384,
	tls.CurveP521,
}

// strictProbeGroups is what the second handshake offers: the ML-KEM-1024
// hybrid and nothing else. It answers a question the first handshake cannot:
// "does this endpoint have an ML-KEM-1024 group at all?". The CNSA 2.0 profile
// needs that answer.
var strictProbeGroups = []tls.CurveID{tls.SecP384r1MLKEM1024}

// probeTimeout bounds each handshake when the rest.Config has no timeout.
const probeTimeout = 15 * time.Second

// probeAPIServerTLS makes TLS handshakes with the API endpoint and records
// what was negotiated: the protocol version, the cipher suite, the key-exchange
// group and the certificate chain.
//
// It makes two handshakes. The first offers every group in probeGroups and
// shows what an ordinary current client gets. The second offers only the
// ML-KEM-1024 hybrid and shows whether the endpoint supports it. A failure of
// the second handshake is a result ("not supported"), not an error.
//
// The probe uses the TLS settings, proxy and dialer of the rest.Config, so it
// takes the same network path as the list requests. Each handshake sends one
// GET /version request and ignores the HTTP result: only the handshake matters.
//
// A nil observation with a nil error means the endpoint is not HTTPS.
func probeAPIServerTLS(ctx context.Context, config *rest.Config) (*models.TLSObservation, error) {
	hostURL, _, err := rest.DefaultServerUrlFor(config)
	if err != nil {
		return nil, fmt.Errorf("resolve API server URL: %w", err)
	}
	if hostURL.Scheme != "https" {
		return nil, nil
	}
	target := strings.TrimRight(hostURL.String(), "/") + "/version"

	state, handshakes, err := probeHandshake(ctx, config, target, probeGroups)
	if err != nil {
		return nil, err
	}
	observation := tlsObservationFromState(state)

	// Skip the second handshake when it cannot give a clear answer:
	//   - below TLS 1.3 there are no hybrid groups;
	//   - behind an HTTPS proxy the restricted group list applies to the proxy
	//     handshake too, so a refusal can come from the proxy.
	if state.Version != tls.VersionTLS13 || handshakes > 1 {
		return observation, nil
	}
	strict, _, strictErr := probeHandshake(ctx, config, target, strictProbeGroups)
	switch {
	case strictErr == nil:
		observation.MLKEM1024Probed = true
		observation.MLKEM1024Group = cryptoinfo.GroupName(strict.CurveID)
	case ctx.Err() == nil:
		// The endpoint answered the first handshake and refused this one.
		observation.MLKEM1024Probed = true
	}
	return observation, nil
}

// probeHandshake makes one TLS handshake that offers the given groups and
// returns the state of the connection to the API endpoint. It also returns the
// count of TLS handshakes it saw: two means the request went through an HTTPS
// proxy.
func probeHandshake(ctx context.Context, config *rest.Config, target string, groups []tls.CurveID) (tls.ConnectionState, int, error) {
	tlsConfig, err := rest.TLSConfigFor(config)
	if err != nil {
		return tls.ConnectionState{}, 0, fmt.Errorf("build TLS config: %w", err)
	}
	if tlsConfig == nil {
		// The rest.Config has no TLS settings: verify against the system roots.
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		tlsConfig = tlsConfig.Clone()
	}
	tlsConfig.CurvePreferences = groups
	// HTTP/1.1 is enough for one request, and it keeps the probe apart from the
	// HTTP/2 connection pool of the main client.
	tlsConfig.NextProtos = []string{"http/1.1"}

	proxy := config.Proxy
	if proxy == nil {
		proxy = http.ProxyFromEnvironment
	}
	transport := &http.Transport{
		TLSClientConfig:     tlsConfig,
		Proxy:               proxy,
		DialContext:         config.Dial,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: probeTimeout,
	}
	defer transport.CloseIdleConnections()

	timeout := config.Timeout
	if timeout <= 0 || timeout > probeTimeout {
		timeout = probeTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// TLSHandshakeDone runs once per handshake. Behind an HTTPS proxy there are
	// two (the proxy, then the API server through the tunnel), and the last one
	// is the API server.
	var (
		mu           sync.Mutex
		state        tls.ConnectionState
		handshakes   int
		handshakeErr error
	)
	trace := &httptrace.ClientTrace{
		TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				handshakeErr = err
				return
			}
			state, handshakeErr = cs, nil
			handshakes++
		},
	}

	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, target, nil)
	if err != nil {
		return tls.ConnectionState{}, 0, fmt.Errorf("build probe request: %w", err)
	}
	// The HTTP status does not matter. An endpoint that answers 401 or 403 to
	// an anonymous request still completed the handshake.
	resp, reqErr := transport.RoundTrip(req)
	if resp != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
	}

	mu.Lock()
	defer mu.Unlock()
	if handshakes == 0 || handshakeErr != nil {
		switch {
		case handshakeErr != nil:
			return tls.ConnectionState{}, handshakes, fmt.Errorf("TLS handshake: %w", handshakeErr)
		case reqErr != nil:
			return tls.ConnectionState{}, handshakes, fmt.Errorf("probe request: %w", reqErr)
		default:
			return tls.ConnectionState{}, handshakes, fmt.Errorf("no TLS handshake was observed")
		}
	}
	return state, handshakes, nil
}

// tlsObservationFromState converts a finished handshake into the snapshot form.
func tlsObservationFromState(state tls.ConnectionState) *models.TLSObservation {
	observation := &models.TLSObservation{
		Version:          cryptoinfo.TLSVersionName(state.Version),
		CipherSuite:      tls.CipherSuiteName(state.CipherSuite),
		KeyExchangeGroup: cryptoinfo.GroupName(state.CurveID),
	}
	for _, group := range probeGroups {
		observation.OfferedGroups = append(observation.OfferedGroups, cryptoinfo.GroupName(group))
	}

	chain := state.PeerCertificates
	if len(state.VerifiedChains) > 0 {
		chain = state.VerifiedChains[0]
		observation.ChainVerified = true
	}
	for _, cert := range chain {
		summary, err := cryptoinfo.DescribeCertificate(cert.Raw)
		if err != nil {
			continue
		}
		observation.Chain = append(observation.Chain, summary)
	}
	return observation
}

// serviceAccountJWKSPath is where the API server publishes the public keys that
// verify ServiceAccount tokens (the ServiceAccountIssuerDiscovery feature).
const serviceAccountJWKSPath = "/openid/v1/jwks"

// fetchServiceAccountKeys reads the ServiceAccount issuer JWKS and summarizes
// its keys. The document holds public keys only.
func fetchServiceAccountKeys(ctx context.Context, client rest.Interface) ([]models.TokenSigningKey, error) {
	body, err := client.Get().AbsPath(serviceAccountJWKSPath).DoRaw(ctx)
	if err != nil {
		return nil, err
	}
	return cryptoinfo.ParseJWKS(body)
}
