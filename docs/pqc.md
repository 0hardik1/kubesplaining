# Post-quantum readiness (the `pqc` module)

The `pqc` module finds the public-key cryptography of a cluster and tells you which parts a quantum computer can break. It reports on the key exchange of the API endpoint, on certificates and CA certificates, on the keys that sign ServiceAccount tokens, on pod certificates, and on cert-manager Certificates. For each one it says what you can change now and what must wait for an upstream release.

This page is the reference for the module: what it collects, how it classifies an algorithm, what each flag does, and what it cannot see. The rule table is in [findings.md](findings.md#post-quantum-cryptography-internalanalyzerpqc).

## Quick start

```bash
# Scan a live cluster. The pqc module runs by default.
kubesplaining scan

# Only the post-quantum findings, with the informational ones.
kubesplaining scan --only-modules pqc --severity-threshold info

# Also read the public certificate of each TLS Secret (off by default).
kubesplaining scan --pqc-inspect-tls-secrets

# Fail a CI job on a classical key exchange and on flagged keys.
# Read the --pqc-enforce section first if the control plane is managed.
kubesplaining scan --pqc-enforce --ci-mode

# Check a manifest before deploy (cert-manager Certificates, pod certificates).
kubesplaining scan-resource --input-file certificate.yaml --compliance pqc
```

The HTML report has a **Cryptography** tab. The Findings tab lists only what needs action. The Cryptography tab lists every algorithm the scan saw, the accepted ones too, so you can see what is done and what is left.

## Two risks with different timing

A quantum computer breaks RSA, elliptic-curve and Diffie-Hellman cryptography. That affects a cluster in two ways, and the two do not have the same urgency.

- **Key exchange.** An attacker can record encrypted traffic today and decrypt it later, when a quantum computer exists. This is the "harvest now, decrypt later" attack. It applies to traffic that is on the network now, so a classical key exchange is a risk today. The fix also exists today: a hybrid group that combines a classical key exchange with ML-KEM (FIPS 203).
- **Signatures and certificates.** A certificate or a token is safe until an attacker can forge a signature while the key is still trusted. No public attack does that today. Kubernetes v1.37 and earlier also have no post-quantum signature option for the control plane. The work now is to know where these keys are, to plan their replacement, and to make sure that the replacement is possible before it becomes urgent.

The module keeps the two apart. A classical key exchange is a Medium finding. A classical certificate or signing key is a Low or informational finding with a plan in its remediation text.

## What the module collects

The analyzers of kubesplaining never contact the API server. The collector gets the data and stores it in the snapshot, and the `pqc` module reads the snapshot.

| Source | What is stored | Default |
| --- | --- | --- |
| A TLS handshake with the API endpoint | TLS version, cipher suite, the key-exchange group that the endpoint chose, the groups that the scanner offered, and a summary of each certificate in the chain | On |
| A second TLS handshake that offers only `SecP384r1MLKEM1024` | Whether the endpoint supports the ML-KEM-1024 hybrid group | On |
| `/version` | The Go version that the API server was built with | On |
| `/openid/v1/jwks` | The key type and size of each ServiceAccount token signing key, with its key ID and JWT algorithm | On |
| Named trust-bundle ConfigMaps | A summary of each CA certificate | On |
| Webhook and APIService `caBundle` fields | A summary of each CA certificate | On |
| CertificateSigningRequest objects | The key type of the request | On |
| cert-manager `Certificate` objects | Issuer, requested key algorithm and size, the `isCA` flag, the Secret name | On, when the cert-manager API is served |
| Pod specifications | The `keyType` and signer of each `podCertificate` projected volume | On |
| `kubernetes.io/tls` Secrets | A summary of the certificate in `tls.crt` and `ca.crt` | **Off.** Turn it on with `--pqc-inspect-tls-secrets` |

The named trust-bundle ConfigMaps are `kube-root-ca.crt` (in every namespace), `kube-system/extension-apiserver-authentication`, `istio-ca-root-cert`, `linkerd-identity-trust-roots` and `openshift-service-ca.crt`. The list is short on purpose. A named list is easy to audit, and a rule that parsed every ConfigMap would pull in public web root stores.

### Privacy

A certificate summary holds the key algorithm, the key size or curve, the signature algorithm, the validity dates, a SHA-256 fingerprint, a CA flag, a self-signed flag, and the object where the certificate was found. It does not hold the certificate itself, its subject, or its DNS names. The fingerprint lets the module count one CA once when 200 ConfigMaps carry it.

The collector does not read a Secret value unless you pass `--pqc-inspect-tls-secrets`. With the flag it parses the public certificate in `tls.crt` and `ca.crt` in memory and stores the summary. It does not read `tls.key`.

The collector does not store the PEM text of a CertificateSigningRequest. It reads the key type from the request and drops the rest.

### Permissions

The module uses the read access that the other modules need, plus these:

- `get` on the non-resource URL `/openid/v1/jwks`. Kubernetes grants it through the ClusterRole `system:service-account-issuer-discovery`, which is bound to the group `system:serviceaccounts` by default. A user credential can need its own binding.
- `list` on `certificates.cert-manager.io`, when cert-manager is installed.

When a permission is missing, the collector records it in the snapshot and continues. The Cryptography tab then says that the data is absent. An absent row is not a pass.

## How an algorithm is classified

Each algorithm gets one class.

| Class | Algorithms | Meaning |
| --- | --- | --- |
| **Post-quantum** | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), LMS (NIST SP 800-208), and the hybrid TLS groups `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` | No finding |
| **Below profile** | A post-quantum algorithm at a level that the selected profile does not accept. Only the `cnsa2` profile gives this class | A finding, never raised by `--pqc-enforce` for a signature key |
| **Interim classical** | RSA at 3072 bits or more, ECDSA P-384 and P-521 | A quantum computer breaks it. It is the accepted choice until a post-quantum option exists |
| **Quantum-vulnerable** | RSA below 3072 bits, ECDSA P-256 and P-224, Ed25519 and Ed448, DSA, and the key-exchange groups X25519, X448, P-256 and finite-field Diffie-Hellman | Find and replace |
| **Unknown** | An algorithm that kubesplaining does not recognize | An informational finding |

For a key exchange, the classical groups P-384 and P-521 are also a Medium finding. A stronger curve does not help against a recorded session.

The module finds ML-DSA and SLH-DSA certificates by their object identifier. The Go 1.26 standard library parses such a certificate but reports its algorithm as unknown, so a check on the Go algorithm field would flag a cluster that has already moved.

### Profiles

`--pqc-profile` selects the policy.

- **`nist`** (default) accepts every NIST post-quantum standard at every parameter set.
- **`cnsa2`** accepts only the CNSA 2.0 levels: ML-KEM-1024 for key establishment and ML-DSA-87 for signatures (and LMS). ML-KEM-768, ML-DSA-44, ML-DSA-65 and SLH-DSA are **below profile**.

### The second handshake

A Go TLS server does not follow the group order of the client. When the client offers `X25519MLKEM768`, the server selects it, even when both sides also have `SecP384r1MLKEM1024`. One handshake that offers every group therefore always shows ML-KEM-768 on a current control plane, and it cannot show whether ML-KEM-1024 is available.

So the collector makes a second handshake that offers only `SecP384r1MLKEM1024`. Under the `cnsa2` profile:

- The endpoint accepts the second handshake: no key-exchange finding. Clients that need ML-KEM-1024 can get it.
- The endpoint refuses it: a `KUBE-PQC-KEX-001` finding. The endpoint has no ML-KEM-1024 group.
- The second handshake did not run (an older snapshot, or an HTTPS proxy between the scanner and the endpoint): an informational finding.

Under the `nist` profile the second handshake only adds a line to the Cryptography tab.

## The rules

| Rule | What it reports | Default severity | With `--pqc-enforce` |
| --- | --- | --- | --- |
| `KUBE-PQC-KEX-001` | The API endpoint negotiated a classical key exchange, or TLS below 1.3, or (under `cnsa2`) has no ML-KEM-1024 group | Medium (Low for below profile) | High |
| `KUBE-PQC-CERT-001` | The API server serving certificate has a classical key | Low | High for the quantum-vulnerable class |
| `KUBE-PQC-TRUST-001` | A trusted CA certificate has a classical key. One finding for each unique CA | Low | High for the quantum-vulnerable class |
| `KUBE-PQC-TOKEN-001` | The ServiceAccount token signing key is classical | Low | High for the quantum-vulnerable class |
| `KUBE-PQC-PODCERT-001` | A workload asks for a pod certificate with a classical `keyType`. One finding for each workload | Low | High for the quantum-vulnerable class |
| `KUBE-PQC-CERTMGR-001` | cert-manager Certificates ask for a classical key. One finding for each issuer | Low | High for the quantum-vulnerable class |
| `KUBE-PQC-CSR-001` | Recent CertificateSigningRequests carry a classical key. One finding for each signer and key type | Low. Informational for the kubelet signers | High, but not for the kubelet signers |
| `KUBE-PQC-TLSSECRET-001` | TLS Secrets hold a certificate with a classical key. One finding for each namespace. Needs `--pqc-inspect-tls-secrets` | Low | High for the quantum-vulnerable class |

A signature finding for the interim, below-profile or unknown class is informational. The default `--severity-threshold` is `low`, so pass `--severity-threshold info` to list those findings. The Cryptography tab always shows them.

With no `pqc` flag, the module reports nothing above Medium. An existing `--ci-mode` gate with the default limits does not fail because of this module.

The component versions are not findings. A control plane or a kubelet older than v1.33 cannot negotiate a hybrid group, and the module puts that fact, with the versions of your cluster, in the remediation steps of `KUBE-PQC-KEX-001`.

All eight rules map to a compliance framework: `--compliance pqc` keeps only these findings. `KUBE-PQC-KEX-001` maps to FIPS 203 and the other rules map to FIPS 204.

## `--pqc-enforce`

`--pqc-enforce` raises two kinds of finding to High, so that `--ci-mode` fails on them:

- A key exchange that does not meet the profile.
- A key in the quantum-vulnerable class (RSA below 3072 bits, P-256, EdDSA).

It does not raise an interim classical key, because no post-quantum option exists yet for most of those keys. It does not raise a below-profile signature key. Under `cnsa2`, ML-DSA-65 is below the profile, but it is post-quantum, and RSA 3072 is not. A gate that failed ML-DSA-65 and passed RSA 3072 would punish the migration.

It does not raise the requests of the kubelet signers. The kubelet selects the key type of its own requests, and no setting changes it in Kubernetes v1.37 or earlier.

### Managed control planes

On EKS, GKE, AKS and other managed services, the provider owns the API server certificate, the cluster CA and the token signing key. You cannot change them. If you use `--pqc-enforce` on such a cluster, exclude the three control-plane rules, or the gate fails on something that you cannot fix:

```yaml
# exclusions.yaml, passed with --exclusions-file
global:
  exclude_finding_ids:
    - "KUBE-PQC-CERT-001"    # API server serving certificate
    - "KUBE-PQC-TRUST-001*"  # trusted CA certificates
    - "KUBE-PQC-TOKEN-001"   # ServiceAccount token signing key
```

The pattern for `KUBE-PQC-TRUST-001` hides every trusted CA, including the CA of a service mesh that you do own. To keep those, exclude one CA by its finding ID in place of the pattern. The ID ends with the first 16 characters of the certificate fingerprint, for example `KUBE-PQC-TRUST-001::ab12cd34ab12cd34`.

The Cryptography tab is built from the snapshot, not from the findings. An exclusion, a `--compliance` filter or a severity threshold does not remove a row from it, so an excluded key is still in the inventory. The tab is left out when the scan does not run the module (`--skip-modules pqc`, or an `--only-modules` list without `pqc`).

## What you can change today

| Area | Today | Later |
| --- | --- | --- |
| Key exchange of the API endpoint | Kubernetes v1.33 and later (built with Go 1.24 or later) negotiate `X25519MLKEM768` by default. Upgrade the control plane and the clients. Check each load balancer or proxy in front of the API server, because it can terminate TLS with its own settings | The ML-KEM-1024 hybrid `SecP384r1MLKEM1024` needs a server built with Go 1.26 or later, and a client that offers only that group |
| Control-plane certificates and CAs | Move to RSA 3072 or more, or ECDSA P-384, as an interim step. Practice the CA rotation on a test cluster | kubeadm accepts ML-DSA for `ClusterConfiguration.encryptionAlgorithm` from v1.38. Support in kube-apiserver and etcd can arrive later. See [kubernetes/kubernetes#141838](https://github.com/kubernetes/kubernetes/issues/141838) |
| ServiceAccount token signing key | Move to an ECDSA P-384 key (ES384) or RSA 3072 or more. Keep token lifetimes short and bind tokens to an audience | Kubernetes cannot sign tokens with ML-DSA yet |
| Pod certificates | Set `keyType` to `ECDSAP384` or `RSA3072`. Add an admission policy that limits the values | The v1.37 API has no post-quantum `keyType` |
| cert-manager Certificates | Set `spec.privateKey` to ECDSA 384 or RSA 3072 or more, with `rotationPolicy: Always`. Add an admission policy | The cert-manager design for ML-DSA keys targets alpha in v1.22 behind the `MLDSAPrivateKeys` feature gate |

Pass `--remediation-patches` to get a `kubectl patch` command for a pod certificate or a single cert-manager Certificate, and a Kyverno policy and a Gatekeeper constraint that keep a weak key type out. The Rego of the Gatekeeper constraints was tested with `opa`. The Kyverno policies are `ValidatingPolicy` objects for Kyverno 1.17 or later. They were tested with the Kyverno CLI against sample Certificates and Pods, not against a live Kyverno, so test them in audit mode first (`validationActions: [Audit]`).

## Limits

- **One connection.** The handshake shows the path from the scanner to the API endpoint. It says nothing about kubelet, etcd, webhook, aggregated API or service-mesh connections. On a managed service or behind a load balancer, the endpoint can be a proxy and not the API server itself.
- **The scanner is one client.** The result shows what the endpoint does for a client that offers hybrid groups. An old client (built with Go 1.23 or earlier) still falls back to a classical group against the same endpoint, without a warning.
- **A control plane with ML-DSA certificates.** A kubesplaining binary built with Go 1.26 cannot verify an ML-DSA serving certificate. Every connection to such an endpoint fails, so a live scan of that cluster stops at the first request. A build with Go 1.27 or later is necessary for that cluster. A scan of manifests or of a snapshot from another build is not affected.
- **CertificateSigningRequests are short-lived.** Kubernetes deletes them about an hour after it issues the certificate. The request rule shows recent activity only.
- **cert-manager issuers are not inspected.** The module reads what a Certificate requests. It does not read the key of the Issuer or ClusterIssuer itself, which is in a Secret.
- **Version facts are inferences.** A vendor build can differ from the upstream release with the same version number. For that reason the versions appear in remediation text and are not findings.
- **Regenerated reports have no Cryptography tab.** `kubesplaining report` builds a report from `findings.json`, which does not hold the snapshot. The findings are all there, but the inventory tab needs a `scan`.
- **Out of scope.** Ingress controllers, service-mesh data planes, etcd encryption at rest, image signatures and node disk encryption.

## Where the policy comes from

In December 2026, several organizations asked system owners to move to post-quantum cryptography faster. The policy table of this module follows these sources. One of them could not be read when the module was written, so the two groups are listed apart.

Read in full when the module was written:

- The joint industry statement (Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle, December 2, 2026). It supports the United States government guidance to move to the NIST post-quantum algorithms as soon as possible. It names no algorithm and no deadline. [Anthropic copy](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography), [OpenAI copy](https://openai.com/index/joint-statement-post-quantum-cryptography/).
- The joint statement of ONCD, NSA and CISA from the same day. It names no algorithm family. [CISA](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities).
- The NIST standards FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA). [NIST](https://csrc.nist.gov/projects/post-quantum-cryptography).
- The Kubernetes blog post on post-quantum cryptography, the upstream ML-DSA issue, and the cert-manager ML-DSA design. [Kubernetes blog](https://kubernetes.io/blog/2025/07/18/pqc-in-k8s/), [kubernetes/kubernetes#141838](https://github.com/kubernetes/kubernetes/issues/141838), [cert-manager design](https://github.com/cert-manager/cert-manager/blob/master/design/20261007.mldsa-private-keys.md).

Not read:

- **The NSA advisory itself.** The download of the PDF failed (HTTP 403) when the module was written. The split between "quantum-vulnerable" and "interim classical" elliptic curves (P-256 against P-384 and P-521) and the place of EdDSA in the list come from quotes of the advisory in press coverage, not from the advisory text. The reason text of each affected finding says so. If the advisory text differs, the policy table in [`internal/analyzer/pqc/policy.go`](../internal/analyzer/pqc/policy.go) is the one place to change.

The RSA limit of 3072 bits and the `cnsa2` levels come from the NSA CNSA suites (CNSA 1.0 and CNSA 2.0) and from NIST IR 8547 (draft), which deprecates 112-bit classical strength first.

## Where to look in the code

| Part | Location |
| --- | --- |
| Policy table and profiles | [`internal/analyzer/pqc/policy.go`](../internal/analyzer/pqc/policy.go) |
| Inventory (shared by the findings and the Cryptography tab) | [`internal/analyzer/pqc/inventory.go`](../internal/analyzer/pqc/inventory.go) |
| Rules and severities | [`internal/analyzer/pqc/analyzer.go`](../internal/analyzer/pqc/analyzer.go) |
| Finding text | [`internal/analyzer/pqc/content.go`](../internal/analyzer/pqc/content.go) |
| Handshake, JWKS and certificate collection | [`internal/collector/crypto.go`](../internal/collector/crypto.go) |
| Certificate and key parsing | [`internal/cryptoinfo/`](../internal/cryptoinfo/) |
| Patches and admission policies | [`internal/remediation/pqc.go`](../internal/remediation/pqc.go) |
| Cryptography tab | [`internal/report/crypto_section.go`](../internal/report/crypto_section.go) |
