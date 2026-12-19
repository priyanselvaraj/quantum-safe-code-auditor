use serde::Serialize;

use crate::models::Severity;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalTlsFinding {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    pub detail: String,
    pub recommendation: &'static str,
}

pub fn inspect_k8s_yaml_local(yaml: &str) -> Vec<LocalTlsFinding> {
    let upper = yaml.to_uppercase();
    let mut findings = Vec::new();

    if upper.contains("TLSV1.0")
        || upper.contains("TLSV1.1")
        || upper.contains("SSLV3")
        || upper.contains("TLSV1 ")
    {
        findings.push(LocalTlsFinding {
            rule_id: "K8S-TLS-001",
            severity: Severity::Critical,
            title: "Deprecated TLS 1.0 / 1.1 enabled in Kubernetes manifest",
            detail: "Manifest configures legacy TLSv1.0/1.1 or SSLv3 protocols.".to_string(),
            recommendation: "Enforce TLSv1.3 minimum on the Ingress/Gateway annotations.",
        });
    }

    if upper.contains("RC4")
        || upper.contains("3DES")
        || upper.contains("RSA_WITH_")
        || upper.contains("MD5")
    {
        findings.push(LocalTlsFinding {
            rule_id: "K8S-TLS-003",
            severity: Severity::Critical,
            title: "Weak or static-RSA cipher suite configured",
            detail: "Manifest lists RC4, 3DES, MD5, or static RSA cipher suites.".to_string(),
            recommendation: "Use TLS 1.3 AEAD suites and hybrid X25519MLKEM768.",
        });
    }

    if !upper.contains("TLS:") {
        findings.push(LocalTlsFinding {
            rule_id: "K8S-TLS-005",
            severity: Severity::Critical,
            title: "Missing spec.tls section",
            detail: "No TLS certificate block detected in Kubernetes manifest.".to_string(),
            recommendation: "Configure spec.tls with cert-manager and TLS 1.3.",
        });
    }

    if !upper.contains("MLKEM") && !upper.contains("KYBER") {
        findings.push(LocalTlsFinding {
            rule_id: "K8S-TLS-006",
            severity: Severity::High,
            title: "No PQC hybrid key exchange configured",
            detail: "Manifest does not configure X25519MLKEM768 / ML-KEM hybrid groups.".to_string(),
            recommendation: "Add X25519MLKEM768 (NIST FIPS 203) to TLS curve/group settings.",
        });
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_legacy_k8s_ingress_tls() {
        let yaml = r#"
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: legacy
  annotations:
    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.1 TLSv1.2"
    nginx.ingress.kubernetes.io/ssl-ciphers: "TLS_RSA_WITH_AES_128_CBC_SHA"
spec:
  tls:
    - hosts: [app.example.com]
      secretName: tls-cert
"#;
        let findings = inspect_k8s_yaml_local(yaml);
        assert!(findings.iter().any(|f| f.rule_id == "K8S-TLS-001"));
        assert!(findings.iter().any(|f| f.rule_id == "K8S-TLS-003"));
        assert!(findings.iter().any(|f| f.rule_id == "K8S-TLS-006"));
    }

    #[test]
    fn passes_pqc_ready_ingress() {
        let yaml = r#"
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: pqc-edge
  annotations:
    nginx.ingress.kubernetes.io/ssl-protocols: "TLSv1.3"
    nginx.ingress.kubernetes.io/ssl-ecdh-curve: "X25519MLKEM768"
spec:
  tls:
    - hosts: [edge.example.com]
      secretName: edge-cert
"#;
        let findings = inspect_k8s_yaml_local(yaml);
        assert!(findings.is_empty());
    }
}
