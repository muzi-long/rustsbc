use anyhow::{Context, Result, bail};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsCertBundle {
    pub name: String,
    pub cert_pem: String,
    pub key_pem: String,
    pub is_self_signed: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TlsCertInfo {
    pub name: String,
    pub is_self_signed: bool,
    pub cert_pem_preview: String,
    pub updated_at: String,
}

impl TlsCertBundle {
    pub fn to_info(&self) -> TlsCertInfo {
        let preview = self.cert_pem.lines().take(3).collect::<Vec<_>>().join("\n");
        TlsCertInfo {
            name: self.name.clone(),
            is_self_signed: self.is_self_signed,
            cert_pem_preview: preview,
            updated_at: self.updated_at.clone(),
        }
    }
}

/// 纯 Rust（rcgen）生成自签 TLS 证书与私钥，用于首次部署或兜底测试。
pub fn generate_self_signed(extra_sans: &[String]) -> Result<(String, String)> {
    let mut sans = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    for s in extra_sans {
        let trimmed = s.trim();
        if !trimmed.is_empty() && !sans.iter().any(|x| x == trimmed) {
            sans.push(trimmed.to_string());
        }
    }
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(sans).context("生成自签 TLS 证书失败")?;
    Ok((cert.pem(), signing_key.serialize_pem()))
}

/// 校验 PEM 格式证书与私钥是否合法。
pub fn validate_pem_pair(cert_pem: &str, key_pem: &str) -> Result<()> {
    if !cert_pem.contains("BEGIN CERTIFICATE") || !cert_pem.contains("END CERTIFICATE") {
        bail!("证书内容不是合法 PEM 格式（缺少 BEGIN/END CERTIFICATE）");
    }
    if !(key_pem.contains("BEGIN PRIVATE KEY")
        || key_pem.contains("BEGIN RSA PRIVATE KEY")
        || key_pem.contains("BEGIN EC PRIVATE KEY"))
    {
        bail!("私钥内容不是合法 PEM 格式");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_signed_generation_and_validation() {
        let (cert, key) = generate_self_signed(&["sbc.example.com".into()]).unwrap();
        validate_pem_pair(&cert, &key).unwrap();
        assert!(validate_pem_pair("bad", &key).is_err());
    }
}
