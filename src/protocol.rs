//! Small helpers for the lambda-ma wire protocol.
//!
//! Terms are CBOR atoms/tuples. Statement payloads are flat CBOR maps signed
//! with `ma_core::cose::sign_as`; the verifier returns the inner map bytes.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use ciborium::Value as CborValue;
use ma_core::{verify_with_document, verify_with_key, Did, DidDocumentResolver, SigningKey};

pub const MESSAGE_TERM: &str = "application/vnd.ma.term";
pub const TRAVERSE_LIFETIME_SECS: u64 = 60;
pub const APPROVAL_LIFETIME_SECS: u64 = 60;

pub fn ctext(value: &str) -> CborValue {
    CborValue::Text(value.to_string())
}

pub fn cbytes(value: &[u8]) -> CborValue {
    CborValue::Bytes(value.to_vec())
}

pub fn cint(value: i64) -> CborValue {
    CborValue::Integer(ciborium::value::Integer::from(value))
}

pub fn cuint(value: u64) -> CborValue {
    CborValue::Integer(ciborium::value::Integer::from(value))
}

pub fn cbool(value: bool) -> CborValue {
    CborValue::Bool(value)
}

pub fn ctx_map(fields: Vec<(&str, CborValue)>) -> CborValue {
    CborValue::Map(
        fields
            .into_iter()
            .map(|(key, value)| (ctext(key), value))
            .collect(),
    )
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn encode_cbor(value: &CborValue) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(value, &mut out).context("encoding CBOR")?;
    Ok(out)
}

pub fn decode_cbor(bytes: &[u8]) -> Result<CborValue> {
    ciborium::de::from_reader(bytes).context("decoding CBOR")
}

pub fn term(verb: &str, args: Vec<CborValue>) -> CborValue {
    if args.is_empty() {
        ctext(verb)
    } else {
        let mut items = Vec::with_capacity(args.len() + 1);
        items.push(ctext(verb));
        items.extend(args);
        CborValue::Array(items)
    }
}

pub fn ok_tuple(payload: CborValue) -> Result<Vec<u8>> {
    encode_cbor(&term(":ok", vec![payload]))
}

pub fn error_tuple(reason: impl AsRef<str>) -> Result<Vec<u8>> {
    encode_cbor(&term(":error", vec![ctext(reason.as_ref())]))
}

pub fn text_reply(verb: &str, value: &str) -> Result<Vec<u8>> {
    encode_cbor(&term(verb, vec![ctext(value)]))
}

pub fn map_get<'a>(map: &'a CborValue, key: &str) -> Option<&'a CborValue> {
    let CborValue::Map(entries) = map else {
        return None;
    };
    entries.iter().find_map(|(k, v)| match k {
        CborValue::Text(k) if k == key => Some(v),
        _ => None,
    })
}

pub fn text_field<'a>(map: &'a CborValue, key: &str) -> Option<&'a str> {
    match map_get(map, key)? {
        CborValue::Text(value) => Some(value.as_str()),
        _ => None,
    }
}

pub fn u64_field(map: &CborValue, key: &str) -> Option<u64> {
    match map_get(map, key)? {
        CborValue::Integer(value) => u64::try_from(i128::from(*value)).ok(),
        _ => None,
    }
}

pub fn bool_field(map: &CborValue, key: &str) -> Option<bool> {
    match map_get(map, key)? {
        CborValue::Bool(value) => Some(*value),
        _ => None,
    }
}

pub fn bytes_field<'a>(map: &'a CborValue, key: &str) -> Option<&'a [u8]> {
    match map_get(map, key)? {
        CborValue::Bytes(value) => Some(value.as_slice()),
        _ => None,
    }
}

pub fn map_field<'a>(map: &'a CborValue, key: &str) -> Option<&'a CborValue> {
    match map_get(map, key)? {
        CborValue::Map(_) => map_get(map, key),
        _ => None,
    }
}

pub fn list_field<'a>(map: &'a CborValue, key: &str) -> Option<&'a [CborValue]> {
    match map_get(map, key)? {
        CborValue::Array(items) => Some(items.as_slice()),
        _ => None,
    }
}

pub fn map_insert(map: &mut CborValue, key: &str, value: CborValue) {
    if let CborValue::Map(entries) = map {
        if let Some((_, existing)) = entries
            .iter_mut()
            .find(|(k, _)| matches!(k, CborValue::Text(text) if text == key))
        {
            *existing = value;
        } else {
            entries.push((ctext(key), value));
        }
    }
}

/// Sign a statement map as `issuer` using the runtime signing key.
pub fn sign_statement(
    signing_key: &SigningKey,
    issuer: &str,
    fields: &CborValue,
) -> Result<Vec<u8>> {
    let data = encode_cbor(fields)?;
    ma_core::sign_as(signing_key, issuer, &data).context("signing COSE statement")
}

/// Verify a statement signed by this runtime using an explicit key.
pub fn verify_local_statement(
    bytes: &[u8],
    signing_key: &SigningKey,
    runtime_did: &str,
) -> Result<(String, CborValue)> {
    let verified = verify_with_key(bytes, &signing_key.verifying_key())
        .context("verifying local COSE statement")?;
    let issuer = verified.issuer.clone();
    let base = Did::try_from(issuer.as_str())
        .map_err(|error| anyhow!("invalid statement issuer '{issuer}': {error}"))?
        .base_id();
    if base != runtime_did {
        return Err(anyhow!(
            "local statement issuer '{issuer}' does not belong to this runtime"
        ));
    }
    let payload = decode_cbor(&verified.data)?;
    Ok((issuer, payload))
}

/// Verification context used for local and remote statements.
#[derive(Clone)]
pub struct Verifier {
    signing_key: SigningKey,
    resolver: Option<Arc<dyn DidDocumentResolver>>,
    runtime_did: String,
}

impl Verifier {
    pub fn new(
        signing_key: SigningKey,
        resolver: Arc<dyn DidDocumentResolver>,
        runtime_did: impl Into<String>,
    ) -> Self {
        Self {
            signing_key,
            resolver: Some(resolver),
            runtime_did: runtime_did.into(),
        }
    }

    /// A verifier that can only check statements signed by this runtime.
    pub fn local_only(signing_key: SigningKey, runtime_did: impl Into<String>) -> Self {
        Self {
            signing_key,
            resolver: None,
            runtime_did: runtime_did.into(),
        }
    }

    /// Verify a statement signed by this runtime. Returns the issuer and the
    /// decoded CBOR payload map.
    pub fn verify_local(&self, bytes: &[u8]) -> Result<(String, CborValue)> {
        verify_local_statement(bytes, &self.signing_key, &self.runtime_did)
    }

    /// Verify a statement issued by an arbitrary DID-URL, resolving its DID
    /// document. Local statements are checked without resolution.
    pub async fn verify_any(&self, bytes: &[u8]) -> Result<(String, CborValue)> {
        let kid = ma_core::peek_signer(bytes).context("reading COSE signer")?;
        let kid_did = Did::try_from(kid.as_str())
            .map_err(|error| anyhow!("invalid COSE signer '{kid}': {error}"))?;
        let base = kid_did.base_id();
        if base == self.runtime_did {
            return self.verify_local(bytes);
        }
        let resolver = self
            .resolver
            .as_ref()
            .ok_or_else(|| anyhow!("no DID resolver configured for remote statements"))?;
        let document = resolver
            .resolve(&base)
            .await
            .with_context(|| format!("resolving DID document for {base}"))?;
        let verified =
            verify_with_document(bytes, &document).context("verifying COSE statement")?;
        let payload = decode_cbor(&verified.data)?;
        Ok((verified.issuer, payload))
    }
}

/// Extract the payload map and verify statement type/expiry fields.
pub fn require_statement(payload: &CborValue, key: &str, expected: &str) -> Result<()> {
    let value = text_field(payload, key)
        .ok_or_else(|| anyhow!("statement is missing text field '{key}'"))?;
    if value != expected {
        return Err(anyhow!(
            "statement field '{key}' is '{value}', expected '{expected}'"
        ));
    }
    Ok(())
}

pub fn require_unexpired(payload: &CborValue) -> Result<()> {
    let expires =
        u64_field(payload, "expiresAt").ok_or_else(|| anyhow!("statement is missing expiresAt"))?;
    if expires <= now_secs() {
        return Err(anyhow!("statement has expired"));
    }
    Ok(())
}

pub fn require_fresh_timestamp(payload: &CborValue, key: &str) -> Result<()> {
    let checked = u64_field(payload, key).ok_or_else(|| anyhow!("statement is missing {key}"))?;
    let now = now_secs();
    if checked > now + 300 || now.saturating_sub(checked) > 300 {
        return Err(anyhow!("statement {key} is not fresh"));
    }
    Ok(())
}

pub fn is_full_did_url(value: &str) -> bool {
    let Some(stripped) = value.strip_prefix("did:") else {
        return false;
    };
    let mut parts = stripped.split('#');
    let identifier = parts.next().unwrap_or_default();
    let Some(fragment) = parts.next() else {
        return false;
    };
    !identifier.is_empty() && !fragment.is_empty() && parts.next().is_none()
}

pub fn is_bare_did(value: &str) -> bool {
    value.starts_with("did:") && !value.contains('#')
}

/// Presentation fields that may be merged into a child ctx.
pub fn copy_presentation_fields(source: &CborValue, target: &mut CborValue) {
    const ALLOWED: &[&str] = &[
        "name",
        "nick",
        "description",
        "visible",
        "fixed",
        "colour",
        "color",
        "icon",
        "image",
    ];
    for key in ALLOWED {
        if let Some(value) = map_get(source, key) {
            map_insert(target, key, value.clone());
        }
    }
}

/// Build a fresh child ctx from a stored or attested map.
#[allow(clippy::too_many_arguments)]
pub fn child_ctx(
    actor: &str,
    parent: &str,
    kind: &str,
    protocol: &str,
    name: &str,
    nick: &str,
    description: &str,
    rev: u64,
) -> CborValue {
    let fields = vec![
        ("actor", ctext(actor)),
        ("did", ctext(actor)),
        ("parent", ctext(parent)),
        ("kind", ctext(kind)),
        ("protocol", ctext(protocol)),
        ("name", ctext(name)),
        ("nick", ctext(nick)),
        ("description", ctext(description)),
        ("rev", cuint(rev)),
    ];
    ctx_map(fields)
}

pub fn hashmap_to_cbor(map: &HashMap<String, String>) -> CborValue {
    CborValue::Map(
        map.iter()
            .map(|(key, value)| (ctext(key), ctext(value)))
            .collect(),
    )
}
