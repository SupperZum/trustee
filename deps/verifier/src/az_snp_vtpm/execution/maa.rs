// SPDX-License-Identifier: Apache-2.0

use super::{AttestationReport, Unavailable, VmIdentity};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use execution_proof_contract::azure_snp::MaaPolicy;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;

const MAX_TOKEN_BYTES: usize = 64 << 10;
const MAX_TOKEN_AGE_SECONDS: i64 = 120;
const MAX_SIGNING_KEYS: usize = 32;

#[derive(Deserialize)]
struct GuestClaims {
    iss: String,
    iat: i64,
    nbf: i64,
    exp: i64,
    jti: String,
    #[serde(rename = "x-ms-ver")]
    version: String,
    #[serde(rename = "x-ms-attestation-type")]
    kind: String,
    #[serde(rename = "x-ms-policy-hash")]
    policy_hash: String,
    #[serde(rename = "x-ms-azurevm-vmid")]
    vm_id: String,
    #[serde(rename = "x-ms-isolation-tee")]
    isolation: IsolationClaims,
}

#[derive(Deserialize)]
struct IsolationClaims {
    #[serde(rename = "x-ms-attestation-type")]
    kind: String,
    #[serde(rename = "x-ms-compliance-status")]
    compliance: String,
    #[serde(rename = "x-ms-runtime")]
    runtime: RuntimeClaims,
    #[serde(rename = "x-ms-sevsnpvm-launchmeasurement")]
    measurement: String,
    #[serde(rename = "x-ms-sevsnpvm-reportdata")]
    report_data: String,
    #[serde(rename = "x-ms-sevsnpvm-reportid")]
    report_id: String,
    #[serde(rename = "x-ms-sevsnpvm-bootloader-svn")]
    bootloader_svn: u8,
    #[serde(rename = "x-ms-sevsnpvm-tee-svn")]
    tee_svn: u8,
    #[serde(rename = "x-ms-sevsnpvm-snpfw-svn")]
    snp_svn: u8,
    #[serde(rename = "x-ms-sevsnpvm-microcode-svn")]
    microcode_svn: u8,
    #[serde(rename = "x-ms-sevsnpvm-is-debuggable")]
    debug: bool,
    #[serde(rename = "x-ms-sevsnpvm-migration-allowed")]
    migration: bool,
    #[serde(rename = "x-ms-sevsnpvm-vmpl")]
    vmpl: u32,
}

#[derive(Deserialize)]
struct RuntimeClaims {
    #[serde(rename = "vm-configuration")]
    vm_configuration: VmConfiguration,
}

#[derive(Deserialize)]
struct VmConfiguration {
    #[serde(rename = "vmUniqueId")]
    vm_id: String,
}

fn matches_hex(value: &str, expected: &[u8]) -> bool {
    value.len() == expected.len() * 2 && hex::decode(value).is_ok_and(|bytes| bytes == expected)
}

/// The caller must first authenticate the report, its HCL variable data,
/// the expected challenge in HCL user-data, and the same challenge in the AK
/// quote. MAA reportdata commits to that HCL data, not to merely a measurement.
pub(super) fn verify_guest_token(
    policy: &MaaPolicy,
    token: &str,
    vm: &VmIdentity,
    report: &AttestationReport,
    appraisal_time: i64,
) -> Result<()> {
    let host = policy
        .issuer
        .strip_prefix("https://")
        .and_then(|host| host.strip_suffix(".attest.azure.net"));
    ensure!(
        host.is_some_and(|host| {
            !host.is_empty()
                && host.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'.' | b'-')
                })
        }) && URL_SAFE_NO_PAD
            .decode(&policy.policy_hash)
            .is_ok_and(|bytes| bytes.len() == 32)
            && (1..=MAX_SIGNING_KEYS).contains(&policy.signing_keys.len()),
        Unavailable
    );
    ensure!(
        (1..=MAX_TOKEN_BYTES).contains(&token.len()),
        "MAA token size"
    );
    let header = decode_header(token).context("MAA token header")?;
    ensure!(
        header.alg == Algorithm::RS256
            && !header.extras.contains_key("crit")
            && !header.extras.contains_key("b64"),
        "MAA token signing algorithm or extensions"
    );
    let kid = header
        .kid
        .as_deref()
        .filter(|kid| !kid.is_empty())
        .context("MAA signing key ID")?;
    let mut keys = policy.signing_keys.iter().filter(|key| key.kid == kid);
    let key = keys.next().context("MAA signing key is not pinned")?;
    ensure!(keys.next().is_none(), Unavailable);
    let public_key = DecodingKey::from_rsa_components(&key.n, &key.e).context(Unavailable)?;
    let mut validation = Validation::new(Algorithm::RS256);
    // The signed token is replayed at the recorded appraisal time. This CVM
    // guest profile binds to our request through report_data, not an aud claim.
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;
    let claims = decode::<GuestClaims>(token, &public_key, &validation)
        .context("MAA token signature or claims")?
        .claims;
    ensure!(
        claims.iss == policy.issuer,
        "MAA issuer differs from policy"
    );
    ensure!(
        claims.policy_hash == policy.policy_hash,
        "MAA policy hash differs"
    );
    ensure!(
        claims.iat > 0
            && claims.nbf > 0
            && claims.iat <= appraisal_time
            && claims.nbf <= appraisal_time
            && appraisal_time < claims.exp
            && appraisal_time - claims.iat <= MAX_TOKEN_AGE_SECONDS
            && !claims.jti.is_empty(),
        "MAA token outside appraisal freshness window"
    );
    let isolation = claims.isolation;
    ensure!(
        claims.version == "1.0"
            && claims.kind == "azurevm"
            && isolation.kind == "sevsnpvm"
            && isolation.compliance == "azure-compliant-cvm",
        "MAA token is not compliant AzureGuest SNP attestation"
    );
    ensure!(
        vm.matches_hcl_id(&claims.vm_id)
            && vm.matches_hcl_id(&isolation.runtime.vm_configuration.vm_id),
        "MAA VM differs from the verified ARM/HCL identity"
    );
    ensure!(
        matches_hex(&isolation.report_data, &report.report_data)
            && matches_hex(&isolation.report_id, &report.report_id)
            && report.measurement != [0; 48]
            && matches_hex(&isolation.measurement, &report.measurement),
        "MAA token differs from SNP report identity or challenge binding"
    );
    let tcb = report.reported_tcb;
    ensure!(
        [
            isolation.bootloader_svn,
            isolation.tee_svn,
            isolation.snp_svn,
            isolation.microcode_svn
        ] == [tcb.bootloader, tcb.tee, tcb.snp, tcb.microcode]
            && !isolation.debug
            && !isolation.migration
            && isolation.vmpl == report.vmpl,
        "MAA TCB or SNP policy differs from the verified report"
    );
    Ok(())
}

#[cfg(test)]
mod tests;
