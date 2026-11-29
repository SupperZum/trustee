// SPDX-License-Identifier: Apache-2.0
//! Offline hardware appraisal for the GCP Milan / Shielded vTPM profile.
//! The caller supplies authenticated policy, Compute identity, time and attempt
//! inputs independently of the guest. A successful appraisal covers hardware
//! and boot only. Authorization and recorder signatures belong to the caller.
mod boot;
mod quote;

use crate::{cert_chain::verify_chain, snp::milan};
use anyhow::{ensure, Context, Result};
use asn1_rs::{oid, FromDer, Sequence, Utf8String};
pub use execution_proof_contract::gcp_snp::wire::{
    Evidence, HardwareAppraisal, MinimumTcb, Phase, Policy, QualifiedBoot,
};
use execution_proof_contract::gcp_snp::{shielded_quote_nonce, PROFILE};
use openssl::x509::X509;
use sha2::{Digest, Sha256};
use x509_parser::prelude::X509Certificate;

pub use crate::cert_chain::AppraisalUnavailable;

pub fn verify(policy: &Policy, evidence: &Evidence) -> Result<HardwareAppraisal> {
    let data = policy.report_data().map_err(|_| AppraisalUnavailable)?;
    let raw = evidence
        .report
        .as_slice()
        .try_into()
        .context("invalid SNP report length")?;
    let report_id = milan::verify(
        raw,
        &data,
        &evidence.vcek_der,
        &policy.amd_crl_der,
        policy.appraisal_unix_seconds,
        &policy.platform.launch_measurement,
        &policy.platform.minimum_tcb,
    )?;
    if let Phase::Execution {
        bootstrap_report_id,
        ..
    } = &policy.phase
    {
        ensure!(
            *bootstrap_report_id == report_id,
            "SNP report ID differs from bootstrap"
        );
    }
    let ak = verify_ak(policy, evidence)?;
    let pcr_digest = boot::replay(&evidence.event_log, &policy.platform.boot)?;
    quote::verify(
        &ak,
        &evidence.quote,
        &evidence.signature,
        &shielded_quote_nonce(&data, raw, &evidence.event_log),
        &pcr_digest,
    )?;
    Ok(HardwareAppraisal {
        profile: PROFILE.into(),
        report_id,
        report_data: data,
    })
}

fn verify_ak(policy: &Policy, evidence: &Evidence) -> Result<X509> {
    ensure!(
        Sha256::digest(&evidence.ak_der)[..] == policy.platform.ak_sha256,
        "Compute AK mismatch"
    );
    let ak = X509::from_der(&evidence.ak_der)?;
    let root = X509::from_der(&policy.platform.google_root_der).context(AppraisalUnavailable)?;
    let intermediate = X509::from_der(&evidence.ak_intermediate_der)?;
    verify_chain(&ak, intermediate, root, policy.appraisal_unix_seconds)
        .context("Google AK certificate chain")?;
    // Google CloudComputeInstanceIdentifier on the certified Shielded signing key.
    let (rest, cert) = X509Certificate::from_der(&evidence.ak_der)?;
    ensure!(rest.is_empty(), "trailing AK certificate data");
    ensure!(
        cert.key_usage()?
            .is_some_and(|u| u.value.digital_signature())
            && cert.basic_constraints()?.is_some_and(|c| !c.value.ca),
        "AK certificate signing usage"
    );
    let identity = cert
        .get_extension_unique(&oid!(1.3.6 .1 .4 .1 .11129 .2 .1 .21))?
        .context("missing certified Compute instance identifier")?;
    let (rest, identity) = Sequence::from_der(identity.value)?;
    ensure!(rest.is_empty(), "trailing Compute identifier data");
    let (fields, zone) = Utf8String::from_der(identity.as_ref())?;
    let (fields, number) = u64::from_der(fields)?;
    let (fields, project) = Utf8String::from_der(fields)?;
    let (fields, instance) = u64::from_der(fields)?;
    let (_, _name) = Utf8String::from_der(fields)?; // Optional security properties follow the name.
    ensure!(
        zone.as_ref() == policy.platform.zone
            && number == policy.platform.project_number.get()
            && project.as_ref() == policy.platform.project_id
            && instance == policy.platform.instance_id.get(),
        "certified Compute identity mismatch"
    );
    Ok(ak)
}
