// SPDX-License-Identifier: Apache-2.0
//! Offline replay of one Azure SNP recorder registration appraisal.

use anyhow::{ensure, Context, Result};
use execution_proof_contract::{
    azure_snp::{
        verify_challenge, BootstrapCapture, HardwarePolicy as Policy, WorkerRequest, WorkerResult,
        MAX_EVIDENCE_JSON_BYTES, PROFILE, WORKER_PURPOSE,
    },
    bootstrap::{verify_tenant_intent, BootstrapChallenge, TenantIntent, TenantIntentExpectations},
    Signed,
};
use serde::Deserialize;
use std::{
    ffi::OsStr,
    fs::File,
    io::{self, Read},
    process::ExitCode,
};
use verifier::az_snp_vtpm::execution;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trust {
    authority_public_key: [u8; 32],
    tenant_public_key: [u8; 32],
    audience: String,
    authority: String,
    tenant: String,
    profile_sha384: String,
    launch_policy_sha384: String,
    image_policy_sha384: String,
    appraisal_at: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    intent: Signed<TenantIntent>,
    challenge: Signed<BootstrapChallenge>,
}

fn read(path: &OsStr, limit: usize) -> Result<Vec<u8>> {
    let mut input = Vec::new();
    File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut input)?;
    ensure!((1..=limit).contains(&input.len()), "input file size");
    Ok(input)
}

fn run_worker() -> Result<ExitCode> {
    let mut bytes = Vec::new();
    const LIMIT: u64 = 4 * 1024 * 1024;
    io::stdin().lock().take(LIMIT + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= LIMIT, "worker input size");
    let request: WorkerRequest = serde_json::from_slice(&bytes)?;
    ensure!(
        request.purpose == WORKER_PURPOSE,
        "Azure hardware worker purpose"
    );
    let mut data = [0; 48];
    hex::decode_to_slice(&request.report_data_hex, &mut data)?;
    let result = match execution::verify(
        &request.policy,
        &request.evidence_json,
        &data,
        &request.amd_crl_der,
        i64::try_from(request.appraisal_at)?,
    ) {
        Ok(report_id) => WorkerResult::Checked {
            report_id,
            report_data_hex: request.report_data_hex,
        },
        Err(err) if err.is::<execution::Unavailable>() => WorkerResult::Unavailable,
        Err(_) => WorkerResult::Rejected,
    };
    serde_json::to_writer(io::stdout().lock(), &result)?;
    Ok(ExitCode::SUCCESS)
}

fn run() -> Result<ExitCode> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.is_empty() {
        return run_worker();
    }
    let [trust, policy, crl, attempt, capture] = args.as_slice() else {
        anyhow::bail!("usage: azure-snp-bootstrap-verifier TRUST POLICY AMD_CRL ATTEMPT CAPTURE");
    };
    let trust: Trust = serde_json::from_slice(&read(trust, 16 * 1024)?)?;
    let policy_bytes = read(policy, 16 * 1024)?;
    let policy: Policy = serde_json::from_slice(&policy_bytes)?;
    let crl = read(crl, 64 * 1024)?;
    let attempt: Attempt = serde_json::from_slice(&read(attempt, 32 * 1024)?)?;
    let capture = read(capture, 2 * MAX_EVIDENCE_JSON_BYTES + 1024)?;
    match appraise(&trust, &policy, &crl, &attempt, &capture) {
        Ok(result) => {
            serde_json::to_writer(std::io::stdout().lock(), &result)?;
            Ok(ExitCode::SUCCESS)
        }
        Err(err) if err.is::<execution::Unavailable>() => Err(err),
        Err(err) => {
            eprintln!("{err:#}");
            Ok(ExitCode::from(1))
        }
    }
}

fn appraise(
    trust: &Trust,
    policy: &Policy,
    crl: &[u8],
    attempt: &Attempt,
    capture: &[u8],
) -> Result<serde_json::Value> {
    ensure!(
        trust.authority_public_key != trust.tenant_public_key
            && trust.authority_public_key != [0; 32]
            && trust.tenant_public_key != [0; 32],
        execution::Unavailable
    );
    let producer = policy.producer_sha384().context(execution::Unavailable)?;
    let intent = verify_tenant_intent(
        &serde_json::to_vec(&attempt.intent)?,
        &TenantIntentExpectations {
            tenant_public_key: trust.tenant_public_key,
            audience: trust.audience.clone(),
            authority: trust.authority.clone(),
            tenant: trust.tenant.clone(),
            profile_sha384: trust.profile_sha384.clone(),
        },
    )
    .context("tenant intent")?;
    ensure!(
        intent.statement().launch_policy_sha384 == trust.launch_policy_sha384
            && intent.statement().image_policy_sha384 == trust.image_policy_sha384,
        "tenant launch or image policy"
    );
    verify_challenge(
        &attempt.challenge,
        &trust.authority_public_key,
        &intent,
        &producer,
        trust.appraisal_at,
    )
    .context("bootstrap challenge")?;
    let capture: BootstrapCapture = serde_json::from_slice(capture).context("bootstrap capture")?;
    ensure!(
        ![trust.authority_public_key, trust.tenant_public_key]
            .contains(&capture.recorder_public_key),
        "recorder key reuses an authority or tenant key"
    );
    let data = capture
        .verify(&attempt.challenge.statement)
        .context("recorder possession")?;
    let report_id = execution::verify(
        policy,
        &capture.evidence_json,
        &data,
        crl,
        i64::try_from(trust.appraisal_at)?,
    )?;
    Ok(serde_json::json!({
        "profile": PROFILE,
        "challenge_sha384": attempt.challenge.statement.digest_sha384()?,
        "recorder_public_key": hex::encode(capture.recorder_public_key),
        "report_id": hex::encode(report_id),
    }))
}

fn main() -> ExitCode {
    run().unwrap_or_else(|err| {
        eprintln!("{err:#}");
        ExitCode::from(2)
    })
}
