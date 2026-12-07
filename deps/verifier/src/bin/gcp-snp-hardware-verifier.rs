// SPDX-License-Identifier: Apache-2.0
use anyhow::{ensure, Result};
use serde::de::DeserializeOwned;
use std::{
    fs::File,
    io::{self, Read},
    process::ExitCode,
};
use verifier::gcp_snp;

fn read<T: DeserializeOwned>(reader: impl Read, limit: u64) -> Result<T> {
    let mut bytes = Vec::new();
    reader.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "input exceeds size limit");
    Ok(serde_json::from_slice(&bytes)?)
}

fn run() -> Result<ExitCode> {
    let mut args = std::env::args_os().skip(1);
    let Some(policy_file) = args.next() else {
        use execution_proof_contract::gcp_snp::wire::{
            WorkerRequest, WorkerResult, WORKER_PURPOSE,
        };
        let request: WorkerRequest = read(io::stdin().lock(), 4 * 1024 * 1024)?;
        ensure!(
            request.purpose == WORKER_PURPOSE,
            "hardware protocol domain"
        );
        let result = match gcp_snp::verify(&request.policy, &request.evidence) {
            Ok(appraisal) => WorkerResult::Checked { appraisal },
            Err(e) if e.is::<gcp_snp::AppraisalUnavailable>() => WorkerResult::Unavailable,
            Err(_) => WorkerResult::Rejected,
        };
        serde_json::to_writer(io::stdout().lock(), &result)?;
        return Ok(ExitCode::SUCCESS);
    };
    ensure!(args.next().is_none(), "expected one policy file argument");
    let policy = read(File::open(policy_file)?, 1024 * 1024)?;
    let evidence = match read(io::stdin().lock(), 3 * 1024 * 1024) {
        Ok(evidence) => evidence,
        Err(error) => {
            if error.downcast_ref::<io::Error>().is_some() {
                return Err(error);
            }
            eprintln!("invalid hardware evidence: {error:#}");
            return Ok(ExitCode::from(1));
        }
    };
    match gcp_snp::verify(&policy, &evidence) {
        Ok(appraisal) => {
            serde_json::to_writer(io::stdout().lock(), &appraisal)?;
            Ok(ExitCode::SUCCESS)
        }
        Err(error) if error.is::<gcp_snp::AppraisalUnavailable>() => Err(error),
        Err(error) => {
            eprintln!("{error:#}");
            Ok(ExitCode::from(1))
        }
    }
}

fn main() -> ExitCode {
    run().unwrap_or_else(|error| {
        eprintln!("{error:#}");
        ExitCode::from(2)
    })
}
