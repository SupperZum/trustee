// SPDX-License-Identifier: Apache-2.0
use super::{
    get_oid_octets, get_processor_generation, verify_report_tcb, ProcessorGeneration, CERT_CHAINS,
    HW_ID_OID,
};
use crate::cert_chain::{verify_amd_crl, verify_chain, AppraisalUnavailable};
use anyhow::{ensure, Context, Result};
use execution_proof_contract::gcp_snp::wire::MinimumTcb;
use openssl::x509::X509;
use sev::{
    certs::snp::{Certificate, Verifiable},
    firmware::{guest::AttestationReport, host::TcbVersion},
    parser::ByteParser,
};
use x509_parser::prelude::{FromDer, X509Certificate};

fn satisfies(floor: &MinimumTcb, tcb: &TcbVersion) -> bool {
    tcb.bootloader >= floor.bootloader
        && tcb.tee >= floor.tee
        && tcb.snp >= floor.snp
        && tcb.microcode >= floor.microcode
}

pub(crate) fn verify(
    raw: &[u8; 1184],
    expected: &[u8; 64],
    vcek_der: &[u8],
    crl_der: &[u8],
    time: i64,
    measurement: &[u8; 48],
    floor: &MinimumTcb,
) -> Result<[u8; 32]> {
    let report = AttestationReport::from_bytes(raw)?;
    ensure!(
        report.version == 5 && get_processor_generation(&report)? == ProcessorGeneration::Milan,
        "unsupported Milan report"
    );
    ensure!(
        report.to_bytes()?.as_slice() == raw,
        "noncanonical SNP report"
    );
    ensure!(
        report.vmpl == 0
            && report.sig_algo == 1
            && report.key_info.signing_key() == 0
            && u64::from(report.policy) == 0x30000,
        "SNP launch policy"
    );
    ensure!(report.report_data == *expected, "SNP report data mismatch");
    ensure!(
        report.measurement == *measurement,
        "SNP launch measurement mismatch"
    );
    ensure!(
        [
            &report.current_tcb,
            &report.reported_tcb,
            &report.launch_tcb,
            &report.committed_tcb
        ]
        .into_iter()
        .all(|tcb| satisfies(floor, tcb)),
        "SNP TCB below policy"
    );

    let vendor = &CERT_CHAINS[&ProcessorGeneration::Milan];
    let ark = X509::from(&vendor.ark);
    let ask = X509::from(&vendor.ask);
    let vcek = X509::from_der(vcek_der)?;
    verify_amd_crl(crl_der, time, &ark, &ask).context(AppraisalUnavailable)?;
    verify_chain(&vcek, ask, ark, time).context("AMD VCEK certificate chain")?;
    let (trailing, parsed) = X509Certificate::from_der(vcek_der)?;
    ensure!(
        trailing.is_empty()
            && report.chip_id != [0; 64]
            && get_oid_octets::<64>(&parsed.tbs_certificate, HW_ID_OID)? == report.chip_id,
        "VCEK chip ID"
    );
    let cert = Certificate::from(vcek);
    (&cert, &report).verify().context("AMD report signature")?;
    verify_report_tcb(&report, cert, ProcessorGeneration::Milan)?;
    ensure!(report.report_id != [0; 32], "missing SNP report ID");
    Ok(report.report_id)
}
