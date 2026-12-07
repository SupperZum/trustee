// SPDX-License-Identifier: Apache-2.0
use anyhow::{ensure, Context, Result};
use openssl::{
    asn1::Asn1Time,
    stack::Stack,
    x509::{
        store::X509StoreBuilder, verify::X509VerifyParam, CrlStatus, X509Crl, X509StoreContext,
        X509,
    },
};

pub(crate) fn verify_chain(leaf: &X509, intermediate: X509, root: X509, time: i64) -> Result<()> {
    let mut params = X509VerifyParam::new()?;
    #[allow(clippy::useless_conversion)] // time_t can be narrower on 32-bit targets.
    let at = time.try_into()?;
    params.set_time(at);
    let mut builder = X509StoreBuilder::new()?;
    builder.set_param(&params)?;
    builder.add_cert(root)?;
    let store = builder.build();
    let mut chain = Stack::new()?;
    chain.push(intermediate)?;
    let mut ctx = X509StoreContext::new()?;
    ensure!(
        ctx.init(&store, leaf, &chain, |ctx| ctx.verify_cert())?,
        "certificate chain or validity"
    );
    Ok(())
}

#[derive(Debug, thiserror::Error)]
#[error("trusted appraisal inputs unavailable or invalid")]
pub struct AppraisalUnavailable;

pub(crate) fn verify_amd_crl(crl_der: &[u8], time: i64, ark: &X509, ask: &X509) -> Result<()> {
    // AMD publishes an ARK-issued CRL for its intermediate signing keys.
    let crl = X509Crl::from_der(crl_der)?;
    let ark_key = ark.public_key()?;
    ensure!(
        crl.issuer_name().try_cmp(ark.subject_name())? == std::cmp::Ordering::Equal
            && crl.verify(&ark_key)?,
        "AMD CRL issuer or signature"
    );
    let at = Asn1Time::from_unix(time)?;
    ensure!(
        crl.last_update() <= at && crl.next_update().context("AMD CRL expiry missing")? > at,
        "AMD CRL outside validity"
    );
    ensure!(
        matches!(crl.get_by_cert(ask), CrlStatus::NotRevoked),
        "AMD ASK revoked"
    );
    Ok(())
}
