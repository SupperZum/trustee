// SPDX-License-Identifier: Apache-2.0
use anyhow::{ensure, Result};
use openssl::{
    stack::Stack,
    x509::{store::X509StoreBuilder, verify::X509VerifyParam, X509StoreContext, X509},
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
