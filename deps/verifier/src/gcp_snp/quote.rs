// SPDX-License-Identifier: Apache-2.0
use anyhow::{ensure, Context, Result};
use openssl::{hash::MessageDigest, pkey::Id, rsa::Padding, sign::Verifier, x509::X509};

// TPM2B structures have a big-endian u16 size followed by exactly that many bytes.
fn tpm2b<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let (size, rest) = input.split_first_chunk().context("TPM2B size")?;
    let (value, rest) = rest
        .split_at_checked(usize::from(u16::from_be_bytes(*size)))
        .context("TPM2B payload")?;
    *input = rest;
    Ok(value)
}

pub(super) fn verify(
    ak: &X509,
    quote: &[u8],
    signature: &[u8],
    nonce: &[u8; 32],
    pcr_digest: &[u8; 32],
) -> Result<()> {
    let mut sig = signature;
    ensure!(
        sig.split_off(..4) == Some(&[0, 0x14, 0, 0x0b]),
        "expected RSASSA/SHA256 signature"
    );
    let bytes = tpm2b(&mut sig)?;
    let key = ak.public_key()?;
    ensure!(
        key.id() == Id::RSA && key.bits() >= 2048 && sig.is_empty(),
        "invalid AK signature format"
    );
    let mut verifier = Verifier::new(MessageDigest::sha256(), &key)?;
    verifier.set_rsa_padding(Padding::PKCS1)?;
    ensure!(
        verifier.verify_oneshot(bytes, quote)?,
        "Shielded quote signature"
    );
    let mut input = quote;
    ensure!(
        input.split_off(..6) == Some(&[0xff, 0x54, 0x43, 0x47, 0x80, 0x18]),
        "expected TPM quote"
    );
    tpm2b(&mut input)?; // qualifiedSigner; AK identity is checked against Compute separately.
    ensure!(tpm2b(&mut input)? == nonce, "Shielded quote nonce mismatch");
    input
        .split_off(..25)
        .context("TPM clockInfo and firmwareVersion")?;
    // One SHA-256 selection with exactly PCRs 0, 4, 7, 9, 12 and 13.
    ensure!(
        input.split_off(..10) == Some(&[0, 0, 0, 1, 0, 0x0b, 3, 0x91, 0x32, 0]),
        "Shielded PCR selection"
    );
    ensure!(
        tpm2b(&mut input)? == pcr_digest && input.is_empty(),
        "Shielded quote PCR digest"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use execution_proof_contract::gcp_snp::shielded_quote_nonce;
    use openssl::{
        pkey::{PKey, Private},
        rsa::Rsa,
        sign::Signer,
    };

    fn signed(key: &PKey<Private>, quote: &[u8]) -> Vec<u8> {
        let mut signer = Signer::new(MessageDigest::sha256(), key).unwrap();
        let signature = signer.sign_oneshot_to_vec(quote).unwrap();
        let mut wire = vec![0, 0x14, 0, 0x0b];
        wire.extend((signature.len() as u16).to_be_bytes());
        wire.extend(signature);
        wire
    }

    #[test]
    fn signed_quote_binds_report_log_and_pcr_selection() {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut cert = X509::builder().unwrap();
        cert.set_pubkey(&key).unwrap();
        let ak = cert.build();
        let report = [3; 1184];
        let nonce = shielded_quote_nonce(&[4; 64], &report, b"boot log");
        let pcr = [5; 32];
        let mut q = vec![0xff, 0x54, 0x43, 0x47, 0x80, 0x18, 0, 0, 0, 32];
        q.extend(nonce);
        q.extend([0; 25]);
        q.extend([0, 0, 0, 1, 0, 11, 3, 0x91, 0x32, 0, 0, 32]);
        q.extend(pcr);
        let sig = signed(&key, &q);
        verify(&ak, &q, &sig, &nonce, &pcr).unwrap();
        for wrong in [
            shielded_quote_nonce(&[8; 64], &report, b"boot log"),
            shielded_quote_nonce(&[4; 64], &[7; 1184], b"boot log"),
            shielded_quote_nonce(&[4; 64], &report, b"other log"),
        ] {
            assert!(verify(&ak, &q, &sig, &wrong, &pcr).is_err());
        }
        assert!(verify(&ak, &q, &sig, &nonce, &[6; 32]).is_err());
        let mut bad_sig = sig.clone();
        *bad_sig.last_mut().unwrap() ^= 1;
        assert!(verify(&ak, &q, &bad_sig, &nonce, &pcr).is_err());
        // Sign the malformed structures too, so the parser itself must reject them.
        for offset in [0, 5, 9, 70, 74, 78] {
            let mut bad = q.clone();
            bad[offset] ^= 1;
            assert!(verify(&ak, &bad, &signed(&key, &bad), &nonce, &pcr).is_err());
        }
        q.push(0);
        assert!(verify(&ak, &q, &signed(&key, &q), &nonce, &pcr).is_err());
    }
}
