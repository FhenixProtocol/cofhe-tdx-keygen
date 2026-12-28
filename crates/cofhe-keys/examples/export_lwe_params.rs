//! Prints the LWE instance behind every secret key in the keygen FHE config, in
//! the lattice-estimator format, for `scripts/check-lattice-security.py`.
//!
//! It reads the parameters back from a throwaway client key, not from the config
//! constants. So a new kind of secret key in the config stops the export, and
//! cannot go unchecked.

use anyhow::{ensure, Context, Result};
use cofhe_keys::keygen::fhe_config;
use tfhe::core_crypto::prelude::{CiphertextModulus, DynamicDistribution};
use tfhe::shortint::AtomicPatternParameters;
use tfhe::ClientKey;

fn lwe_instance(
    tag: &str,
    dimension: usize,
    modulus: CiphertextModulus<u64>,
    noise: DynamicDistribution<u64>,
) -> Result<String> {
    ensure!(
        modulus.is_native_modulus(),
        "{tag}: only the native 2^64 modulus is supported"
    );
    let DynamicDistribution::TUniform(noise) = noise else {
        anyhow::bail!("{tag}: only TUniform noise is supported");
    };
    Ok(format!(
        "LWE.Parameters(n={dimension}, q=2**{}, Xs=ND.Uniform(0, 1), Xe=ND.TUniform({}), tag=\"{tag}\")",
        u64::BITS,
        noise.bound_log2()
    ))
}

fn main() -> Result<()> {
    // The key-switching parameters (tuple field 1 and `rerandomization`) hold only a
    // decomposition and a destination key, so they add no LWE instance.
    let (compute, compact, compression, squashing, squashing_compression, _rerandomization, _tag) =
        ClientKey::generate(fhe_config()).into_raw_parts();
    ensure!(
        compression.is_none() && squashing.is_none() && squashing_compression.is_none(),
        "the keygen config has a secret key that this export does not cover"
    );

    let AtomicPatternParameters::Standard(compute) = compute.parameters() else {
        anyhow::bail!("only the standard atomic pattern is supported");
    };
    let compact = compact
        .context("the keygen config has no dedicated compact public key")?
        .0
        .parameters();

    let instances = [
        lwe_instance(
            "small_lwe",
            compute.lwe_dimension().0,
            compute.ciphertext_modulus(),
            compute.lwe_noise_distribution(),
        )?,
        lwe_instance(
            "glwe",
            compute.glwe_dimension().0 * compute.polynomial_size().0,
            compute.ciphertext_modulus(),
            compute.glwe_noise_distribution(),
        )?,
        lwe_instance(
            "compact_pke",
            compact.encryption_lwe_dimension.0,
            compact.ciphertext_modulus,
            compact.encryption_noise_distribution,
        )?,
    ];
    println!("all_params = [\n    {},\n]", instances.join(",\n    "));
    Ok(())
}
