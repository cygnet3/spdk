//! Sending utility functions.

use secp256k1::constants::SECRET_KEY_SIZE;
use secp256k1::ecdh::shared_secret_point;
use secp256k1::{PublicKey, Secp256k1, SecretKey};

use super::hash::calculate_input_hash;
use crate::utils::common::{NonEmptyArray, OutPoint, SharedSecret};
use crate::{Error, Result};

/// Represents the sum of all eligible input private keys of a transaction, multiplied with the
/// input hash.
#[derive(Clone, Copy, Debug)]
pub struct PartialSecret(pub(crate) SecretKey);

impl PartialSecret {
    /// Re-construct the partial secret from the inner bytes.
    pub fn from_slice(data: &[u8]) -> Result<Self> {
        Ok(Self(SecretKey::from_slice(data)?))
    }

    /// Returns the inner bytes of the partial secret
    pub fn secret_bytes(&self) -> [u8; SECRET_KEY_SIZE] {
        self.0.secret_bytes()
    }
}

impl From<SecretKey> for PartialSecret {
    fn from(value: SecretKey) -> Self {
        Self(value)
    }
}

impl From<PartialSecret> for SecretKey {
    fn from(value: PartialSecret) -> Self {
        value.0
    }
}

/// Calculate the partial secret that is needed for generating the recipient pubkeys.
///
/// # Arguments
///
/// * `input_keys` - A reference to a list of tuples, each tuple containing a [`SecretKey`] and
///   [bool]. The [`SecretKey`] is the private key used in the input, and the [bool] indicates
///   whether this was from a taproot address.
/// * `outpoints_data` - The prevout outpoints used as input for this transaction. Note that the
///   txid is given in [String] format, which is displayed in reverse order from the inner byte
///   array.
///
/// # Returns
///
/// This function returns the partial secret, which represents the sum of all (eligible) input keys
/// multiplied with the input hash.
///
/// # Errors
///
/// This function will error if:
///
/// * The input keys array is of length zero, or the summing results in an invalid key.
/// * The `outpoints_data` is of length zero, or invalid.
pub fn calculate_partial_secret(
    input_keys: &[(SecretKey, bool)],
    outpoints_data: &[OutPoint],
) -> Result<PartialSecret> {
    let a_sum = get_a_sum_secret_keys(input_keys)?;

    let secp = Secp256k1::signing_only();
    let A_sum = a_sum.public_key(&secp);

    let outpoints = NonEmptyArray::new(outpoints_data)?;
    let input_hash = calculate_input_hash(&outpoints, A_sum);

    Ok(PartialSecret(a_sum.mul_tweak(&input_hash)?))
}

/// Calculate the shared secret of a transaction.
///
/// Since [`generate_recipient_pubkeys`](crate::sending::generate_recipient_pubkeys) calls this
/// function internally, it is not needed for the default sending flow.
///
/// # Arguments
///
/// * `B_scan` - The scan public key used by the wallet.
/// * `partial_secret` - the sum of all (eligible) input keys multiplied with the input hash, see
///   [`calculate_partial_secret`].
///
/// # Returns
///
/// This function returns the shared secret unique to this recipient and input keys. This shared
/// secret can be used to generate output keys for the recipient.
pub fn calculate_ecdh_shared_secret(
    B_scan: &PublicKey,
    partial_secret: &PartialSecret,
) -> SharedSecret {
    let mut ss_bytes = [0u8; 65];
    ss_bytes[0] = 0x04;

    // Using `shared_secret_point` to ensure the multiplication is constant time
    ss_bytes[1..].copy_from_slice(&shared_secret_point(B_scan, &partial_secret.0));

    SharedSecret(PublicKey::from_slice(&ss_bytes).expect("guaranteed to be a point on the curve"))
}

fn get_a_sum_secret_keys(input: &[(SecretKey, bool)]) -> Result<SecretKey> {
    if input.is_empty() {
        return Err(Error::GenericError("No input provided".to_owned()));
    }

    let secp = secp256k1::Secp256k1::new();

    /* Use `k256::Scalar` arithmetic to compute the full sum modulo $n$ first, then check if the
    final sum is zero. This avoids the intermediate-zero"bad tweak" error that occurs
    with `secp256k1::add_tweak` when partial sums hit zero even though the overall sum is
    non-zero (e.g. $A + (-A) + A = A$ ). */
    let mut sum = k256::Scalar::ZERO;
    for (key, is_taproot) in input {
        let (_, parity) = key.x_only_public_key(&secp);

        /* Convert `secp256k1::SecretKey` to `k256::Scalar` (reduced mod $n$). */
        /* Each private key from `SecretKey::from_slice` is guaranteed to be a valid, non-zero
        scalar in range $[1, n)$, so every individual addition operand is non-zero; only the
        running total may wrap to zero, which is allowed. */
        let sk_bytes: [u8; 32] = key.secret_bytes();
        let mut scalar: k256::Scalar = <k256::Scalar as k256::elliptic_curve::ops::Reduce<
            k256::FieldBytes,
        >>::reduce(&k256::FieldBytes::from(sk_bytes));

        // Negate for taproot inputs with odd parity.
        if *is_taproot && parity == secp256k1::Parity::Odd {
            scalar = -scalar;
        }

        // Add to the running sum (modular addition wraps around $n$ automatically).
        sum += scalar;
    }

    // Convert the summed scalar back to a `secp256k1::SecretKey`.
    let sum_bytes: [u8; 32] = sum.to_bytes().into();

    SecretKey::from_slice(&sum_bytes)
        // TODO Can this mess with constant-time? (Previous conversion did this anyway.)
        .map_err(|_| secp256k1::Error::InvalidTweak.into())
}
#[cfg(test)]
mod tests {
    use secp256k1::SecretKey;

    use super::*;

    const A_SCALAR_HEX: &str = "a6df6a0bb448992a301df4258e06a89fe7cf7146f59ac3bd5ff26083acb22ceb";
    const MINUS_A_SCALAR_HEX: &str =
        "592095f44bb766d5cfe20bda71f9575ed2df6b9fb9addc7e5fdffe0923841456";

    #[test]
    fn full_sum_is_nonzero_with_three_inputs() {
        // Minimal case from issue #123: keys [A, -A, A].
        // Full sum = A + (-A) + A = A != 0, so this must succeed.
        let A = SecretKey::from_slice(&hex::decode(A_SCALAR_HEX).unwrap()).unwrap();
        let minus_A = SecretKey::from_slice(&hex::decode(MINUS_A_SCALAR_HEX).unwrap()).unwrap();

        let input_keys = [(A, false), (minus_A, false), (A, false)];
        let result = get_a_sum_secret_keys(&input_keys);
        assert!(
            result.is_ok(),
            "expected Ok for [A, -A, A], got {:?}",
            result
        );

        // The full sum must equal A, i.e. the returned key matches A's bytes.
        assert_eq!(result.unwrap().secret_bytes(), A.secret_bytes());
    }

    #[test]
    fn sum_of_two_cancels_to_zero_errors() {
        // Keys [A, -A] cancel exactly; final sum is zero → must error.
        let A = SecretKey::from_slice(&hex::decode(A_SCALAR_HEX).unwrap()).unwrap();
        let minus_A = SecretKey::from_slice(&hex::decode(MINUS_A_SCALAR_HEX).unwrap()).unwrap();

        let input_keys = [(A, false), (minus_A, false)];
        let result = get_a_sum_secret_keys(&input_keys);
        assert!(result.is_err(), "expected error when sum cancels to zero");
    }

    #[test]
    fn single_key_is_valid() {
        // Single key A: sum = A != 0 → Ok.
        let A = SecretKey::from_slice(&hex::decode(A_SCALAR_HEX).unwrap()).unwrap();
        let input_keys = [(A, false)];
        let result = get_a_sum_secret_keys(&input_keys);
        assert!(result.is_ok());
    }
}
