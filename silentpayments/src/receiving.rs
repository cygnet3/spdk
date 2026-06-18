//! The receiving component of silent payments.
//!
//! For receiving, we use the [`Receiver`] struct.
//! This struct does not contain any private key information,
//! so as to avoid having access to secret data.
//!
//! After creating a [`Receiver`] object, you can call
//! [`scan_transaction`](Receiver::scan_transaction), to scan a specific transaction for outputs
//! belonging to this receiver.
//!
//! This requires a [`TransactionSharedSecret`] for the transaction. Compute it from
//! [`PublicTweakData`](crate::utils::receiving::PublicTweakData) and the scan private key via
//! [`TransactionSharedSecret::new_from_public_tweak_data`].
//!
//! For a concrete example, see the [test vectors](https://github.com/cygnet3/spdk/blob/master/silentpayments/tests/vector_tests.rs)
//! or the `find_output` example.
use std::collections::{HashMap, HashSet};
use std::fmt;

use crate::{
    Error, Network, Result, SilentPaymentCode, SpVersion,
    utils::{
        common::{TransactionSharedSecret, calculate_P_n, calculate_t_n},
        hash::calculate_label_hash,
    },
};
use secp256k1::{Parity, PublicKey, Scalar, Secp256k1, SecretKey, XOnlyPublicKey};

/// A Silent payment receiving label.
#[derive(Eq, PartialEq, Clone)]
pub struct Label {
    s: Scalar,
}

impl Label {
    pub fn new(b_scan: SecretKey, m: u32) -> Self {
        Self {
            s: calculate_label_hash(b_scan, m),
        }
    }

    pub const fn into_inner(self) -> Scalar {
        self.s
    }

    pub const fn as_inner(&self) -> &Scalar {
        &self.s
    }

    pub fn as_string(&self) -> String {
        hex::encode(self.as_inner().to_be_bytes())
    }
}

impl fmt::Debug for Label {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.as_string())
    }
}

impl std::hash::Hash for Label {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let bytes = self.s.to_be_bytes();
        bytes.hash(state);
    }
}

impl From<Scalar> for Label {
    fn from(s: Scalar) -> Self {
        Self { s }
    }
}

impl TryFrom<String> for Label {
    type Error = Error;

    fn try_from(s: String) -> Result<Self> {
        Self::try_from(&s[..])
    }
}

impl TryFrom<&str> for Label {
    type Error = Error;

    fn try_from(s: &str) -> Result<Self> {
        // Is it valid hex?
        let bytes = hex::decode(s)?;
        // Is it 32B long?
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| {
            Error::InvalidLabel("Label must be 32 bytes (256 bits) long".to_owned())
        })?;
        // Is it on the curve? If yes, push it on our labels list
        Ok(Self::from(Scalar::from_be_bytes(bytes)?))
    }
}

impl From<Label> for Scalar {
    fn from(l: Label) -> Self {
        l.s
    }
}

/// A struct representing a silent payment recipient.
///
/// It can be used to scan for transaction outputs belonging to us by using the
/// [`scan_transaction`](Receiver::scan_transaction) function. It optionally supports labels, which
/// it manages internally. Labels can be added with [`add_label`](Receiver::add_label).
#[derive(Debug, Clone, PartialEq)]
pub struct Receiver {
    version: SpVersion,
    scan_pubkey: PublicKey,
    spend_pubkey: PublicKey,
    change_label: Label, // To be able to tell which label is the change
    labels: HashMap<PublicKey, Label>,
    pub network: Network,
}

impl Receiver {
    pub fn new(
        version: SpVersion,
        scan_pubkey: PublicKey,
        spend_pubkey: PublicKey,
        change_label: Label,
        network: Network,
    ) -> Result<Self> {
        let labels: HashMap<PublicKey, Label> = HashMap::new();

        let mut receiver = Self {
            version,
            scan_pubkey,
            spend_pubkey,
            change_label: change_label.clone(),
            labels,
            network,
        };

        // This checks that the change_label produces a valid key at each step
        receiver.add_label(change_label)?;

        Ok(receiver)
    }

    /// Takes a [Label] and adds it to the list of labels that this recipient uses.
    /// Returns a bool on success, [true] if the label was new, [false] if it already existed in our
    /// list.
    pub fn add_label(&mut self, label: Label) -> Result<bool> {
        let secp = Secp256k1::signing_only();

        let m = SecretKey::from_slice(&label.as_inner().to_be_bytes())?;
        let mG = m.public_key(&secp);

        // check that the combined key with spend_key is valid
        mG.combine(&self.spend_pubkey)?;

        Ok(self.labels.insert(mG, label).is_none())
    }

    /// List all currently known labels used by this recipient.
    pub fn list_labels(&self) -> HashSet<Label> {
        self.labels.values().cloned().collect()
    }

    /// Get the silent payment code for a specific label.
    ///
    /// # Arguments
    ///
    /// * `label` - A reference to a [Label].
    ///
    /// # Returns
    ///
    /// If successful, the function returns a [`Result`] wrapping a [`SilentPaymentCode`].
    ///
    /// # Errors
    ///
    /// This function will return an error if:
    ///
    /// * If the label is not known for this recipient.
    /// * If key addition results in an invalid key.
    pub fn receiving_code_for_label(&self, label: &Label) -> Result<SilentPaymentCode> {
        for (mG, l) in &self.labels {
            if l == label {
                let m_pubkey = mG.combine(&self.spend_pubkey)?;
                let code =
                    SilentPaymentCode::new(self.version, self.scan_pubkey, m_pubkey, self.network);
                return Ok(code);
            }
        }
        Err(Error::InvalidLabel("Label not known".to_owned()))
    }

    /// Get the silent payment change code for this [`Receiver`].
    ///
    /// This is the static code associated with the change label, as described in
    /// BIP352. Wallets can create silent-payment-native change by sending to this
    /// code, much like sending to a normal silent payment code.
    ///
    /// Important: this code should never be shown to the user.
    pub fn change_code(&self) -> SilentPaymentCode {
        let sk = SecretKey::from_slice(&self.change_label.as_inner().to_be_bytes())
            .expect("Unexpected invalid change label");
        let pk = sk.public_key(&Secp256k1::signing_only());
        let m_pubkey = pk
            .combine(&self.spend_pubkey)
            .expect("Unexpected invalid pubkey");
        SilentPaymentCode::new(self.version, self.scan_pubkey, m_pubkey, self.network)
    }

    /// Get the default, no-label silent payment code.
    pub const fn receiving_code(&self) -> SilentPaymentCode {
        SilentPaymentCode::new(
            self.version,
            self.scan_pubkey,
            self.spend_pubkey,
            self.network,
        )
    }

    /// Scans a transaction for outputs belonging to us.
    ///
    /// # Arguments
    ///
    /// * `ecdh_shared_secret` -  The ECDH shared secret between sender and recipient, the result of
    ///   elliptic-curve multiplication of `(input_hash * sum_inputs_pubkeys) * scan_private_key`.
    /// * `pubkeys_to_check` - A [`HashSet`] of public keys of all (unspent) taproot output of the
    ///   transaction.
    ///
    /// # Returns
    ///
    /// If successful, the function returns a [`Result`] wrapping a [`HashMap`] of labels to a map
    /// of outputs to key tweaks (since the same label may have been paid multiple times in one
    /// transaction). The key tweaks can be added to the wallet's spending private key to produce a
    /// key that can spend the utxo. A resulting [`HashMap`] of length 0 implies none of the outputs
    /// are owned by us.
    ///
    /// # Errors
    ///
    /// This function will return an error if:
    ///
    /// * One of the public keys to scan can't be parsed into a valid x-only public key.
    /// * An error occurs during elliptic curve computation. This may happen if a sender is being
    ///   malicious.
    pub fn scan_transaction(
        &self,
        ecdh_shared_secret: &TransactionSharedSecret,
        pubkeys_to_check: &[XOnlyPublicKey],
    ) -> Result<HashMap<Option<Label>, HashMap<XOnlyPublicKey, Scalar>>> {
        let secp = secp256k1::Secp256k1::new();

        let mut found: HashMap<Option<Label>, HashMap<XOnlyPublicKey, Scalar>> = HashMap::new();
        let mut n_found: u32 = 0;
        let mut n: u32 = 0;
        while n_found == n {
            let t_n: SecretKey = calculate_t_n(ecdh_shared_secret, n)?;
            let P_n: PublicKey = calculate_P_n(&self.spend_pubkey, t_n.into())?;
            let P_n_xonly = P_n.x_only_public_key().0;
            'outer: for &output_key in pubkeys_to_check {
                // first, check the non-label case
                if output_key == P_n_xonly {
                    n_found += 1;
                    found.entry(None).or_default().insert(P_n_xonly, t_n.into());
                    break 'outer;
                }

                // next, check all labeled cases
                // We subtract P_n from each outputs to check and see if match a public key in our
                // label list
                let even_output = output_key.public_key(Parity::Even);
                let odd_output = output_key.public_key(Parity::Odd);
                let even_diff = even_output.combine(&P_n.negate(&secp))?;
                let odd_diff = odd_output.combine(&P_n.negate(&secp))?;

                for diff in [even_diff, odd_diff] {
                    if let Some(label) = self.labels.get(&diff) {
                        n_found += 1;
                        let t_n_label = t_n.add_tweak(label.as_inner())?;
                        found
                            .entry(Some(label.clone()))
                            .or_default()
                            .insert(output_key, t_n_label.into());
                        break 'outer;
                    }
                }
            }
            n += 1;
        }
        Ok(found)
    }

    /// Get all the output keys for a given transaction shared secret.
    /// This is useful when looking for candidate keys to match against a BIP157/BIP158 block
    /// filter.
    ///
    /// This is not needed for the regular receive flow of scanning transactions.
    ///
    /// # Arguments
    ///
    /// * `ecdh_shared_secret` -  The ECDH shared secret between sender and recipient as a
    ///   `PublicKey`, the result of elliptic-curve multiplication of `(input_hash *
    ///   sum_inputs_pubkeys) * scan_private_key`.
    ///
    /// # Returns
    ///
    /// If successful, the function returns a [`Result`] wrapping a [`HashMap`] that maps an
    /// optional [`Label`] to an output key.
    ///
    /// This output key can be converted to a `ScriptPubKey` using
    /// [`generate_script_pubkey_from_output_key`](crate::utils::receiving::generate_script_pubkey_from_output_key)
    ///
    /// # Errors
    ///
    /// This function will return an error if:
    ///
    /// * An error occurs during elliptic curve computation. This may happen if a sender is being
    ///   malicious.
    pub fn generate_output_keys_from_shared_secret(
        &self,
        ecdh_shared_secret: &TransactionSharedSecret,
    ) -> Result<HashMap<Option<Label>, XOnlyPublicKey>> {
        let t_0: SecretKey = calculate_t_n(ecdh_shared_secret, 0)?;
        let P_0: PublicKey = calculate_P_n(&self.spend_pubkey, t_0.into())?;
        let output_key = P_0.x_only_public_key().0;

        let mut res = HashMap::new();

        res.insert(None, output_key);

        for (mG, label) in &self.labels {
            let B_m = mG.combine(&self.spend_pubkey)?;
            let P_m0 = calculate_P_n(&B_m, t_0.into())?;
            let output_key = P_m0.x_only_public_key().0;

            res.insert(Some(label.clone()), output_key);
        }
        Ok(res)
    }
}

#[cfg(test)]
#[expect(clippy::similar_names)]
mod tests {
    use secp256k1::{All, PublicKey, Secp256k1, SecretKey};

    use super::Label;
    use crate::receiving::Receiver;
    use crate::sending::generate_recipient_pubkeys;
    use crate::utils::OutPoint;
    use crate::utils::receiving::{calculate_ecdh_shared_secret, calculate_tweak_data};
    use crate::utils::sending::calculate_partial_secret;
    use crate::{Network, SilentPaymentCode, SpVersion};

    fn create_keypair(sk_bytes: [u8; 32], secp: &Secp256k1<All>) -> (SecretKey, PublicKey) {
        let sk = SecretKey::from_slice(&sk_bytes).unwrap();
        let pk = PublicKey::from_secret_key(secp, &sk);

        (sk, pk)
    }

    #[test]
    fn string_to_label_success() {
        let s: String =
            "8e4bbee712779f746337cadf39e8b1eab8e8869dd40f2e3a7281113e858ffc0b".to_owned();
        Label::try_from(s).unwrap();
    }

    #[test]
    fn string_to_label_failure() {
        // Invalid characters
        let s: String = "deadbeef?:{+!&".to_owned();
        Label::try_from(s).unwrap_err();
        // Invalid length
        let s: String = "deadbee".to_owned();
        Label::try_from(s).unwrap_err();
        // Not 32B
        let s: String = "deadbeef".to_owned();
        Label::try_from(s).unwrap_err();
    }

    #[test]
    fn scan_transaction_with_duplicate_k_values() {
        let secp = Secp256k1::new();

        let (sender_sk, sender_pk) = create_keypair([1u8; 32], &secp);
        let (receiver_scan_sk, receiver_scan_pk) = create_keypair([2u8; 32], &secp);
        let (_, receiver_spend_pk) = create_keypair([3u8; 32], &secp);

        let outpoint = OutPoint::from_txid_bytes_and_vout([14u8; 32], 0);

        // create receiver struct and add a label
        let change_label = Label::new(receiver_scan_sk, 0);
        let label = Label::new(receiver_scan_sk, 1);
        let mut receiver = Receiver::new(
            SpVersion::ZERO,
            receiver_scan_pk,
            receiver_spend_pk,
            change_label,
            Network::Mainnet,
        )
        .unwrap();
        receiver.add_label(label.clone()).unwrap();

        // 2 addresses for the receiver: un-labeled and labeled
        let unlabeled_addr = receiver.receiving_code();
        let labeled_addr: SilentPaymentCode = receiver.receiving_code_for_label(&label).unwrap();

        // Sender produces two k = 0 outputs that we will end up using in the same transaction.
        // note: as the `generate_recipient_pubkeys` doc suggests, this function should only be
        // called once per transaction, with both addresses supplied in the recipients vec.
        // In this case, we're ignoring this directive.
        let partial_secret = calculate_partial_secret(&[(sender_sk, false)], &[outpoint]).unwrap();
        let output_k0_nolabel = generate_recipient_pubkeys([unlabeled_addr], partial_secret)
            .unwrap()[&unlabeled_addr][0];
        let output_k0_label =
            generate_recipient_pubkeys([labeled_addr], partial_secret).unwrap()[&labeled_addr][0];

        let tweak_data = calculate_tweak_data(&[&sender_pk], &[outpoint]).unwrap();
        let shared_secret = calculate_ecdh_shared_secret(&tweak_data, &receiver_scan_sk);

        // Put the no-label k = 0 output before the labeled k = 0 output and scan the transaction
        let scan_result_1 = receiver
            .scan_transaction(&shared_secret, &[output_k0_nolabel, output_k0_label])
            .unwrap();

        // We're scanning the transaction based on the ordering of the output pubkey list.
        // Since the labelled output is before the no-label output, it takes presedence.
        assert!(scan_result_1.contains_key(&None));
        assert!(!scan_result_1.contains_key(&Some(label.clone())));
        assert!(scan_result_1[&None].contains_key(&output_k0_nolabel));

        // Next, we put the labeled k = 0 output before the unlabeled k = 0 output
        let scan_result_2 = receiver
            .scan_transaction(&shared_secret, &[output_k0_label, output_k0_nolabel])
            .unwrap();

        // This time, we should find the labeled output, and not find the unlabeled one
        assert!(!scan_result_2.contains_key(&None));
        assert!(scan_result_2.contains_key(&Some(label.clone())));
        assert!(scan_result_2[&Some(label.clone())].contains_key(&output_k0_label));
    }
}
