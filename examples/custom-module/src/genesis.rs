use crate::{CustomDB, CustomError, CustomLedger};
use commonware_codec::DecodeExt;
use commonware_formatting::from_hex;
use nunchi_common::Address;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// JSON-facing custom module genesis state.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CustomGenesis {
    #[serde(default)]
    pub accounts: Vec<CustomAccountGenesis>,
}

/// Initial custom value for one account.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CustomAccountGenesis {
    /// Hex-encoded [`Address`].
    pub account: String,
    pub value: u64,
}

impl<D: CustomDB> CustomLedger<D> {
    /// Seed custom state from genesis atomically after validating all entries.
    pub async fn apply_genesis(&mut self, genesis: &CustomGenesis) -> Result<(), CustomError> {
        let mut entries = Vec::with_capacity(genesis.accounts.len());
        let mut seen = BTreeSet::new();
        for account in &genesis.accounts {
            let id = decode_hex::<Address>(&account.account, "account")?;
            if !seen.insert(id.clone()) {
                return Err(CustomError::InvalidGenesis(format!(
                    "duplicate genesis account {}",
                    account.account
                )));
            }
            entries.push((id, account.value));
        }
        for (id, value) in entries {
            self.db.set_value(&id, value);
        }
        Ok(())
    }
}

fn decode_hex<T>(value: &str, what: &'static str) -> Result<T, CustomError>
where
    T: DecodeExt<()>,
{
    let bytes =
        from_hex(value).ok_or_else(|| CustomError::InvalidGenesis(format!("invalid {what}")))?;
    T::decode(bytes).map_err(|err| CustomError::InvalidGenesis(format!("invalid {what}: {err}")))
}
