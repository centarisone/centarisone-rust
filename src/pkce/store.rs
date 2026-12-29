//! Where a `TokenSet` lives between runs. Changing this guidance needs the owner (`AGENTS.md`).

use super::flow::TokenSet;

/// Get/set/clear a single cached `TokenSet`.
///
/// **A production implementation should use the OS keychain or credential store** —
/// Keychain Services on macOS, Credential Manager/DPAPI on Windows, the Secret Service/libsecret
/// on Linux — for example via the `keyring` crate. Only an in-memory implementation ships here:
/// it is safe (nothing hits disk) but doesn't survive a restart, so a real desktop app needs a
/// persistent `TokenStore` of its own.
///
/// Never write a plaintext-file implementation as a default. If one is ever added, it must be
/// named and documented clearly as insecure/for-tests-only, and a caller must opt into it by
/// name — it must never be what `TokenStore::default()` or similar gives you.
///
/// Each call can fail, for example because the keychain is locked. A `get` that fails is not the
/// same as `Ok(None)`: the person may still be signed in.
pub trait TokenStore {
    fn get(&self) -> Result<Option<TokenSet>, StoreError>;
    fn set(&self, tokens: TokenSet) -> Result<(), StoreError>;
    fn clear(&self) -> Result<(), StoreError>;
}

/// Whatever the credential store reports. It must not hold a token.
pub type StoreError = Box<dyn std::error::Error + Send + Sync>;

/// Safe (nothing touches disk), but gone on restart. Fine for tests and short-lived processes;
/// a real desktop app wants a keychain-backed `TokenStore` for anything that should survive a
/// restart.
#[derive(Default)]
pub struct InMemoryTokenStore {
    tokens: std::sync::Mutex<Option<TokenSet>>,
}

impl TokenStore for InMemoryTokenStore {
    fn get(&self) -> Result<Option<TokenSet>, StoreError> {
        Ok(self.tokens.lock().map_err(|e| e.to_string())?.clone())
    }

    fn set(&self, tokens: TokenSet) -> Result<(), StoreError> {
        *self.tokens.lock().map_err(|e| e.to_string())? = Some(tokens);
        Ok(())
    }

    fn clear(&self) -> Result<(), StoreError> {
        *self.tokens.lock().map_err(|e| e.to_string())? = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> TokenSet {
        TokenSet {
            access_token: "at".into(),
            refresh_token: None,
            id_token: "idt".into(),
            expires_in: Some(900),
        }
    }

    #[test]
    fn round_trips_through_get_set_clear() {
        let store = InMemoryTokenStore::default();
        assert_eq!(store.get().unwrap(), None);

        store.set(sample()).unwrap();
        assert_eq!(store.get().unwrap(), Some(sample()));

        store.clear().unwrap();
        assert_eq!(store.get().unwrap(), None);
    }
}
