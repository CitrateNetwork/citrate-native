//! The wallet signing entry points take a typed authorization argument.
//!
//! A send is authorized one of two ways, and the type says which:
//! `SignAuth::Confirmed` carries what the user entered on the confirm screen
//! (checked against the keystore before anything is signed), and
//! `SignAuth::Session` is the unlocked session with no secret at all. There
//! is no string parameter where "empty" silently means the second.

use citrate_desktop_app::error::AppError;
use citrate_desktop_app::event_bus::EventBus;
use citrate_desktop_app::services::wallet_service::{
    Account, CreateAccountResult, SignAuth, WalletBackend, WalletService,
};
use std::sync::{Arc, Mutex};

/// A fresh secret for this run, from the OS random source. The tests hold
/// no fixed credential: the same generated value is used to create the
/// wallet and to confirm, and a second generated value is the wrong entry.
fn fresh_secret() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// What reached the backend, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seen {
    Verify(String),
    SendConfirmed,
    SendSession,
    SendDataConfirmed,
    SendDataSession,
}

struct RecordingBackend {
    /// The entry the keystore check accepts.
    right: String,
    seen: Mutex<Vec<Seen>>,
}

impl RecordingBackend {
    fn log(&self, s: Seen) {
        self.seen.lock().expect("log").push(s);
    }
    fn taken(&self) -> Vec<Seen> {
        std::mem::take(&mut *self.seen.lock().expect("log"))
    }
}

#[async_trait::async_trait]
impl WalletBackend for RecordingBackend {
    async fn load_accounts(&self) -> Result<Vec<Account>, AppError> {
        Ok(Vec::new())
    }
    async fn create_wallet(&self, _p: &str, _l: &str) -> Result<CreateAccountResult, AppError> {
        Ok(CreateAccountResult {
            address: "0x00000000000000000000000000000000000000a1".to_string(),
            mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".to_string(),
            public_key: "00".repeat(32),
        })
    }
    async fn unlock(&self, _address: &str, _entered: &str) -> Result<bool, AppError> {
        Ok(true)
    }
    async fn verify_password(&self, entered: &str) -> Result<(), AppError> {
        self.log(Seen::Verify(entered.to_string()));
        if entered == self.right {
            Ok(())
        } else {
            Err(AppError::Wallet("Incorrect password".to_string()))
        }
    }
    async fn lock(&self) -> Result<(), AppError> {
        Ok(())
    }
    async fn send_transaction(
        &self,
        _from: &str,
        _to: &str,
        _value_wei: &str,
        auth: &SignAuth,
    ) -> Result<String, AppError> {
        self.log(match auth {
            SignAuth::Confirmed(_) => Seen::SendConfirmed,
            SignAuth::Session => Seen::SendSession,
        });
        Ok(format!("0x{}", "11".repeat(32)))
    }
    async fn send_transaction_with_data(
        &self,
        _from: &str,
        _to: &str,
        _value_wei: &str,
        _data: Vec<u8>,
        auth: &SignAuth,
    ) -> Result<String, AppError> {
        self.log(match auth {
            SignAuth::Confirmed(_) => Seen::SendDataConfirmed,
            SignAuth::Session => Seen::SendDataSession,
        });
        Ok(format!("0x{}", "22".repeat(32)))
    }
}

/// An unlocked wallet, its backend, the account address, and the secret
/// generated for this run.
async fn unlocked() -> (WalletService, Arc<RecordingBackend>, String, String) {
    let right = fresh_secret();
    let backend = Arc::new(RecordingBackend {
        right: right.clone(),
        seen: Mutex::new(Vec::new()),
    });
    let svc = WalletService::with_backend(Arc::new(EventBus::new()), backend.clone());
    let created = svc.create_wallet(&right).await.expect("create");
    backend.taken();
    (svc, backend, created.address, right)
}

#[test]
fn an_empty_entry_is_not_a_confirmation() {
    match SignAuth::confirmed("") {
        Err(AppError::Wallet(why)) => assert_eq!(why, "Password required"),
        other => panic!("an empty entry must be refused, got {other:?}"),
    }
    assert!(matches!(
        SignAuth::confirmed(&fresh_secret()),
        Ok(SignAuth::Confirmed(_))
    ));
}

#[test]
fn the_entered_secret_is_never_printed() {
    let right = fresh_secret();
    let auth = SignAuth::confirmed(&right).expect("non-empty");
    let shown = format!("{auth:?}");
    assert!(!shown.contains(&right), "{shown}");
    assert!(shown.contains("Confirmed"), "{shown}");
    assert_eq!(format!("{:?}", SignAuth::Session), "Session");
}

/// A confirmed send checks the entered secret against the keystore first,
/// then signs.
#[tokio::test]
async fn a_confirmed_send_is_verified_then_signed() {
    let (svc, backend, from, right) = unlocked().await;
    let auth = SignAuth::confirmed(&right).expect("non-empty");
    svc.send_transaction(&from, "0xto", "1000", &auth)
        .await
        .expect("send");
    assert_eq!(
        backend.taken(),
        vec![Seen::Verify(right.clone()), Seen::SendConfirmed]
    );
    svc.send_transaction_with_data(&from, "0xto", "0", vec![1, 2, 3, 4], &auth)
        .await
        .expect("send with data");
    assert_eq!(
        backend.taken(),
        vec![Seen::Verify(right.clone()), Seen::SendDataConfirmed]
    );
}

/// A wrong entry fails closed: nothing is signed.
#[tokio::test]
async fn a_wrong_entry_signs_nothing() {
    let (svc, backend, from, right) = unlocked().await;
    let wrong = fresh_secret();
    assert_ne!(wrong, right);
    let auth = SignAuth::confirmed(&wrong).expect("non-empty");
    let err = svc
        .send_transaction(&from, "0xto", "1000", &auth)
        .await
        .expect_err("wrong entry");
    assert!(err.to_string().contains("Incorrect password"), "{err}");
    let err = svc
        .send_transaction_with_data(&from, "0xto", "0", vec![0; 4], &auth)
        .await
        .expect_err("wrong entry");
    assert!(err.to_string().contains("Incorrect password"), "{err}");
    assert_eq!(
        backend.taken(),
        vec![Seen::Verify(wrong.clone()), Seen::Verify(wrong.clone())]
    );
}

/// A session send carries no secret: the keystore check is not called with
/// an empty string, and the backend is told it is a session send.
#[tokio::test]
async fn a_session_send_carries_no_secret() {
    let (svc, backend, from, _right) = unlocked().await;
    svc.send_transaction(&from, "0xto", "1000", &SignAuth::Session)
        .await
        .expect("session send");
    svc.send_transaction_with_data(&from, "0xto", "0", vec![0; 4], &SignAuth::Session)
        .await
        .expect("session send with data");
    assert_eq!(
        backend.taken(),
        vec![Seen::SendSession, Seen::SendDataSession]
    );
}

/// Either kind of send needs an active session; a locked wallet signs
/// nothing.
#[tokio::test]
async fn a_locked_wallet_refuses_both_kinds() {
    use citrate_desktop_app::services::wallet_service::RE_AUTH_THRESHOLD_WEI;
    let (svc, backend, from, right) = unlocked().await;
    let big = RE_AUTH_THRESHOLD_WEI.to_string();
    // The wallet was just created, so the confirmation window is fresh.
    svc.send_transaction(&from, "0xto", &big, &SignAuth::Session)
        .await
        .expect("fresh window");
    assert_eq!(backend.taken(), vec![Seen::SendSession]);
    // A locked wallet refuses both kinds.
    svc.lock().await.expect("lock");
    assert!(matches!(
        svc.send_transaction(&from, "0xto", "1", &SignAuth::Session)
            .await,
        Err(AppError::SessionExpired)
    ));
    let auth = SignAuth::confirmed(&right).expect("non-empty");
    assert!(matches!(
        svc.send_transaction(&from, "0xto", "1", &auth).await,
        Err(AppError::SessionExpired)
    ));
    assert!(backend.taken().is_empty());
}
