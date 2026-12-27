//! TOTP (two-factor authentication) helpers built on `totp-rs`. The secret is stored as base32; the
//! input is a code from an authenticator app.
use totp_rs::{Algorithm, Secret, TOTP};

const ISSUER: &str = "SVOD";
const DIGITS: usize = 6;
const SKEW: u8 = 1; // Allow ±1 step to account for clock drift.
const STEP: u64 = 30;

/// Generate a new secret (a base32 string to store).
pub fn generate_secret_b32() -> String {
    Secret::generate_secret().to_encoded().to_string()
}

fn build(secret_b32: &str, account: &str) -> Result<TOTP, String> {
    let bytes = Secret::Encoded(secret_b32.to_string())
        .to_bytes()
        .map_err(|e| format!("secret decode: {e:?}"))?;
    TOTP::new(
        Algorithm::SHA1,
        DIGITS,
        SKEW,
        STEP,
        bytes,
        Some(ISSUER.to_string()),
        account.to_string(),
    )
    .map_err(|e| format!("totp build: {e}"))
}

/// QR code (base64 PNG data URL) and otpauth URL for adding to an app.
pub fn qr_and_url(secret_b32: &str, account: &str) -> Result<(String, String), String> {
    let totp = build(secret_b32, account)?;
    let url = totp.get_url();
    let qr = totp.get_qr_base64().map_err(|e| format!("qr: {e}"))?;
    Ok((format!("data:image/png;base64,{qr}"), url))
}

/// Verify the code against the secret, accounting for the SKEW window.
pub fn verify(secret_b32: &str, code: &str) -> bool {
    match build(secret_b32, "user") {
        Ok(totp) => totp.check_current(code.trim()).unwrap_or(false),
        Err(_) => false,
    }
}
