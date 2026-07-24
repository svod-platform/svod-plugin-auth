//! Помощники TOTP (двухфакторная аутентификация) поверх `totp-rs`.
//! Секрет хранится base32; на вход — код из приложения-аутентификатора.
use totp_rs::{Algorithm, Secret, TOTP};

const ISSUER: &str = "Реестр ИИ НИУ ВШЭ";
const DIGITS: usize = 6;
const SKEW: u8 = 1; // допускаем ±1 шаг (рассинхрон часов)
const STEP: u64 = 30;

/// Сгенерировать новый секрет (base32-строка для хранения).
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

/// QR (base64 PNG data-URL) + otpauth-URL для добавления в приложение.
pub fn qr_and_url(secret_b32: &str, account: &str) -> Result<(String, String), String> {
    let totp = build(secret_b32, account)?;
    let url = totp.get_url();
    let qr = totp.get_qr_base64().map_err(|e| format!("qr: {e}"))?;
    Ok((format!("data:image/png;base64,{qr}"), url))
}

/// Проверить код против секрета (с учётом окна SKEW).
pub fn verify(secret_b32: &str, code: &str) -> bool {
    match build(secret_b32, "user") {
        Ok(totp) => totp.check_current(code.trim()).unwrap_or(false),
        Err(_) => false,
    }
}
