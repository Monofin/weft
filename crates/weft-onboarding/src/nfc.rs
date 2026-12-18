//! The onboarding payload in an NFC tag (5.1.8).

use crate::Error;

/// The NDEF message of Table 66: one short URI record (TNF 0x01, SR, MB,
/// ME set) of type "U", with no URI abbreviation, holding the QR code
/// string.
pub fn ndef_message(qr_string: &str) -> Result<Vec<u8>, Error> {
    let payload_len = u8::try_from(qr_string.len() + 1).map_err(|_| Error::TooLong)?;
    let mut out = vec![0xD1, 0x01, payload_len, b'U', 0x00];
    out.extend_from_slice(qr_string.as_bytes());
    Ok(out)
}

/// The QR code string in an NDEF message built as Table 66 describes.
pub fn parse_ndef_message(msg: &[u8]) -> Result<&str, Error> {
    match msg {
        [0xD1, 0x01, len, b'U', 0x00, uri @ ..] if usize::from(*len) == uri.len() + 1 => {
            core::str::from_utf8(uri).map_err(|_| Error::Prefix)
        }
        _ => Err(Error::Length),
    }
}
