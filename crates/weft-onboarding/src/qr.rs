//! The QR code symbol (5.1.3.2).

use qrcode::bits::Bits;
use qrcode::{EcLevel, QrCode, Version};

use crate::Error;

/// A rendered QR code: a square of modules, `true` for dark.
pub struct Symbol {
    /// Modules per side.
    pub width: usize,
    /// Row-major modules.
    pub modules: Vec<bool>,
    /// The QR version used (1 to 40).
    pub version: i16,
}

impl Symbol {
    /// Whether the module at column `x`, row `y` is dark.
    pub fn dark(&self, x: usize, y: usize) -> bool {
        self.modules[y * self.width + x]
    }
}

/// Renders a QR code string as a QR code of the smallest version that
/// holds it in alphanumeric mode at error correction level M (5.1.3.2).
pub fn render(qr_string: &str) -> Result<Symbol, Error> {
    let data = qr_string.as_bytes();
    for v in 1..=40 {
        let mut bits = Bits::new(Version::Normal(v));
        if bits.push_alphanumeric_data(data).is_err() || bits.push_terminator(EcLevel::M).is_err() {
            continue;
        }
        let code = QrCode::with_bits(bits, EcLevel::M).map_err(|_| Error::TooLong)?;
        let width = code.width();
        let modules = code
            .to_colors()
            .into_iter()
            .map(|c| c == qrcode::Color::Dark)
            .collect();
        return Ok(Symbol {
            width,
            modules,
            version: v,
        });
    }
    Err(Error::TooLong)
}
