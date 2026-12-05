//! Native QR code encoder and crisp integer-grid canvas widget for Signal device linking.

use aizome_kit::prelude::*;
use qrcode::{Color as QrColor, QrCode};

/// Encoded QR matrix ready for crisp integer-pixel painting on an `aizome-kit` canvas.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct QrMatrix {
    pub width: usize,
    pub modules: Vec<bool>,
}

impl QrMatrix {
    pub fn encode(data: &str) -> Option<Self> {
        let code = QrCode::new(data.as_bytes()).ok()?;
        let width = code.width();
        let modules = code.into_colors().into_iter().map(|c| c == QrColor::Dark).collect();
        Some(Self { width, modules })
    }
}

/// Renders a high-contrast QR code (dark modules on clean white quiet zone)
/// on an `aizome-kit` `canvas`, crisp at any scale factor.
pub fn qr_view<Msg: Send + 'static>(uri: &str, size_pt: f64) -> Element<Msg> {
    let matrix = QrMatrix::encode(uri);
    canvas(matrix, move |cv, bounds, state, _theme| {
        // High-contrast white quiet zone for reliable mobile camera scanning in both Night & Day themes.
        cv.fill_rect(bounds, Color::rgb(0.98, 0.98, 0.99));
        let Some(qr) = state else {
            return;
        };
        let quiet = 4usize;
        let total = qr.width + quiet * 2;
        if total == 0 {
            return;
        }
        let side = bounds.width().min(bounds.height());
        let cell = (side / total as f64).floor().max(1.0);
        let draw_side = cell * total as f64;
        let ox = bounds.x0 + ((bounds.width() - draw_side) * 0.5).floor();
        let oy = bounds.y0 + ((bounds.height() - draw_side) * 0.5).floor();
        let ink = Color::rgb(0.06, 0.07, 0.10);

        for y in 0..qr.width {
            for x in 0..qr.width {
                if qr.modules[y * qr.width + x] {
                    let rx = ox + (x + quiet) as f64 * cell;
                    let ry = oy + (y + quiet) as f64 * cell;
                    cv.fill_rect(Rect::new(rx, ry, rx + cell, ry + cell), ink);
                }
            }
        }
    })
    .width(size_pt)
    .height(size_pt)
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_signal_link_uri() {
        let qr = QrMatrix::encode("sgnl://linkdevice?uuid=1234&pub_key=abc").expect("qr");
        assert!(qr.width >= 21);
        assert_eq!(qr.modules.len(), qr.width * qr.width);
    }
}
