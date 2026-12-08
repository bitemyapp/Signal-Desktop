//! Native background image decoding and bounded in-memory texture cache.
//!
//! Decodes decrypted Signal avatars and photo attachments off the UI thread
//! using Rust's `image` crate (PNG, JPEG, WebP, GIF) into `sidestep_ui::Image`
//! premultiplied RGBA buffers, capping memory via bounded LRU eviction.

use std::collections::{HashMap, VecDeque};
use std::path::Path;

use aizome_kit::Image;
use image::imageops::FilterType;

/// Bounded in-memory image cache preventing unbounded RAM growth across large chats.
pub struct MediaCache {
    capacity: usize,
    images: HashMap<String, Image>,
    order: VecDeque<String>,
    in_flight: HashMap<String, ()>,
    failed: HashMap<String, ()>,
}

impl MediaCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(16),
            images: HashMap::new(),
            order: VecDeque::new(),
            in_flight: HashMap::new(),
            failed: HashMap::new(),
        }
    }

    pub fn get(&self, key: &str) -> Option<&Image> {
        self.images.get(key)
    }

    pub fn is_pending_or_known(&self, key: &str) -> bool {
        self.images.contains_key(key) || self.in_flight.contains_key(key) || self.failed.contains_key(key)
    }

    pub fn is_in_flight(&self, key: &str) -> bool {
        self.in_flight.contains_key(key)
    }

    pub fn is_failed(&self, key: &str) -> bool {
        self.failed.contains_key(key)
    }

    pub fn clear_failed(&mut self, key: &str) {
        self.failed.remove(key);
    }

    pub fn mark_in_flight(&mut self, key: String) {
        self.in_flight.insert(key, ());
    }

    pub fn mark_failed(&mut self, key: &str) {
        self.in_flight.remove(key);
        self.failed.insert(key.to_owned(), ());
    }

    pub fn insert(&mut self, key: String, img: Image) {
        self.in_flight.remove(&key);
        self.failed.remove(&key);
        if !self.images.contains_key(&key) {
            while self.order.len() >= self.capacity {
                if let Some(oldest) = self.order.pop_front() {
                    self.images.remove(&oldest);
                }
            }
            self.order.push_back(key.clone());
        }
        self.images.insert(key, img);
    }

    pub fn remove(&mut self, key: &str) {
        self.images.remove(key);
        self.in_flight.remove(key);
        self.failed.remove(key);
        self.order.retain(|k| k != key);
    }

    pub fn remove_prefix(&mut self, prefix: &str) {
        self.images.retain(|k, _| !k.starts_with(prefix));
        self.in_flight.retain(|k, _| !k.starts_with(prefix));
        self.failed.retain(|k, _| !k.starts_with(prefix));
        self.order.retain(|k| !k.starts_with(prefix));
    }

    pub fn clear(&mut self) {
        self.images.clear();
        self.order.clear();
        self.in_flight.clear();
        self.failed.clear();
    }
}

/// Decodes an image file from disk into a `sidestep_ui::Image`, optionally
/// downscaling so neither dimension exceeds `max_dim` pixels (keeping inline
/// chat thumbnails crisp and memory-light).
pub fn decode_image_file(path: &Path, max_dim: u32) -> Result<Image, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read image {}: {e}", path.display()))?;
    decode_image_bytes(&bytes, max_dim)
}

/// Decodes encoded PNG/JPEG/WebP/GIF bytes into a `sidestep_ui::Image`.
pub fn decode_image_bytes(bytes: &[u8], max_dim: u32) -> Result<Image, String> {
    let dyn_img = image::load_from_memory(bytes).map_err(|e| format!("decode image: {e}"))?;
    let resized = if max_dim > 0 && (dyn_img.width() > max_dim || dyn_img.height() > max_dim) {
        dyn_img.resize(max_dim, max_dim, FilterType::Triangle)
    } else {
        dyn_img
    };
    let rgba = resized.to_rgba8();
    let (w, h) = rgba.dimensions();
    Image::from_rgba(w, h, rgba.as_raw()).ok_or_else(|| "invalid image dimensions".to_owned())
}

/// Generates a clean synthetic demo image (used in `--demo` mode so inline media
/// cards and the lightbox viewer can be exercised without touching personal files).
pub fn generate_demo_photo(width: u32, height: u32, seed: u8) -> Image {
    let mut pixels = Vec::with_capacity((width * height * 4) as usize);
    for y in 0..height {
        let ty = y as f32 / height.max(1) as f32;
        for x in 0..width {
            let tx = x as f32 / width.max(1) as f32;
            let wave = ((tx * 6.0 + seed as f32).sin() * 0.5 + 0.5) * 0.25;
            let ridge = if ty > 0.56 + 0.08 * (tx * 4.5 + seed as f32).sin() { 0.35 } else { 1.0 };
            let r = ((0.14 + 0.35 * (1.0 - ty) + wave * 0.4) * ridge * 255.0).clamp(0.0, 255.0) as u8;
            let g = ((0.22 + 0.42 * (1.0 - ty) + wave * 0.2) * ridge * 255.0).clamp(0.0, 255.0) as u8;
            let b = ((0.38 + 0.48 * (1.0 - ty) + tx * 0.15) * ridge * 255.0).clamp(0.0, 255.0) as u8;
            pixels.extend_from_slice(&[r, g, b, 255]);
        }
    }
    Image::from_rgba(width, height, &pixels).expect("valid demo photo")
}
