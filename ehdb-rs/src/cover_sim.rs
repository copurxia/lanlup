use image::RgbImage;
use std::f32::consts::PI;
use std::time::Instant;
use zenavif::{DecoderConfig as AvifDecoderConfig, PixelBuffer, Unstoppable};
use zenpixels::PixelFormat;

const GRID_SIZE: usize = 32;
const GRID_LEN: usize = GRID_SIZE * GRID_SIZE;
const DCT_LOW: usize = 8;
const CELL_ROWS: usize = 8;
const CELL_COLS: usize = 8;
const CELL_COUNT: usize = CELL_ROWS * CELL_COLS;
/// Drop the worst 14 of 64 spatial cells (~21.9%) so BOTH a full-width translated title strip
/// AND a corner translation-group logo are cleanly excluded from inlier correlation.
const TRIM_WORST_CELLS: usize = 14;

#[derive(Clone, Debug)]
pub struct RegionFeatures {
    pub y_grid: [f32; GRID_LEN],
    pub gx_grid: [f32; GRID_LEN],
    pub gy_grid: [f32; GRID_LEN],
    pub cb_grid: [f32; GRID_LEN],
    pub cr_grid: [f32; GRID_LEN],
    pub chroma_energy: f32,
    pub phash: u64,
    pub dhash_h: u64,
    pub dhash_v: u64,
}

#[derive(Clone, Debug)]
pub struct CoverVisualProfile {
    pub width: u32,
    pub height: u32,
    pub full: RegionFeatures,
    pub right_half: Option<RegionFeatures>,
    pub left_half: Option<RegionFeatures>,
}

#[derive(Clone, Copy, Debug)]
pub struct SimilarityBreakdown {
    pub score_pct: f32,
    pub grad_pct: f32,
    pub zncc_y_pct: f32,
    pub chroma_pct: f32,
    pub hash_pct: f32,
    pub used_chroma: bool,
    pub matched_mode: &'static str,
}

fn looks_like_avif(bytes: &[u8]) -> bool {
    if bytes.len() < 12 || &bytes[4..8] != b"ftyp" {
        return false;
    }
    let header_end = bytes.len().min(64);
    let header = &bytes[8..header_end];
    header
        .windows(4)
        .any(|w| w == b"avif" || w == b"avis" || w == b"mif1" || w == b"miaf")
}

fn pixel_buffer_to_rgb8(buf: &PixelBuffer) -> Result<RgbImage, String> {
    let w = buf.width();
    let h = buf.height();
    if w < 8 || h < 8 {
        return Err(format!("AVIF image too small: {w}x{h}"));
    }
    let fmt = buf.descriptor().pixel_format();
    let raw = buf.copy_to_contiguous_bytes();
    let px_count = (w as usize) * (h as usize);
    let mut rgb = Vec::with_capacity(px_count * 3);

    match fmt {
        PixelFormat::Rgb8 => {
            if raw.len() < px_count * 3 {
                return Err("AVIF Rgb8 buffer truncated".to_string());
            }
            rgb.extend_from_slice(&raw[..px_count * 3]);
        }
        PixelFormat::Rgba8 | PixelFormat::Rgbx8 => {
            for px in raw.chunks_exact(4).take(px_count) {
                rgb.extend_from_slice(&[px[0], px[1], px[2]]);
            }
        }
        PixelFormat::Bgra8 | PixelFormat::Bgrx8 => {
            for px in raw.chunks_exact(4).take(px_count) {
                rgb.extend_from_slice(&[px[2], px[1], px[0]]);
            }
        }
        PixelFormat::Gray8 => {
            for &g in raw.iter().take(px_count) {
                rgb.extend_from_slice(&[g, g, g]);
            }
        }
        PixelFormat::GrayA8 => {
            for px in raw.chunks_exact(2).take(px_count) {
                rgb.extend_from_slice(&[px[0], px[0], px[0]]);
            }
        }
        PixelFormat::Rgb16 => {
            for px in raw.chunks_exact(6).take(px_count) {
                let r = (u16::from_ne_bytes([px[0], px[1]]) >> 8) as u8;
                let g = (u16::from_ne_bytes([px[2], px[3]]) >> 8) as u8;
                let b = (u16::from_ne_bytes([px[4], px[5]]) >> 8) as u8;
                rgb.extend_from_slice(&[r, g, b]);
            }
        }
        PixelFormat::Rgba16 => {
            for px in raw.chunks_exact(8).take(px_count) {
                let r = (u16::from_ne_bytes([px[0], px[1]]) >> 8) as u8;
                let g = (u16::from_ne_bytes([px[2], px[3]]) >> 8) as u8;
                let b = (u16::from_ne_bytes([px[4], px[5]]) >> 8) as u8;
                rgb.extend_from_slice(&[r, g, b]);
            }
        }
        PixelFormat::Gray16 => {
            for px in raw.chunks_exact(2).take(px_count) {
                let g = (u16::from_ne_bytes([px[0], px[1]]) >> 8) as u8;
                rgb.extend_from_slice(&[g, g, g]);
            }
        }
        PixelFormat::GrayA16 => {
            for px in raw.chunks_exact(4).take(px_count) {
                let g = (u16::from_ne_bytes([px[0], px[1]]) >> 8) as u8;
                rgb.extend_from_slice(&[g, g, g]);
            }
        }
        other => {
            return Err(format!("unsupported AVIF pixel format: {other:?}"));
        }
    }

    RgbImage::from_raw(w, h, rgb)
        .ok_or_else(|| format!("failed to build RgbImage {w}x{h} from AVIF buffer"))
}

fn decode_avif_to_rgb8(bytes: &[u8]) -> Result<RgbImage, String> {
    let config = AvifDecoderConfig::new()
        .threads(1)
        .frame_size_limit(8192 * 8192);
    let buf = zenavif::decode_with(bytes, &config, &Unstoppable)
        .map_err(|e| format!("failed to decode AVIF: {e}"))?;
    pixel_buffer_to_rgb8(&buf)
}

#[derive(Clone, Debug)]
pub struct DecodedCoverTimed {
    pub profile: CoverVisualProfile,
    pub decode_ms: u64,
    pub feature_ms: u64,
}

pub fn decode_cover_profile_timed(bytes: &[u8]) -> Result<DecodedCoverTimed, String> {
    if bytes.is_empty() {
        return Err("empty image bytes".to_string());
    }
    let t_decode = Instant::now();
    let rgb = if looks_like_avif(bytes) {
        decode_avif_to_rgb8(bytes)?
    } else {
        match image::load_from_memory(bytes) {
            Ok(img) => img.to_rgb8(),
            Err(img_err) => decode_avif_to_rgb8(bytes)
                .map_err(|avif_err| format!("failed to decode image: {img_err}; avif: {avif_err}"))?,
        }
    };
    let decode_ms = t_decode.elapsed().as_millis() as u64;
    if rgb.width() < 8 || rgb.height() < 8 {
        return Err(format!("image too small: {}x{}", rgb.width(), rgb.height()));
    }
    let t_feat = Instant::now();
    let profile = extract_cover_profile(&rgb);
    let feature_ms = t_feat.elapsed().as_millis() as u64;
    Ok(DecodedCoverTimed {
        profile,
        decode_ms,
        feature_ms,
    })
}

#[cfg(test)]
pub fn decode_cover_profile(bytes: &[u8]) -> Result<CoverVisualProfile, String> {
    decode_cover_profile_timed(bytes).map(|d| d.profile)
}

pub fn extract_cover_profile(rgb: &RgbImage) -> CoverVisualProfile {
    let width = rgb.width();
    let height = rgb.height();
    let full = extract_region_features(rgb, 0, 0, width, height);

    let aspect = if height > 0 {
        (width as f32) / (height as f32)
    } else {
        1.0
    };
    let (right_half, left_half) = if aspect >= 1.35 && width >= 16 {
        let half = width / 2;
        (
            Some(extract_region_features(rgb, half, 0, width - half, height)),
            Some(extract_region_features(rgb, 0, 0, half, height)),
        )
    } else {
        (None, None)
    };

    CoverVisualProfile {
        width,
        height,
        full,
        right_half,
        left_half,
    }
}

pub fn compare_cover_profiles(
    local: &CoverVisualProfile,
    remote: &CoverVisualProfile,
) -> SimilarityBreakdown {
    let mut best = compare_regions(&local.full, &remote.full, "full");

    let local_aspect = if local.height > 0 {
        (local.width as f32) / (local.height as f32)
    } else {
        1.0
    };
    let remote_aspect = if remote.height > 0 {
        (remote.width as f32) / (remote.height as f32)
    } else {
        1.0
    };

    // Handle double-page spread cover vs single-page front cover.
    if local_aspect / remote_aspect.max(0.01) >= 1.55 {
        if let Some(ref right) = local.right_half {
            let cand = compare_regions(right, &remote.full, "local_right_half");
            if cand.score_pct > best.score_pct {
                best = cand;
            }
        }
        if let Some(ref left) = local.left_half {
            let cand = compare_regions(left, &remote.full, "local_left_half");
            if cand.score_pct > best.score_pct {
                best = cand;
            }
        }
    } else if remote_aspect / local_aspect.max(0.01) >= 1.55 {
        if let Some(ref right) = remote.right_half {
            let cand = compare_regions(&local.full, right, "remote_right_half");
            if cand.score_pct > best.score_pct {
                best = cand;
            }
        }
        if let Some(ref left) = remote.left_half {
            let cand = compare_regions(&local.full, left, "remote_left_half");
            if cand.score_pct > best.score_pct {
                best = cand;
            }
        }
    }

    best
}

fn extract_region_features(
    rgb: &RgbImage,
    x0: u32,
    y0: u32,
    rw: u32,
    rh: u32,
) -> RegionFeatures {
    let grid_rgb = box_downsample_rgb(rgb, x0, y0, rw, rh, GRID_SIZE, GRID_SIZE);
    let mut y_grid = [0.0f32; GRID_LEN];
    let mut cb_grid = [0.0f32; GRID_LEN];
    let mut cr_grid = [0.0f32; GRID_LEN];
    let mut chroma_sq_sum = 0.0f32;

    for i in 0..GRID_LEN {
        let [r, g, b] = grid_rgb[i];
        let y = 0.299 * r + 0.587 * g + 0.114 * b;
        let cb = -0.168736 * r - 0.331264 * g + 0.5 * b;
        let cr = 0.5 * r - 0.418688 * g - 0.081312 * b;
        y_grid[i] = y;
        cb_grid[i] = cb;
        cr_grid[i] = cr;
        chroma_sq_sum += cb * cb + cr * cr;
    }
    let chroma_energy = (chroma_sq_sum / (GRID_LEN as f32)).sqrt();

    let mut gx_grid = [0.0f32; GRID_LEN];
    let mut gy_grid = [0.0f32; GRID_LEN];
    for y in 0..GRID_SIZE {
        let row = y * GRID_SIZE;
        let y_prev = y.saturating_sub(1) * GRID_SIZE;
        let y_next = (y + 1).min(GRID_SIZE - 1) * GRID_SIZE;
        for x in 0..GRID_SIZE {
            let x_prev = x.saturating_sub(1);
            let x_next = (x + 1).min(GRID_SIZE - 1);
            gx_grid[row + x] = y_grid[row + x_next] - y_grid[row + x_prev];
            gy_grid[row + x] = y_grid[y_next + x] - y_grid[y_prev + x];
        }
    }

    let phash = compute_dct_phash(&y_grid);

    let gray_h = box_downsample_grid_f32(&y_grid, GRID_SIZE, GRID_SIZE, 9, 8);
    let dhash_h = compute_dhash_h(&gray_h);

    let gray_v = box_downsample_grid_f32(&y_grid, GRID_SIZE, GRID_SIZE, 8, 9);
    let dhash_v = compute_dhash_v(&gray_v);

    RegionFeatures {
        y_grid,
        gx_grid,
        gy_grid,
        cb_grid,
        cr_grid,
        chroma_energy,
        phash,
        dhash_h,
        dhash_v,
    }
}

fn box_downsample_rgb(
    rgb: &RgbImage,
    x0: u32,
    y0: u32,
    rw: u32,
    rh: u32,
    dst_w: usize,
    dst_h: usize,
) -> Vec<[f32; 3]> {
    let mut out = vec![[0.0f32; 3]; dst_w * dst_h];
    if rw == 0 || rh == 0 || dst_w == 0 || dst_h == 0 {
        return out;
    }
    let img_w = rgb.width();
    let img_h = rgb.height();
    let raw = rgb.as_raw();

    for dy in 0..dst_h {
        let sy0 = y0 + ((dy as u64 * rh as u64) / dst_h as u64) as u32;
        let mut sy1 = y0 + (((dy as u64 + 1) * rh as u64) / dst_h as u64) as u32;
        if sy1 <= sy0 {
            sy1 = (sy0 + 1).min(img_h);
        } else {
            sy1 = sy1.min(img_h);
        }

        for dx in 0..dst_w {
            let sx0 = x0 + ((dx as u64 * rw as u64) / dst_w as u64) as u32;
            let mut sx1 = x0 + (((dx as u64 + 1) * rw as u64) / dst_w as u64) as u32;
            if sx1 <= sx0 {
                sx1 = (sx0 + 1).min(img_w);
            } else {
                sx1 = sx1.min(img_w);
            }

            let mut sum_r = 0u64;
            let mut sum_g = 0u64;
            let mut sum_b = 0u64;
            let mut count = 0u64;

            for sy in sy0..sy1 {
                let row_base = (sy as usize * img_w as usize) * 3;
                for sx in sx0..sx1 {
                    let idx = row_base + (sx as usize) * 3;
                    sum_r += raw[idx] as u64;
                    sum_g += raw[idx + 1] as u64;
                    sum_b += raw[idx + 2] as u64;
                    count += 1;
                }
            }

            if count > 0 {
                let inv = 1.0 / (count as f32);
                out[dy * dst_w + dx] = [
                    (sum_r as f32) * inv,
                    (sum_g as f32) * inv,
                    (sum_b as f32) * inv,
                ];
            }
        }
    }
    out
}

fn box_downsample_grid_f32(
    src: &[f32],
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
) -> Vec<f32> {
    let mut out = vec![0.0f32; dst_w * dst_h];
    if src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 {
        return out;
    }
    for dy in 0..dst_h {
        let sy0 = (dy * src_h) / dst_h;
        let sy1 = (((dy + 1) * src_h) / dst_h).max(sy0 + 1).min(src_h);
        for dx in 0..dst_w {
            let sx0 = (dx * src_w) / dst_w;
            let sx1 = (((dx + 1) * src_w) / dst_w).max(sx0 + 1).min(src_w);
            let mut sum = 0.0f32;
            let mut cnt = 0usize;
            for sy in sy0..sy1 {
                let row = sy * src_w;
                for sx in sx0..sx1 {
                    sum += src[row + sx];
                    cnt += 1;
                }
            }
            if cnt > 0 {
                out[dy * dst_w + dx] = sum / (cnt as f32);
            }
        }
    }
    out
}

/// 63-bit low-frequency 2D Type-II DCT perceptual hash (excluding DC (0,0)),
/// stored in the lower 63 bits of a u64.
fn compute_dct_phash(gray: &[f32; GRID_LEN]) -> u64 {
    let mut cos_table = [[0.0f32; GRID_SIZE]; DCT_LOW];
    for u in 0..DCT_LOW {
        let factor = (u as f32) * PI / (GRID_SIZE as f32);
        for x in 0..GRID_SIZE {
            cos_table[u][x] = (factor * (x as f32 + 0.5)).cos();
        }
    }

    let mut temp = [[0.0f32; DCT_LOW]; GRID_SIZE];
    for y in 0..GRID_SIZE {
        let row = &gray[y * GRID_SIZE..(y + 1) * GRID_SIZE];
        for u in 0..DCT_LOW {
            let mut sum = 0.0f32;
            for x in 0..GRID_SIZE {
                sum += row[x] * cos_table[u][x];
            }
            temp[y][u] = sum;
        }
    }

    let mut ac_coeffs = [0.0f32; DCT_LOW * DCT_LOW - 1];
    let mut idx = 0usize;
    for v in 0..DCT_LOW {
        for u in 0..DCT_LOW {
            if u == 0 && v == 0 {
                continue;
            }
            let mut sum = 0.0f32;
            for y in 0..GRID_SIZE {
                sum += temp[y][u] * cos_table[v][y];
            }
            ac_coeffs[idx] = sum;
            idx += 1;
        }
    }

    let mut sorted = ac_coeffs;
    sorted.sort_by(|a, b| a.total_cmp(b));
    let median = sorted[sorted.len() / 2];

    let mut hash = 0u64;
    for (bit, &val) in ac_coeffs.iter().enumerate() {
        if val > median {
            hash |= 1u64 << bit;
        }
    }
    hash
}

fn compute_dhash_h(gray: &[f32]) -> u64 {
    debug_assert_eq!(gray.len(), 9 * 8);
    let mut hash = 0u64;
    let mut bit = 0usize;
    for y in 0..8 {
        let row = y * 9;
        for x in 0..8 {
            if gray[row + x] > gray[row + x + 1] {
                hash |= 1u64 << bit;
            }
            bit += 1;
        }
    }
    hash
}

fn compute_dhash_v(gray: &[f32]) -> u64 {
    debug_assert_eq!(gray.len(), 8 * 9);
    let mut hash = 0u64;
    let mut bit = 0usize;
    for y in 0..8 {
        let row0 = y * 8;
        let row1 = (y + 1) * 8;
        for x in 0..8 {
            if gray[row0 + x] > gray[row1 + x] {
                hash |= 1u64 << bit;
            }
            bit += 1;
        }
    }
    hash
}

fn overlap_bounds(dx: isize, dy: isize) -> (usize, usize, usize, usize, usize, usize) {
    let ax0 = dx.max(0) as usize;
    let bx0 = (-dx).max(0) as usize;
    let ay0 = dy.max(0) as usize;
    let by0 = (-dy).max(0) as usize;
    let w = GRID_SIZE - dx.unsigned_abs();
    let h = GRID_SIZE - dy.unsigned_abs();
    (ax0, ay0, bx0, by0, w, h)
}

fn robust_median_mad(grid: &[f32; GRID_LEN], x0: usize, y0: usize, w: usize, h: usize) -> (f32, f32) {
    let mut vals = Vec::with_capacity(w * h);
    for y in 0..h {
        let r = (y0 + y) * GRID_SIZE + x0;
        vals.extend_from_slice(&grid[r..r + w]);
    }
    if vals.is_empty() {
        return (0.0, 1.0);
    }
    vals.sort_by(|a, b| a.total_cmp(b));
    let med = vals[vals.len() / 2];

    for v in &mut vals {
        *v = (*v - med).abs();
    }
    vals.sort_by(|a, b| a.total_cmp(b));
    let mad = (vals[vals.len() / 2] * 1.4826).max(6.0);
    (med, mad)
}

fn shifted_grad_cosine_all(a: &RegionFeatures, b: &RegionFeatures, dx: isize, dy: isize) -> f32 {
    let (ax0, ay0, bx0, by0, w, h) = overlap_bounds(dx, dy);
    let mut dot = 0.0f32;
    let mut na = 0.0f32;
    let mut nb = 0.0f32;
    for y in 0..h {
        let ra = (ay0 + y) * GRID_SIZE + ax0;
        let rb = (by0 + y) * GRID_SIZE + bx0;
        for x in 0..w {
            let gxa = a.gx_grid[ra + x];
            let gya = a.gy_grid[ra + x];
            let gxb = b.gx_grid[rb + x];
            let gyb = b.gy_grid[rb + x];
            dot += gxa * gxb + gya * gyb;
            na += gxa * gxa + gya * gya;
            nb += gxb * gxb + gyb * gyb;
        }
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom < 1e-3 {
        return 0.0;
    }
    dot / denom
}

fn compare_regions(
    a: &RegionFeatures,
    b: &RegionFeatures,
    mode: &'static str,
) -> SimilarityBreakdown {
    // 1. Align sub-crop shift (dx, dy in -2..=2 on 32x32, i.e., up to ~6% margin/crop shift)
    //    using directional gradient cosine (sharp peak at true lineart alignment).
    let mut best_dx = 0isize;
    let mut best_dy = 0isize;
    let mut best_align = -2.0f32;
    for dy in -2isize..=2 {
        for dx in -2isize..=2 {
            let g = shifted_grad_cosine_all(a, b, dx, dy);
            if g > best_align {
                best_align = g;
                best_dx = dx;
                best_dy = dy;
            }
        }
    }

    let (ax0, ay0, bx0, by0, w, h) = overlap_bounds(best_dx, best_dy);

    // 2. Partition into 8x8 = 64 cells and identify the 14 worst outlier cells
    //    (e.g., corner translation logos, Chinese title banners, watermarks) using
    //    median/MAD-normalized luminance + gradient discrepancy.
    let (med_a, mad_a) = robust_median_mad(&a.y_grid, ax0, ay0, w, h);
    let (med_b, mad_b) = robust_median_mad(&b.y_grid, bx0, by0, w, h);

    let mut cell_errs = [(0usize, 0.0f32); CELL_COUNT];
    for cy in 0..CELL_ROWS {
        let y_s = (cy * h) / CELL_ROWS;
        let y_e = ((cy + 1) * h) / CELL_ROWS;
        for cx in 0..CELL_COLS {
            let x_s = (cx * w) / CELL_COLS;
            let x_e = ((cx + 1) * w) / CELL_COLS;
            let mut err_sum = 0.0f32;
            let mut cnt = 0usize;
            for y in y_s..y_e {
                let ra = (ay0 + y) * GRID_SIZE + ax0;
                let rb = (by0 + y) * GRID_SIZE + bx0;
                for x in x_s..x_e {
                    let ya = (a.y_grid[ra + x] - med_a) / mad_a;
                    let yb = (b.y_grid[rb + x] - med_b) / mad_b;
                    let dy_e = ya - yb;

                    let dgx = a.gx_grid[ra + x] / mad_a - b.gx_grid[rb + x] / mad_b;
                    let dgy = a.gy_grid[ra + x] / mad_a - b.gy_grid[rb + x] / mad_b;
                    err_sum += dy_e * dy_e + 0.5 * (dgx * dgx + dgy * dgy);
                    cnt += 1;
                }
            }
            let cidx = cy * CELL_COLS + cx;
            cell_errs[cidx] = (cidx, if cnt > 0 { err_sum / cnt as f32 } else { 0.0 });
        }
    }

    cell_errs.sort_by(|x, y| x.1.total_cmp(&y.1));
    let mut is_inlier = [false; CELL_COUNT];
    let keep = CELL_COUNT - TRIM_WORST_CELLS;
    for &(cidx, _) in &cell_errs[..keep] {
        is_inlier[cidx] = true;
    }

    // 3. Compute inlier directional gradient cosine, inlier luminance ZNCC, and inlier chroma cosine.
    let mut g_dot = 0.0f32;
    let mut g_na = 0.0f32;
    let mut g_nb = 0.0f32;

    let mut y_sum_a = 0.0f32;
    let mut y_sum_b = 0.0f32;
    let mut inlier_pixels = 0usize;

    let mut c_dot = 0.0f32;
    let mut c_na = 0.0f32;
    let mut c_nb = 0.0f32;

    for cy in 0..CELL_ROWS {
        let y_s = (cy * h) / CELL_ROWS;
        let y_e = ((cy + 1) * h) / CELL_ROWS;
        for cx in 0..CELL_COLS {
            if !is_inlier[cy * CELL_COLS + cx] {
                continue;
            }
            let x_s = (cx * w) / CELL_COLS;
            let x_e = ((cx + 1) * w) / CELL_COLS;
            for y in y_s..y_e {
                let ra = (ay0 + y) * GRID_SIZE + ax0;
                let rb = (by0 + y) * GRID_SIZE + bx0;
                for x in x_s..x_e {
                    let gxa = a.gx_grid[ra + x];
                    let gya = a.gy_grid[ra + x];
                    let gxb = b.gx_grid[rb + x];
                    let gyb = b.gy_grid[rb + x];
                    g_dot += gxa * gxb + gya * gyb;
                    g_na += gxa * gxa + gya * gya;
                    g_nb += gxb * gxb + gyb * gyb;

                    y_sum_a += a.y_grid[ra + x];
                    y_sum_b += b.y_grid[rb + x];
                    inlier_pixels += 1;

                    let cab = a.cb_grid[ra + x];
                    let car = a.cr_grid[ra + x];
                    let cbb = b.cb_grid[rb + x];
                    let cbr = b.cr_grid[rb + x];
                    c_dot += cab * cbb + car * cbr;
                    c_na += cab * cab + car * car;
                    c_nb += cbb * cbb + cbr * cbr;
                }
            }
        }
    }

    let grad_denom = g_na.sqrt() * g_nb.sqrt();
    let grad_sim = if grad_denom > 1e-3 {
        (g_dot / grad_denom).clamp(0.0, 1.0)
    } else {
        0.0
    };

    let zncc_sim = if inlier_pixels > 0 {
        let n = inlier_pixels as f32;
        let mean_a = y_sum_a / n;
        let mean_b = y_sum_b / n;
        let mut cov = 0.0f32;
        let mut va = 0.0f32;
        let mut vb = 0.0f32;
        for cy in 0..CELL_ROWS {
            let y_s = (cy * h) / CELL_ROWS;
            let y_e = ((cy + 1) * h) / CELL_ROWS;
            for cx in 0..CELL_COLS {
                if !is_inlier[cy * CELL_COLS + cx] {
                    continue;
                }
                let x_s = (cx * w) / CELL_COLS;
                let x_e = ((cx + 1) * w) / CELL_COLS;
                for y in y_s..y_e {
                    let ra = (ay0 + y) * GRID_SIZE + ax0;
                    let rb = (by0 + y) * GRID_SIZE + bx0;
                    for x in x_s..x_e {
                        let da = a.y_grid[ra + x] - mean_a;
                        let db = b.y_grid[rb + x] - mean_b;
                        cov += da * db;
                        va += da * da;
                        vb += db * db;
                    }
                }
            }
        }
        let std_a = (va / n).sqrt();
        let std_b = (vb / n).sqrt();
        if std_a < 2.0 || std_b < 2.0 {
            0.0
        } else {
            (cov / (va.sqrt() * vb.sqrt())).clamp(0.0, 1.0)
        }
    } else {
        0.0
    };

    let used_chroma = a.chroma_energy >= 10.0 && b.chroma_energy >= 10.0;
    let chroma_sim = if used_chroma {
        let c_denom = c_na.sqrt() * c_nb.sqrt();
        if c_denom > 1e-3 {
            (c_dot / c_denom).clamp(0.0, 1.0)
        } else {
            0.0
        }
    } else {
        0.0
    };

    // 4. Calibrated 63-bit DCT pHash + 128-bit dual-axis dHash
    let phash_dist = ((a.phash ^ b.phash) & ((1u64 << 63) - 1)).count_ones() as f32;
    let phash_raw = 1.0 - phash_dist / 63.0;
    let phash_cal = ((phash_raw - 0.50) / 0.50).clamp(0.0, 1.0);

    let dhash_dist = ((a.dhash_h ^ b.dhash_h).count_ones()
        + (a.dhash_v ^ b.dhash_v).count_ones()) as f32;
    let dhash_raw = 1.0 - dhash_dist / 128.0;
    let dhash_cal = ((dhash_raw - 0.50) / 0.50).clamp(0.0, 1.0);

    let hash_sim = 0.55 * phash_cal + 0.45 * dhash_cal;

    // 5. Structural-dominant fusion: 60% lineart gradient + frequency/edge hashes, 40% inlier tone/color.
    //    Also apply a soft structural coherence cap so two unrelated covers with coincidentally
    //    similar bright centers / color palettes cannot pass >60% without aligned lineart/hash structure.
    let raw_combined = if used_chroma {
        0.42 * grad_sim + 0.23 * zncc_sim + 0.15 * chroma_sim + 0.20 * hash_sim
    } else {
        0.50 * grad_sim + 0.28 * zncc_sim + 0.22 * hash_sim
    };
    let structural_anchor = 0.65 * grad_sim + 0.35 * hash_sim;
    let combined = if structural_anchor < 0.40 {
        raw_combined.min(structural_anchor + 0.18)
    } else {
        raw_combined
    };

    SimilarityBreakdown {
        score_pct: (combined * 100.0).clamp(0.0, 100.0),
        grad_pct: grad_sim * 100.0,
        zncc_y_pct: zncc_sim * 100.0,
        chroma_pct: chroma_sim * 100.0,
        hash_pct: hash_sim * 100.0,
        used_chroma,
        matched_mode: mode,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageFormat, Rgb, RgbImage};
    use std::io::Cursor;

    fn make_synthetic_cover(w: u32, h: u32, seed: u32) -> RgbImage {
        let mut img = RgbImage::new(w, h);
        let phase_x = (seed as f32) * 1.73 + 0.3;
        let phase_y = (seed as f32) * 2.41 + 0.7;
        let base_r = ((seed * 73 + 40) % 180 + 40) as f32;
        let base_g = ((seed * 137 + 80) % 180 + 40) as f32;
        let base_b = ((seed * 199 + 120) % 180 + 40) as f32;

        let cx = 0.25 + ((seed * 31) % 50) as f32 / 100.0;
        let cy = 0.35 + ((seed * 17) % 30) as f32 / 100.0;

        for y in 0..h {
            let ny = y as f32 / h as f32;
            for x in 0..w {
                let nx = x as f32 / w as f32;
                let mut r = base_r * (0.4 + 0.6 * (nx * 3.1 + phase_x).sin().abs());
                let mut g = base_g * (0.4 + 0.6 * (ny * 2.7 + phase_y).cos().abs());
                let mut b = base_b * (0.5 + 0.5 * ((nx + ny) * 4.0 + phase_x).sin());

                let dx = (nx - cx) / 0.26;
                let dy = (ny - cy) / 0.34;
                if dx * dx + dy * dy < 1.0 {
                    r = (255.0 - base_r * 0.6) * (0.6 + 0.4 * (dx * 5.0).cos());
                    g = (220.0 - base_g * 0.4) * (0.6 + 0.4 * (dy * 4.0).sin());
                    b = (200.0 - base_b * 0.5).max(30.0);
                }

                let hdx = (nx - cx) / 0.22;
                let hdy = (ny - (cy - 0.18)) / 0.16;
                if hdx * hdx + hdy * hdy < 1.0 {
                    r = ((seed * 53) % 140 + 20) as f32;
                    g = ((seed * 29) % 120 + 20) as f32;
                    b = ((seed * 89) % 160 + 20) as f32;
                }

                let diag = if seed % 2 == 0 { nx + ny } else { nx - ny + 1.0 };
                if (diag - 1.15).abs() < 0.08 {
                    r = (r * 0.4 + 140.0).min(255.0);
                    g = (g * 0.4 + 30.0).min(255.0);
                    b = (b * 0.4 + 60.0).min(255.0);
                }

                img.put_pixel(
                    x,
                    y,
                    Rgb([
                        r.clamp(0.0, 255.0) as u8,
                        g.clamp(0.0, 255.0) as u8,
                        b.clamp(0.0, 255.0) as u8,
                    ]),
                );
            }
        }
        img
    }

    fn encode_jpeg(img: &RgbImage) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        img.write_to(&mut buf, ImageFormat::Jpeg).unwrap();
        buf.into_inner()
    }

    #[test]
    fn test_identical_and_recompressed_cover_scores_high() {
        let local = make_synthetic_cover(500, 700, 1);
        let remote_resized = image::imageops::resize(
            &local,
            200,
            280,
            image::imageops::FilterType::Triangle,
        );
        let remote_jpg = encode_jpeg(&remote_resized);

        let local_prof = extract_cover_profile(&local);
        let remote_prof = decode_cover_profile(&remote_jpg).unwrap();
        let res = compare_cover_profiles(&local_prof, &remote_prof);

        assert!(
            res.score_pct > 92.0,
            "identical resized+JPEG cover should score >92%, got {:?}",
            res
        );
    }

    #[test]
    fn test_translation_logo_and_title_overlay_still_passes_60() {
        let remote = make_synthetic_cover(200, 280, 7);
        let mut local = make_synthetic_cover(400, 560, 7);

        // Huge opaque translation-group logo box in bottom-right (22% x 18%)
        for y in 455..555 {
            for x in 305..395 {
                local.put_pixel(x, y, Rgb([250, 250, 250]));
            }
        }
        // Full-width Chinese title text banner across top (11% height)
        for y in 12..72 {
            for x in 20..380 {
                if (x + y) % 3 == 0 {
                    local.put_pixel(x, y, Rgb([25, 25, 30]));
                } else {
                    local.put_pixel(x, y, Rgb([245, 220, 60]));
                }
            }
        }

        let local_prof = extract_cover_profile(&local);
        let remote_prof = extract_cover_profile(&remote);
        let res = compare_cover_profiles(&local_prof, &remote_prof);

        assert!(
            res.score_pct > 75.0,
            "same cover with corner logo + title overlay should easily pass >75%, got {:?}",
            res
        );
    }

    #[test]
    fn test_slight_crop_and_brightness_shift_still_passes_60() {
        let full = make_synthetic_cover(400, 560, 11);
        let mut edited = RgbImage::new(376, 528);
        for y in 0..528 {
            for x in 0..376 {
                let p = full.get_pixel(x + 14, y + 16);
                edited.put_pixel(
                    x,
                    y,
                    Rgb([
                        ((p[0] as f32) * 0.9 + 20.0).clamp(0.0, 255.0) as u8,
                        ((p[1] as f32) * 0.9 + 20.0).clamp(0.0, 255.0) as u8,
                        ((p[2] as f32) * 0.9 + 20.0).clamp(0.0, 255.0) as u8,
                    ]),
                );
            }
        }

        let local_prof = extract_cover_profile(&edited);
        let remote_prof = extract_cover_profile(&full);
        let res = compare_cover_profiles(&local_prof, &remote_prof);

        assert!(
            res.score_pct > 70.0,
            "cropped + brightness-shifted cover should pass >70%, got {:?}",
            res
        );
    }

    #[test]
    fn test_grayscale_vs_color_same_cover_passes_60() {
        let color = make_synthetic_cover(300, 420, 5);
        let mut gray = RgbImage::new(300, 420);
        for (x, y, p) in color.enumerate_pixels() {
            let l = (0.299 * p[0] as f32 + 0.587 * p[1] as f32 + 0.114 * p[2] as f32) as u8;
            gray.put_pixel(x, y, Rgb([l, l, l]));
        }

        let local_prof = extract_cover_profile(&gray);
        let remote_prof = extract_cover_profile(&color);
        let res = compare_cover_profiles(&local_prof, &remote_prof);

        assert!(!res.used_chroma);
        assert!(
            res.score_pct > 90.0,
            "grayscale scan vs color cover should pass >90%, got {:?}",
            res
        );
    }

    #[test]
    fn test_double_page_spread_matches_single_front_cover() {
        let front = make_synthetic_cover(240, 340, 19);
        let back = make_synthetic_cover(240, 340, 99);
        let mut spread = RgbImage::new(480, 340);
        for y in 0..340 {
            for x in 0..240 {
                spread.put_pixel(x, y, *back.get_pixel(x, y));
                spread.put_pixel(x + 240, y, *front.get_pixel(x, y));
            }
        }

        let local_prof = extract_cover_profile(&spread);
        let remote_prof = extract_cover_profile(&front);
        let res = compare_cover_profiles(&local_prof, &remote_prof);

        assert_eq!(res.matched_mode, "local_right_half");
        assert!(
            res.score_pct > 95.0,
            "double-page spread should match single front cover via right half, got {:?}",
            res
        );
    }

    #[test]
    fn test_different_covers_are_rejected_below_60() {
        for seed_a in [1u32, 3, 7, 13] {
            let prof_a = extract_cover_profile(&make_synthetic_cover(240, 340, seed_a));
            for seed_b in [2u32, 5, 11, 23] {
                let prof_b = extract_cover_profile(&make_synthetic_cover(240, 340, seed_b));
                let res = compare_cover_profiles(&prof_a, &prof_b);
                assert!(
                    res.score_pct < 60.0,
                    "unrelated covers ({seed_a} vs {seed_b}) must stay below 60%, got {:?}",
                    res
                );
            }
        }
    }
}
