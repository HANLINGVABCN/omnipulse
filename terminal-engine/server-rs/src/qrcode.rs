//! Pure-Rust ISO/IEC 18004 QR Code encoder (Byte mode, EC Level M, Versions 1..=12).
//! Generates both crisp SVG (for Web UI 2FA setup) and compact UTF-8 half-block art (for headless Linux CLI).

#[derive(Clone, Copy)]
struct VersionSpec {
    version: usize,
    ec_per_block: usize,
    g1_blocks: usize,
    g1_data: usize,
    g2_blocks: usize,
    g2_data: usize,
}

const SPECS: &[VersionSpec] = &[
    VersionSpec { version: 1,  ec_per_block: 10, g1_blocks: 1, g1_data: 16, g2_blocks: 0, g2_data: 0 },
    VersionSpec { version: 2,  ec_per_block: 16, g1_blocks: 1, g1_data: 28, g2_blocks: 0, g2_data: 0 },
    VersionSpec { version: 3,  ec_per_block: 26, g1_blocks: 1, g1_data: 44, g2_blocks: 0, g2_data: 0 },
    VersionSpec { version: 4,  ec_per_block: 18, g1_blocks: 2, g1_data: 32, g2_blocks: 0, g2_data: 0 },
    VersionSpec { version: 5,  ec_per_block: 24, g1_blocks: 2, g1_data: 43, g2_blocks: 0, g2_data: 0 },
    VersionSpec { version: 6,  ec_per_block: 16, g1_blocks: 4, g1_data: 27, g2_blocks: 0, g2_data: 0 },
    VersionSpec { version: 7,  ec_per_block: 18, g1_blocks: 4, g1_data: 31, g2_blocks: 0, g2_data: 0 },
    VersionSpec { version: 8,  ec_per_block: 22, g1_blocks: 2, g1_data: 38, g2_blocks: 2, g2_data: 39 },
    VersionSpec { version: 9,  ec_per_block: 22, g1_blocks: 3, g1_data: 36, g2_blocks: 2, g2_data: 37 },
    VersionSpec { version: 10, ec_per_block: 26, g1_blocks: 4, g1_data: 43, g2_blocks: 1, g2_data: 44 },
    VersionSpec { version: 11, ec_per_block: 30, g1_blocks: 1, g1_data: 50, g2_blocks: 4, g2_data: 51 },
    VersionSpec { version: 12, ec_per_block: 22, g1_blocks: 6, g1_data: 36, g2_blocks: 2, g2_data: 37 },
];

fn alignment_centers(version: usize) -> &'static [usize] {
    match version {
        1 => &[],
        2 => &[6, 18],
        3 => &[6, 22],
        4 => &[6, 26],
        5 => &[6, 30],
        6 => &[6, 34],
        7 => &[6, 22, 38],
        8 => &[6, 24, 42],
        9 => &[6, 26, 46],
        10 => &[6, 28, 50],
        11 => &[6, 30, 54],
        12 => &[6, 32, 58],
        _ => &[],
    }
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut out = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            out ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    out
}

fn rs_generator(degree: usize) -> Vec<u8> {
    let mut poly = vec![1u8];
    let mut root = 1u8;
    for _ in 0..degree {
        let mut next = vec![0u8; poly.len() + 1];
        for (i, &coef) in poly.iter().enumerate() {
            next[i] ^= coef;
            next[i + 1] ^= gf_mul(coef, root);
        }
        poly = next;
        root = gf_mul(root, 2);
    }
    poly
}

fn rs_remainder(data: &[u8], ec_len: usize) -> Vec<u8> {
    let gen = rs_generator(ec_len);
    let mut rem = vec![0u8; ec_len];
    for &byte in data {
        let factor = byte ^ rem[0];
        rem.rotate_left(1);
        rem[ec_len - 1] = 0;
        for i in 0..ec_len {
            rem[i] ^= gf_mul(gen[i + 1], factor);
        }
    }
    rem
}

fn push_bits(buf: &mut Vec<bool>, value: u32, width: usize) {
    for i in (0..width).rev() {
        buf.push(((value >> i) & 1) != 0);
    }
}

pub struct QrMatrix {
    pub size: usize,
    pub modules: Vec<bool>,
}

impl QrMatrix {
    pub fn get(&self, x: usize, y: usize) -> bool {
        self.modules[y * self.size + x]
    }

    pub fn to_svg(&self) -> String {
        let quiet = 4usize;
        let dim = self.size + quiet * 2;
        let mut path = String::with_capacity(self.size * self.size * 4);
        for y in 0..self.size {
            let mut x = 0;
            while x < self.size {
                if self.get(x, y) {
                    let start = x;
                    while x < self.size && self.get(x, y) {
                        x += 1;
                    }
                    let run = x - start;
                    use std::fmt::Write;
                    let _ = write!(path, "M{},{}h{}v1h-{}z", start + quiet, y + quiet, run, run);
                } else {
                    x += 1;
                }
            }
        }
        format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {dim} {dim}\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"2FA QR Code\"><rect width=\"{dim}\" height=\"{dim}\" fill=\"#ffffff\"/><path d=\"{path}\" fill=\"#0a0b0d\"/></svg>"
        )
    }

    pub fn to_terminal(&self) -> String {
        let quiet = 2usize;
        let total = self.size + quiet * 2;
        let at = |x: usize, y: usize| -> bool {
            if x < quiet || y < quiet || x >= quiet + self.size || y >= quiet + self.size {
                false
            } else {
                self.get(x - quiet, y - quiet)
            }
        };
        let mut out = String::new();
        let mut y = 0;
        while y < total {
            for x in 0..total {
                let top = at(x, y);
                let bot = if y + 1 < total { at(x, y + 1) } else { false };
                // Inverted for dark terminal backgrounds: light quiet zone uses solid white blocks.
                let ch = match (top, bot) {
                    (false, false) => '█',
                    (false, true) => '▀',
                    (true, false) => '▄',
                    (true, true) => ' ',
                };
                out.push(ch);
            }
            out.push('\n');
            y += 2;
        }
        out
    }
}

pub fn encode(text: &str) -> Result<QrMatrix, String> {
    let bytes = text.as_bytes();
    let spec = SPECS
        .iter()
        .find(|s| {
            let total_data = s.g1_blocks * s.g1_data + s.g2_blocks * s.g2_data;
            let overhead_bits = 4 + if s.version <= 9 { 8 } else { 16 };
            overhead_bits + bytes.len() * 8 <= total_data * 8
        })
        .ok_or_else(|| "二维码内容过长".to_string())?;

    let total_data = spec.g1_blocks * spec.g1_data + spec.g2_blocks * spec.g2_data;
    let mut bits = Vec::with_capacity(total_data * 8);
    push_bits(&mut bits, 0b0100, 4); // Byte mode
    push_bits(&mut bits, bytes.len() as u32, if spec.version <= 9 { 8 } else { 16 });
    for &b in bytes {
        push_bits(&mut bits, b as u32, 8);
    }
    let rem_bits = (total_data * 8).saturating_sub(bits.len());
    push_bits(&mut bits, 0, rem_bits.min(4));
    while bits.len() % 8 != 0 {
        bits.push(false);
    }
    let mut codewords = Vec::with_capacity(total_data);
    for chunk in bits.chunks_exact(8) {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | u8::from(bit);
        }
        codewords.push(byte);
    }
    let pad_bytes = [0xec, 0x11];
    let mut pad_idx = 0;
    while codewords.len() < total_data {
        codewords.push(pad_bytes[pad_idx & 1]);
        pad_idx += 1;
    }

    // Split into RS blocks & interleave
    let mut data_blocks: Vec<Vec<u8>> = Vec::new();
    let mut ec_blocks: Vec<Vec<u8>> = Vec::new();
    let mut cursor = 0usize;
    for _ in 0..spec.g1_blocks {
        let blk = codewords[cursor..cursor + spec.g1_data].to_vec();
        ec_blocks.push(rs_remainder(&blk, spec.ec_per_block));
        data_blocks.push(blk);
        cursor += spec.g1_data;
    }
    for _ in 0..spec.g2_blocks {
        let blk = codewords[cursor..cursor + spec.g2_data].to_vec();
        ec_blocks.push(rs_remainder(&blk, spec.ec_per_block));
        data_blocks.push(blk);
        cursor += spec.g2_data;
    }

    let max_data_len = spec.g1_data.max(spec.g2_data);
    let mut interleaved = Vec::with_capacity(
        total_data + (spec.g1_blocks + spec.g2_blocks) * spec.ec_per_block,
    );
    for i in 0..max_data_len {
        for blk in &data_blocks {
            if i < blk.len() {
                interleaved.push(blk[i]);
            }
        }
    }
    for i in 0..spec.ec_per_block {
        for blk in &ec_blocks {
            interleaved.push(blk[i]);
        }
    }

    let size = spec.version * 4 + 17;
    let mut base_modules = vec![false; size * size];
    let mut is_func = vec![false; size * size];

    let set_func = |modules: &mut [bool], func: &mut [bool], x: usize, y: usize, dark: bool| {
        modules[y * size + x] = dark;
        func[y * size + x] = true;
    };

    // Finder patterns + separators
    let place_finder = |modules: &mut [bool], func: &mut [bool], cx: isize, cy: isize| {
        for dy in -4..=4isize {
            for dx in -4..=4isize {
                let x = cx + dx;
                let y = cy + dy;
                if x < 0 || y < 0 || x >= size as isize || y >= size as isize {
                    continue;
                }
                let dist = dx.abs().max(dy.abs());
                let dark = dist != 2 && dist != 4;
                set_func(modules, func, x as usize, y as usize, dark);
            }
        }
    };
    place_finder(&mut base_modules, &mut is_func, 3, 3);
    place_finder(&mut base_modules, &mut is_func, size as isize - 4, 3);
    place_finder(&mut base_modules, &mut is_func, 3, size as isize - 4);

    // Timing patterns
    for i in 0..size {
        if !is_func[6 * size + i] {
            set_func(&mut base_modules, &mut is_func, i, 6, i % 2 == 0);
        }
        if !is_func[i * size + 6] {
            set_func(&mut base_modules, &mut is_func, 6, i, i % 2 == 0);
        }
    }

    // Alignment patterns
    let centers = alignment_centers(spec.version);
    for &cy in centers {
        for &cx in centers {
            let overlap = (cx <= 8 && cy <= 8)
                || (cx >= size - 9 && cy <= 8)
                || (cx <= 8 && cy >= size - 9);
            if overlap {
                continue;
            }
            for dy in -2..=2isize {
                for dx in -2..=2isize {
                    let dist = dx.abs().max(dy.abs());
                    set_func(
                        &mut base_modules,
                        &mut is_func,
                        (cx as isize + dx) as usize,
                        (cy as isize + dy) as usize,
                        dist != 1,
                    );
                }
            }
        }
    }

    // Reserve format information cells + dark module
    for i in 0..=8 {
        if i != 6 {
            set_func(&mut base_modules, &mut is_func, i, 8, false);
            set_func(&mut base_modules, &mut is_func, 8, i, false);
        }
    }
    for i in (size - 8)..size {
        set_func(&mut base_modules, &mut is_func, i, 8, false);
        set_func(&mut base_modules, &mut is_func, 8, i, false);
    }
    set_func(&mut base_modules, &mut is_func, 8, size - 8, true);

    // Version info for versions >= 7
    if spec.version >= 7 {
        let ver_bits = version_info_bits(spec.version as u32);
        for i in 0..18 {
            let dark = ((ver_bits >> i) & 1) != 0;
            let a = size - 11 + (i % 3);
            let b = i / 3;
            set_func(&mut base_modules, &mut is_func, a, b, dark);
            set_func(&mut base_modules, &mut is_func, b, a, dark);
        }
    }

    // Place data bits in zigzag order
    let mut bit_idx = 0usize;
    let total_bits = interleaved.len() * 8;
    let mut right = (size as isize) - 1;
    let mut upward = true;
    while right >= 1 {
        if right == 6 {
            right -= 1;
        }
        for step in 0..size {
            let y = if upward { size - 1 - step } else { step };
            for dx in 0..2 {
                let x = (right - dx) as usize;
                if !is_func[y * size + x] {
                    let dark = if bit_idx < total_bits {
                        ((interleaved[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1) != 0
                    } else {
                        false
                    };
                    base_modules[y * size + x] = dark;
                    bit_idx += 1;
                }
            }
        }
        upward = !upward;
        right -= 2;
    }

    // Evaluate all 8 mask patterns and pick lowest penalty
    let mut best_modules = Vec::new();
    let mut best_penalty = u32::MAX;
    for mask in 0..8u32 {
        let mut candidate = base_modules.clone();
        for y in 0..size {
            for x in 0..size {
                if !is_func[y * size + x] && mask_bit(mask, x, y) {
                    candidate[y * size + x] = !candidate[y * size + x];
                }
            }
        }
        write_format_bits(&mut candidate, size, mask);
        let penalty = compute_penalty(&candidate, size);
        if penalty < best_penalty {
            best_penalty = penalty;
            best_modules = candidate;
        }
    }

    Ok(QrMatrix {
        size,
        modules: best_modules,
    })
}

fn mask_bit(mask: u32, x: usize, y: usize) -> bool {
    match mask {
        0 => (x + y) % 2 == 0,
        1 => y % 2 == 0,
        2 => x % 3 == 0,
        3 => (x + y) % 3 == 0,
        4 => (y / 2 + x / 3) % 2 == 0,
        5 => ((x * y) % 2 + (x * y) % 3) == 0,
        6 => (((x * y) % 2 + (x * y) % 3) % 2) == 0,
        _ => (((x + y) % 2 + (x * y) % 3) % 2) == 0,
    }
}

fn format_info_bits(mask: u32) -> u32 {
    // EC Level M = 0b00
    let data = (0b00u32 << 3) | (mask & 7);
    let mut rem = data << 10;
    for i in (0..5).rev() {
        if ((rem >> (i + 10)) & 1) != 0 {
            rem ^= 0b101_0011_0111 << i;
        }
    }
    ((data << 10) | rem) ^ 0b101_0100_0001_0010
}

fn version_info_bits(version: u32) -> u32 {
    let mut rem = version << 12;
    for i in (0..6).rev() {
        if ((rem >> (i + 12)) & 1) != 0 {
            rem ^= 0b1_1111_0010_0101 << i;
        }
    }
    (version << 12) | rem
}

fn write_format_bits(modules: &mut [bool], size: usize, mask: u32) {
    let bits = format_info_bits(mask);
    // Copy 1: around top-left finder
    for i in 0..=5 {
        modules[i * size + 8] = ((bits >> i) & 1) != 0;
    }
    modules[7 * size + 8] = ((bits >> 6) & 1) != 0;
    modules[8 * size + 8] = ((bits >> 7) & 1) != 0;
    modules[8 * size + 7] = ((bits >> 8) & 1) != 0;
    for i in 9..15 {
        modules[8 * size + (14 - i)] = ((bits >> i) & 1) != 0;
    }
    // Copy 2: top-right and bottom-left
    for i in 0..8 {
        modules[8 * size + (size - 1 - i)] = ((bits >> i) & 1) != 0;
    }
    for i in 8..15 {
        modules[(size - 15 + i) * size + 8] = ((bits >> i) & 1) != 0;
    }
    modules[(size - 8) * size + 8] = true;
}

fn compute_penalty(m: &[bool], size: usize) -> u32 {
    let mut penalty = 0u32;
    // Rule 1: adjacent runs >= 5
    for y in 0..size {
        let mut run_color = m[y * size];
        let mut run_len = 1u32;
        for x in 1..size {
            if m[y * size + x] == run_color {
                run_len += 1;
                if run_len == 5 {
                    penalty += 3;
                } else if run_len > 5 {
                    penalty += 1;
                }
            } else {
                run_color = m[y * size + x];
                run_len = 1;
            }
        }
    }
    for x in 0..size {
        let mut run_color = m[x];
        let mut run_len = 1u32;
        for y in 1..size {
            if m[y * size + x] == run_color {
                run_len += 1;
                if run_len == 5 {
                    penalty += 3;
                } else if run_len > 5 {
                    penalty += 1;
                }
            } else {
                run_color = m[y * size + x];
                run_len = 1;
            }
        }
    }
    // Rule 2: 2x2 blocks
    for y in 0..(size - 1) {
        for x in 0..(size - 1) {
            let c = m[y * size + x];
            if c == m[y * size + x + 1] && c == m[(y + 1) * size + x] && c == m[(y + 1) * size + x + 1] {
                penalty += 3;
            }
        }
    }
    // Rule 3: finder-like 1:1:3:1:1 patterns
    let pat1 = [true, false, true, true, true, false, true, false, false, false, false];
    let pat2 = [false, false, false, false, true, false, true, true, true, false, true];
    for y in 0..size {
        for x in 0..=(size - 11) {
            let mut m1 = true;
            let mut m2 = true;
            for k in 0..11 {
                let v = m[y * size + x + k];
                m1 &= v == pat1[k];
                m2 &= v == pat2[k];
            }
            if m1 || m2 {
                penalty += 40;
            }
        }
    }
    for x in 0..size {
        for y in 0..=(size - 11) {
            let mut m1 = true;
            let mut m2 = true;
            for k in 0..11 {
                let v = m[(y + k) * size + x];
                m1 &= v == pat1[k];
                m2 &= v == pat2[k];
            }
            if m1 || m2 {
                penalty += 40;
            }
        }
    }
    // Rule 4: dark ratio balance
    let dark = m.iter().filter(|&&b| b).count();
    let total = size * size;
    let k = ((dark * 20).abs_diff(total * 10) + total - 1) / total;
    penalty += (k.saturating_sub(1) as u32) * 10;
    penalty
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_totp_uri_as_svg_and_terminal() {
        let uri = "otpauth://totp/ShellPilot:admin?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=ShellPilot&algorithm=SHA1&digits=6&period=30";
        let qr = encode(uri).expect("qr encode");
        assert!(qr.size >= 37);
        assert!(qr.get(0, 0) && qr.get(6, 0) && qr.get(0, 6) && qr.get(3, 3));
        assert!(qr.get(8, qr.size - 8));
        let svg = qr.to_svg();
        assert!(svg.starts_with("<svg ") && svg.ends_with("</svg>"));
        let term = qr.to_terminal();
        assert!(term.lines().count() >= 20);
    }

    #[test]
    fn format_bits_match_iso_table() {
        // ISO/IEC 18004 Annex C: EC Level M, Mask 0 -> 101010000010010 (0x5412)
        assert_eq!(format_info_bits(0), 0x5412);
        // EC Level M, Mask 1 -> 101000100100101 (0x5125)
        assert_eq!(format_info_bits(1), 0x5125);
        // Version 7 info -> 000111110010010100 (0x07C94)
        assert_eq!(version_info_bits(7), 0x07C94);
    }
}
