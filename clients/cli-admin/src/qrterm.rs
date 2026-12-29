//! Pure-Rust QR code encoder (ISO/IEC 18004, byte mode, ECC L/M, versions 1-40)
//! and UTF-8 half-block terminal renderer.
//! Port of `clients/cli/pkg/qrterm/qrterm.go`.

use sw_client_cli_core::error::{CliError, CliResult};

/// Error correction level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// Recovers about 7% of the symbol (smallest code for a given text).
    Low = 0,
    /// Recovers about 15%.
    Medium = 1,
}

/// An encoded QR symbol: `size x size` modules (`true` for dark).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Code {
    /// Width and height in modules.
    pub size: usize,
    /// QR version (1..=40).
    pub version: usize,
    /// Chosen mask pattern (0..=7).
    pub mask: usize,
    modules: Vec<Vec<bool>>,
}

const ECC_PER_BLOCK: [[usize; 41]; 2] = [
    [
        0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28,
        30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30,
    ],
    [
        0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28,
        28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    ],
];

const NUM_BLOCKS: [[usize; 41]; 2] = [
    [
        0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13,
        14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25,
    ],
    [
        0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21,
        23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49,
    ],
];

const FORMAT_LEVEL_BITS: [u32; 2] = [1, 0];

impl Code {
    /// Encodes `text` in byte mode in the smallest version that fits at `lvl`.
    pub fn encode(text: &str, lvl: Level) -> CliResult<Self> {
        let data = text.as_bytes();
        let mut ver = 0usize;
        for v in 1..=40 {
            let count_bits = if v >= 10 { 16 } else { 8 };
            if 4 + count_bits + 8 * data.len() <= data_codewords(v, lvl) * 8 {
                ver = v;
                break;
            }
        }
        if ver == 0 {
            return Err(CliError::new(
                "SW_QR_TOO_LONG",
                "text too long for a QR code",
            ));
        }
        let codewords = build_data(data, ver, lvl);
        let interleaved = add_ecc_and_interleave(&codewords, ver, lvl);
        let mut sym = Symbol::new(ver);
        sym.draw_function_patterns();
        sym.draw_codewords(&interleaved);

        let mut best_mask = 0usize;
        let mut best_penalty: Option<i64> = None;
        for mask in 0..8 {
            sym.apply_mask(mask);
            sym.draw_format_bits(lvl, mask);
            let p = sym.penalty();
            if best_penalty.is_none_or(|bp| p < bp) {
                best_mask = mask;
                best_penalty = Some(p);
            }
            sym.apply_mask(mask);
        }
        sym.apply_mask(best_mask);
        sym.draw_format_bits(lvl, best_mask);
        Ok(Self {
            size: sym.size,
            version: ver,
            mask: best_mask,
            modules: sym.modules,
        })
    }

    /// Reports whether the module at column `x`, row `y` is dark.
    pub fn dark(&self, x: isize, y: isize) -> bool {
        if x < 0 || y < 0 {
            return false;
        }
        let (ux, uy) = (x as usize, y as usize);
        if ux >= self.size || uy >= self.size {
            return false;
        }
        self.modules[uy][ux]
    }

    /// Renders the symbol with UTF-8 half blocks, two module rows per text line.
    pub fn half_blocks(&self, quiet: usize, invert: bool) -> String {
        let ink = |x: isize, y: isize| {
            let d = self.dark(x, y);
            if invert { d } else { !d }
        };
        let lo = -(quiet as isize);
        let hi = (self.size + quiet) as isize;
        let mut out = String::new();
        let mut y = lo;
        while y < hi {
            for x in lo..hi {
                let top = ink(x, y);
                let bottom = (y + 1 < hi) && ink(x, y + 1);
                let ch = match (top, bottom) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                };
                out.push(ch);
            }
            out.push('\n');
            y += 2;
        }
        out
    }
}

fn raw_data_modules(ver: usize) -> usize {
    let mut result = (16 * ver + 128) * ver + 64;
    if ver >= 2 {
        let num_align = ver / 7 + 2;
        result -= (25 * num_align - 10) * num_align - 55;
        if ver >= 7 {
            result -= 36;
        }
    }
    result
}

fn data_codewords(ver: usize, lvl: Level) -> usize {
    let li = lvl as usize;
    raw_data_modules(ver) / 8 - ECC_PER_BLOCK[li][ver] * NUM_BLOCKS[li][ver]
}

fn push_bits(buf: &mut Vec<bool>, val: usize, n: usize) {
    for i in (0..n).rev() {
        buf.push(((val >> i) & 1) != 0);
    }
}

fn build_data(data: &[u8], ver: usize, lvl: Level) -> Vec<u8> {
    let mut bb = Vec::new();
    push_bits(&mut bb, 0x4, 4);
    let count_bits = if ver >= 10 { 16 } else { 8 };
    push_bits(&mut bb, data.len(), count_bits);
    for &b in data {
        push_bits(&mut bb, usize::from(b), 8);
    }
    let capacity = data_codewords(ver, lvl) * 8;
    let term = 4.min(capacity.saturating_sub(bb.len()));
    push_bits(&mut bb, 0, term);
    let rem = (8 - bb.len() % 8) % 8;
    push_bits(&mut bb, 0, rem);
    let mut pad = 0xECusize;
    while bb.len() < capacity {
        push_bits(&mut bb, pad, 8);
        pad ^= 0xEC ^ 0x11;
    }
    let mut out = vec![0u8; bb.len() / 8];
    for (i, &bit) in bb.iter().enumerate() {
        if bit {
            out[i >> 3] |= 1 << (7 - (i & 7));
        }
    }
    out
}

fn gf_mul(x: u8, y: u8) -> u8 {
    let mut z: u32 = 0;
    for i in (0..8).rev() {
        z = (z << 1) ^ ((z >> 7) * 0x11D);
        z ^= u32::from((y >> i) & 1) * u32::from(x);
    }
    z as u8
}

fn rs_divisor(degree: usize) -> Vec<u8> {
    let mut result = vec![0u8; degree];
    result[degree - 1] = 1;
    let mut root: u8 = 1;
    for _ in 0..degree {
        for j in 0..degree {
            result[j] = gf_mul(result[j], root);
            if j + 1 < degree {
                result[j] ^= result[j + 1];
            }
        }
        root = gf_mul(root, 0x02);
    }
    result
}

fn rs_remainder(data: &[u8], divisor: &[u8]) -> Vec<u8> {
    let mut result = vec![0u8; divisor.len()];
    for &b in data {
        let factor = b ^ result[0];
        result.copy_within(1.., 0);
        if let Some(last) = result.last_mut() {
            *last = 0;
        }
        for (r, &d) in result.iter_mut().zip(divisor.iter()) {
            *r ^= gf_mul(d, factor);
        }
    }
    result
}

fn add_ecc_and_interleave(data: &[u8], ver: usize, lvl: Level) -> Vec<u8> {
    let li = lvl as usize;
    let blocks = NUM_BLOCKS[li][ver];
    let ecc_len = ECC_PER_BLOCK[li][ver];
    let raw = raw_data_modules(ver) / 8;
    let num_short = blocks - raw % blocks;
    let short_len = raw / blocks;
    let divisor = rs_divisor(ecc_len);
    let mut all: Vec<Vec<u8>> = Vec::with_capacity(blocks);
    let mut k = 0usize;
    for i in 0..blocks {
        let n = short_len - ecc_len + usize::from(i >= num_short);
        let mut dat = data[k..k + n].to_vec();
        k += n;
        let ecc = rs_remainder(&dat, &divisor);
        if i < num_short {
            dat.push(0);
        }
        dat.extend_from_slice(&ecc);
        all.push(dat);
    }
    let mut out = Vec::with_capacity(raw);
    let block_width = all[0].len();
    for i in 0..block_width {
        for (j, blk) in all.iter().enumerate() {
            if i != short_len - ecc_len || j >= num_short {
                out.push(blk[i]);
            }
        }
    }
    out
}

struct Symbol {
    ver: usize,
    size: usize,
    modules: Vec<Vec<bool>>,
    function: Vec<Vec<bool>>,
}

impl Symbol {
    fn new(ver: usize) -> Self {
        let size = ver * 4 + 17;
        Self {
            ver,
            size,
            modules: vec![vec![false; size]; size],
            function: vec![vec![false; size]; size],
        }
    }

    fn set(&mut self, x: usize, y: usize, dark: bool) {
        self.modules[y][x] = dark;
        self.function[y][x] = true;
    }

    fn alignment_positions(&self) -> Vec<usize> {
        if self.ver == 1 {
            return Vec::new();
        }
        let num_align = self.ver / 7 + 2;
        let step = (self.ver * 8 + num_align * 3 + 5) / (num_align * 4 - 4) * 2;
        let mut result = vec![0usize; num_align];
        result[0] = 6;
        let mut pos = self.size - 7;
        for i in (1..num_align).rev() {
            result[i] = pos;
            pos = pos.saturating_sub(step);
        }
        result
    }

    fn draw_function_patterns(&mut self) {
        for i in 0..self.size {
            self.set(6, i, i % 2 == 0);
            self.set(i, 6, i % 2 == 0);
        }
        let sz = self.size as isize;
        for (cx, cy) in [(3isize, 3isize), (sz - 4, 3), (3, sz - 4)] {
            for dy in -4..=4 {
                for dx in -4..=4 {
                    let (x, y) = (cx + dx, cy + dy);
                    if x >= 0 && x < sz && y >= 0 && y < sz {
                        let dist = dx.abs().max(dy.abs());
                        self.set(x as usize, y as usize, dist != 2 && dist != 4);
                    }
                }
            }
        }
        let pos = self.alignment_positions();
        let last = pos.len().saturating_sub(1);
        for (i, &px) in pos.iter().enumerate() {
            for (j, &py) in pos.iter().enumerate() {
                if (i == 0 && j == 0) || (i == 0 && j == last) || (i == last && j == 0) {
                    continue;
                }
                for dy in -2isize..=2 {
                    for dx in -2isize..=2 {
                        let dist = dx.abs().max(dy.abs());
                        let x = (px as isize + dx) as usize;
                        let y = (py as isize + dy) as usize;
                        self.set(x, y, dist != 1);
                    }
                }
            }
        }
        self.draw_format_bits(Level::Low, 0);
        if self.ver >= 7 {
            let mut rem = self.ver as u32;
            for _ in 0..12 {
                rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
            }
            let bits = ((self.ver as u32) << 12) | rem;
            for i in 0..18usize {
                let dark = ((bits >> i) & 1) != 0;
                let a = self.size - 11 + i % 3;
                let b = i / 3;
                self.set(a, b, dark);
                self.set(b, a, dark);
            }
        }
    }

    fn draw_format_bits(&mut self, lvl: Level, mask: usize) {
        let data = (FORMAT_LEVEL_BITS[lvl as usize] << 3) | (mask as u32);
        let mut rem = data;
        for _ in 0..10 {
            rem = (rem << 1) ^ ((rem >> 9) * 0x537);
        }
        let bits = ((data << 10) | rem) ^ 0x5412;
        let bit = |i: u32| ((bits >> i) & 1) != 0;
        for i in 0..=5 {
            self.set(8, i, bit(i as u32));
        }
        self.set(8, 7, bit(6));
        self.set(8, 8, bit(7));
        self.set(7, 8, bit(8));
        for i in 9..15 {
            self.set(14 - i, 8, bit(i as u32));
        }
        for i in 0..8 {
            self.set(self.size - 1 - i, 8, bit(i as u32));
        }
        for i in 8..15 {
            self.set(8, self.size - 15 + i, bit(i as u32));
        }
        self.set(8, self.size - 8, true);
    }

    fn draw_codewords(&mut self, data: &[u8]) {
        let mut i = 0usize;
        let mut right = self.size as isize - 1;
        while right >= 1 {
            if right == 6 {
                right = 5;
            }
            for vert in 0..self.size {
                for j in 0..2isize {
                    let x = (right - j) as usize;
                    let upward = ((right + 1) & 2) == 0;
                    let y = if upward { self.size - 1 - vert } else { vert };
                    if !self.function[y][x] && i < data.len() * 8 {
                        self.modules[y][x] = ((data[i >> 3] >> (7 - (i & 7))) & 1) != 0;
                        i += 1;
                    }
                }
            }
            right -= 2;
        }
    }

    fn apply_mask(&mut self, mask: usize) {
        for y in 0..self.size {
            for x in 0..self.size {
                if !self.function[y][x] && mask_bit(mask, x, y) {
                    self.modules[y][x] = !self.modules[y][x];
                }
            }
        }
    }

    fn penalty(&self) -> i64 {
        let mut score: i64 = 0;
        let mut col = vec![false; self.size];
        for a in 0..self.size {
            for b in 0..self.size {
                col[b] = self.modules[b][a];
            }
            score += 40 * (finder_like(&self.modules[a]) + finder_like(&col));
        }
        for pass in 0..2 {
            for a in 0..self.size {
                let mut run = 0i64;
                let mut prev = false;
                for b in 0..self.size {
                    let cur = if pass == 1 {
                        self.modules[b][a]
                    } else {
                        self.modules[a][b]
                    };
                    if b > 0 && cur == prev {
                        run += 1;
                        if run == 5 {
                            score += 3;
                        } else if run > 5 {
                            score += 1;
                        }
                    } else {
                        run = 1;
                    }
                    prev = cur;
                }
            }
        }
        let mut dark = 0i64;
        for y in 0..self.size {
            for x in 0..self.size {
                let c = self.modules[y][x];
                if c {
                    dark += 1;
                }
                if x + 1 < self.size
                    && y + 1 < self.size
                    && c == self.modules[y][x + 1]
                    && c == self.modules[y + 1][x]
                    && c == self.modules[y + 1][x + 1]
                {
                    score += 3;
                }
            }
        }
        let total = (self.size * self.size) as i64;
        let k = ((dark * 20 - total * 10).abs() + total - 1) / total - 1;
        score + k.max(0) * 10
    }
}

fn mask_bit(mask: usize, x: usize, y: usize) -> bool {
    match mask {
        0 => (x + y).is_multiple_of(2),
        1 => y.is_multiple_of(2),
        2 => x.is_multiple_of(3),
        3 => (x + y).is_multiple_of(3),
        4 => (x / 3 + y / 2).is_multiple_of(2),
        5 => ((x * y) % 2 + (x * y) % 3) == 0,
        6 => ((x * y) % 2 + (x * y) % 3).is_multiple_of(2),
        _ => ((x + y) % 2 + (x * y) % 3).is_multiple_of(2),
    }
}

fn finder_like(line: &[bool]) -> i64 {
    let mut padded = Vec::with_capacity(line.len() + 8);
    padded.extend_from_slice(&[false; 4]);
    padded.extend_from_slice(line);
    padded.extend_from_slice(&[false; 4]);
    const PATS: [[bool; 11]; 2] = [
        [
            true, false, true, true, true, false, true, false, false, false, false,
        ],
        [
            false, false, false, false, true, false, true, true, true, false, true,
        ],
    ];
    let mut count = 0i64;
    for win in padded.windows(11) {
        if PATS.iter().any(|p| p == win) {
            count += 1;
        }
    }
    count
}
