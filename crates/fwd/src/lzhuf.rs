//! LZHUF compression, as used by FBB B1/B2 compressed forwarding.
//!
//! The algorithm by Haruyasu Yoshizaki, after Haruhiko Okumura's LZARI (1988),
//! published into the public domain. It's LZSS over a 4,096-byte ring buffer
//! (matches of 3 to 60 bytes), with literals and match lengths coded by an
//! adaptive Huffman tree of 314 symbols. The upper six bits of a match position
//! use a fixed prefix code and the lower six are sent as is.
//!
//! The stream starts with the uncompressed length as four little-endian bytes.
//!
//! Compatibility rests on the decoder and the adaptive model matching the
//! reference exactly. Which matches the encoder picks is free, within one
//! limit: JNOS decodes with a 2,048-byte ring, so no match reaches further
//! back than [`MAX_DISTANCE`]. This encoder finds matches with hash chains.

const N: usize = 4096;
const F: usize = 60;
const THRESHOLD: usize = 2;
const N_CHAR: usize = 256 - THRESHOLD + F;
const T: usize = N_CHAR * 2 - 1;
const R: usize = T - 1;
const MAX_FREQ: u32 = 0x8000;

/// The ring JNOS decodes B1 with: 2,048 bytes, not the reference's 4,096.
/// Observed 2026-12-22 against JNOS 2.0r-rc: a match 2,252 bytes back came
/// out as the bytes a 2,048-byte ring held there, and every match within
/// 1,990 bytes came out right.
const JNOS_RING: usize = 2048;

/// How far back a match may reach: the most a reference encoder with JNOS's
/// ring would use (its size less the lookahead). Streams within it decode
/// the same with either ring, so the decoder keeps the reference's.
const MAX_DISTANCE: usize = JNOS_RING - F;

/// Code lengths for the upper six bits of a position, by value. The codes are
/// the canonical prefix code for these lengths.
const P_LEN: [u8; 64] = [
    3, 4, 4, 4, 5, 5, 5, 5, 5, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
];

/// The canonical codes for `P_LEN`, left-aligned in a byte.
fn p_codes() -> [u8; 64] {
    let mut out = [0u8; 64];
    let mut code: u32 = 0;
    for (i, &len) in P_LEN.iter().enumerate() {
        out[i] = code as u8;
        code += 1 << (8 - len);
    }
    out
}

/// For decoding: the position value and code length for each leading byte.
fn d_tables() -> ([u8; 256], [u8; 256]) {
    let codes = p_codes();
    let (mut d_code, mut d_len) = ([0u8; 256], [0u8; 256]);
    for i in 0..64 {
        let start = usize::from(codes[i]);
        for v in start..start + (1 << (8 - P_LEN[i])) {
            d_code[v] = i as u8;
            d_len[v] = P_LEN[i];
        }
    }
    (d_code, d_len)
}

/// The adaptive Huffman tree, shared by the encoder and the decoder.
struct Huff {
    freq: Vec<u32>,
    prnt: Vec<usize>,
    son: Vec<usize>,
}

impl Huff {
    fn new() -> Self {
        let mut h = Self { freq: vec![0; T + 1], prnt: vec![0; T + N_CHAR], son: vec![0; T] };
        for i in 0..N_CHAR {
            h.freq[i] = 1;
            h.son[i] = i + T;
            h.prnt[i + T] = i;
        }
        let (mut i, mut j) = (0, N_CHAR);
        while j <= R {
            h.freq[j] = h.freq[i] + h.freq[i + 1];
            h.son[j] = i;
            h.prnt[i] = j;
            h.prnt[i + 1] = j;
            i += 2;
            j += 1;
        }
        h.freq[T] = 0xffff;
        h.prnt[R] = 0;
        h
    }

    /// Halves the frequencies and rebuilds the tree when the root saturates.
    fn reconst(&mut self) {
        let mut j = 0;
        for i in 0..T {
            if self.son[i] >= T {
                self.freq[j] = self.freq[i].div_ceil(2);
                self.son[j] = self.son[i];
                j += 1;
            }
        }
        let (mut i, mut j) = (0, N_CHAR);
        while j < T {
            let f = self.freq[i] + self.freq[i + 1];
            self.freq[j] = f;
            let mut k = j - 1;
            while f < self.freq[k] {
                k -= 1;
            }
            k += 1;
            self.freq.copy_within(k..j, k + 1);
            self.freq[k] = f;
            self.son.copy_within(k..j, k + 1);
            self.son[k] = i;
            i += 2;
            j += 1;
        }
        for i in 0..T {
            let k = self.son[i];
            if k >= T {
                self.prnt[k] = i;
            } else {
                self.prnt[k] = i;
                self.prnt[k + 1] = i;
            }
        }
    }

    /// Counts symbol `c` and restores the sibling order.
    fn update(&mut self, c: usize) {
        if self.freq[R] == MAX_FREQ {
            self.reconst();
        }
        let mut c = self.prnt[c + T];
        loop {
            self.freq[c] += 1;
            let k = self.freq[c];
            let mut l = c + 1;
            if k > self.freq[l] {
                loop {
                    l += 1;
                    if k <= self.freq[l] {
                        break;
                    }
                }
                l -= 1;
                self.freq[c] = self.freq[l];
                self.freq[l] = k;
                let i = self.son[c];
                self.prnt[i] = l;
                if i < T {
                    self.prnt[i + 1] = l;
                }
                let j = self.son[l];
                self.son[l] = i;
                self.prnt[j] = c;
                if j < T {
                    self.prnt[j + 1] = c;
                }
                self.son[c] = j;
                c = l;
            }
            c = self.prnt[c];
            if c == 0 {
                break;
            }
        }
    }
}

struct BitWriter {
    out: Vec<u8>,
    buf: u32,
    len: u32,
}

impl BitWriter {
    /// Writes the top `n` bits of the 16-bit `code`.
    fn put(&mut self, n: u32, code: u32) {
        for b in 0..n {
            let bit = (code >> (15 - b)) & 1;
            self.buf = (self.buf << 1) | bit;
            self.len += 1;
            if self.len == 8 {
                self.out.push(self.buf as u8);
                self.buf = 0;
                self.len = 0;
            }
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.len > 0 {
            self.out.push((self.buf << (8 - self.len)) as u8);
        }
        self.out
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit: u32,
}

impl BitReader<'_> {
    /// The next bit; past the end, zeros (as the reference does).
    fn bit(&mut self) -> usize {
        let byte = self.data.get(self.pos).copied().unwrap_or(0);
        let v = (byte >> (7 - self.bit)) & 1;
        self.bit += 1;
        if self.bit == 8 {
            self.bit = 0;
            self.pos += 1;
        }
        usize::from(v)
    }

    fn byte(&mut self) -> usize {
        (0..8).fold(0, |acc, _| (acc << 1) | self.bit())
    }
}

/// Compresses `data`: four-byte little-endian length, then the coded stream.
pub fn compress(data: &[u8]) -> Vec<u8> {
    let mut w = BitWriter { out: Vec::with_capacity(data.len() / 2 + 8), buf: 0, len: 0 };
    w.out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    if data.is_empty() {
        return w.finish();
    }
    let codes = p_codes();
    let mut h = Huff::new();

    // Matches are found in the input itself, at most MAX_DISTANCE back, and
    // a match may run into the lookahead (the decoder copies byte by byte, so
    // overlapping is fine).
    const HASH: usize = 1 << 13;
    let hash = |i: usize| -> usize {
        ((usize::from(data[i]) << 10) ^ (usize::from(data[i + 1]) << 5) ^ usize::from(data[i + 2]))
            & (HASH - 1)
    };
    let mut head = vec![usize::MAX; HASH];
    let mut prev = vec![usize::MAX; data.len()];
    let window = MAX_DISTANCE;

    let mut pos = 0;
    while pos < data.len() {
        let mut best_len = 0;
        let mut best_dist = 0;
        let max = (data.len() - pos).min(F);
        if max > THRESHOLD {
            let mut cand = head[hash(pos)];
            let mut chain = 0;
            while cand != usize::MAX && pos - cand <= window && chain < 256 {
                let mut l = 0;
                while l < max && data[cand + l] == data[pos + l] {
                    l += 1;
                }
                if l > best_len {
                    best_len = l;
                    best_dist = pos - cand;
                    if l == max {
                        break;
                    }
                }
                cand = prev[cand];
                chain += 1;
            }
        }
        let step = if best_len > THRESHOLD {
            let c = 255 - THRESHOLD + best_len;
            encode_char(&mut w, &mut h, c);
            // The reference's position value is (distance - 1).
            let p = best_dist - 1;
            let i = p >> 6;
            w.put(u32::from(P_LEN[i]), u32::from(codes[i]) << 8);
            w.put(6, ((p & 0x3f) as u32) << 10);
            best_len
        } else {
            encode_char(&mut w, &mut h, usize::from(data[pos]));
            1
        };
        // Index every position just consumed that has three bytes to hash.
        let end = (pos + step).min(data.len().saturating_sub(2));
        for (i, slot) in prev.iter_mut().enumerate().take(end).skip(pos) {
            let hv = hash(i);
            *slot = head[hv];
            head[hv] = i;
        }
        pos += step;
    }
    w.finish()
}

fn encode_char(w: &mut BitWriter, h: &mut Huff, c: usize) {
    let mut code: u32 = 0;
    let mut len = 0;
    let mut k = h.prnt[c + T];
    loop {
        code >>= 1;
        if k & 1 != 0 {
            code += 0x8000;
        }
        len += 1;
        k = h.prnt[k];
        if k == R {
            break;
        }
    }
    w.put(len, code);
    h.update(c);
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LzhufError {
    #[error("compressed data too short")]
    TooShort,
    #[error("declared length {0} is implausible")]
    BadLength(u32),
}

/// Decompresses a stream made by [`compress`] or a compatible encoder.
/// `max_len` bounds the declared length, so hostile input can't allocate
/// without limit.
pub fn decompress(data: &[u8], max_len: usize) -> Result<Vec<u8>, LzhufError> {
    decode(data, max_len, N)
}

/// The decoder, with a ring of `ring` bytes (a power of two, more than `F`).
fn decode(data: &[u8], max_len: usize, ring_len: usize) -> Result<Vec<u8>, LzhufError> {
    let header: [u8; 4] =
        data.get(..4).ok_or(LzhufError::TooShort)?.try_into().map_err(|_| LzhufError::TooShort)?;
    let size = u32::from_le_bytes(header);
    if size as usize > max_len {
        return Err(LzhufError::BadLength(size));
    }
    let size = size as usize;
    let mut out = Vec::with_capacity(size);
    if size == 0 {
        return Ok(out);
    }
    let (d_code, d_len) = d_tables();
    let mut h = Huff::new();
    let mask = ring_len - 1;
    let mut ring = vec![0u8; ring_len];
    ring[..ring_len - F].fill(b' ');
    let mut r = ring_len - F;
    let mut bits = BitReader { data: &data[4..], pos: 0, bit: 0 };
    // Past the end the reader yields zeros, so a truncated stream still
    // terminates: every symbol produces at least one byte.
    while out.len() < size {
        let mut c = h.son[R];
        while c < T {
            c += bits.bit();
            c = h.son[c];
        }
        c -= T;
        h.update(c);
        if c < 256 {
            out.push(c as u8);
            ring[r] = c as u8;
            r = (r + 1) & mask;
        } else {
            let first = bits.byte();
            let mut i = first;
            let upper = usize::from(d_code[first]) << 6;
            for _ in 0..usize::from(d_len[first]).saturating_sub(2) {
                i = (i << 1) + bits.bit();
            }
            let p = upper | (i & 0x3f);
            let start = (r + N - p - 1) & mask;
            let len = c - 255 + THRESHOLD;
            for k in 0..len {
                if out.len() == size {
                    break;
                }
                let b = ring[(start + k) & mask];
                out.push(b);
                ring[r] = b;
                r = (r + 1) & mask;
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(data: &[u8]) {
        let c = compress(data);
        let d = decompress(&c, 1 << 24).unwrap();
        assert_eq!(d, data, "round trip of {} bytes", data.len());
    }

    #[test]
    fn position_code_is_a_complete_prefix_code() {
        let (d_code, d_len) = d_tables();
        // Every leading byte maps to a position, and the code fills the space.
        assert!(d_len.iter().all(|&l| (3..=8).contains(&l)));
        let kraft: f64 = P_LEN.iter().map(|&l| 2f64.powi(-i32::from(l))).sum();
        assert!((kraft - 1.0).abs() < 1e-12);
        assert_eq!(p_codes()[..6], [0x00, 0x20, 0x30, 0x40, 0x50, 0x58]);
        assert_eq!(d_code[0xff], 63);
    }

    #[test]
    fn round_trips() {
        round_trip(b"");
        round_trip(b"a");
        round_trip(b"Hello, world!\r\n");
        round_trip(&b"R:261220/2005z @:Q1ABC.#NYC.NY.USA.NOAM\r\n".repeat(200));
        // Longer than the window, with distant repeats.
        let text: Vec<u8> = (0..20_000u32)
            .map(|i| b"abcdefghij klmnop\r\n"[(i as usize * 7 + i as usize / 97) % 19])
            .collect();
        round_trip(&text);
        // Every byte value, and long runs (the adaptive tree rebuilds).
        let mut bin: Vec<u8> = (0..=255u8).cycle().take(70_000).collect();
        bin.extend(std::iter::repeat_n(0u8, 50_000));
        round_trip(&bin);
    }

    #[test]
    fn compresses_text() {
        let text = b"The quick brown fox jumps over the lazy dog. ".repeat(100);
        let c = compress(&text);
        assert!(c.len() < text.len() / 5, "{} -> {}", text.len(), c.len());
    }

    /// A small deterministic generator, so the tests need no dependency.
    fn noise(seed: u64, n: usize, alphabet: u8) -> Vec<u8> {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x % u64::from(alphabet)) as u8
            })
            .collect()
    }

    #[test]
    fn many_random_round_trips_and_no_panics_on_garbage() {
        for seed in 0..200u64 {
            let len = (seed as usize * 37) % 9000;
            // Small alphabets make long matches; large ones make literals.
            let alphabet = [2u8, 4, 26, 255][seed as usize % 4];
            round_trip(&noise(seed, len, alphabet));
            let mut g = ((seed as u32 * 13) % 3000).to_le_bytes().to_vec();
            g.extend(noise(seed + 1000, (seed as usize * 11) % 700, 255));
            let _ = decompress(&g, 1 << 16);
        }
    }

    /// JNOS decodes with a 2,048-byte ring, so what this encoder makes must
    /// decode the same that way. Before matches were limited, a long message
    /// came out right here and wrong at JNOS from its first match more than
    /// 2,048 bytes back.
    #[test]
    fn decodes_the_same_with_jnos_ring() {
        // Like the message that showed it: lines of hex digits, 4 KB.
        let hex: Vec<u8> =
            noise(7, 4400, 16).iter().map(|&n| b"0123456789abcdef"[usize::from(n)]).collect();
        let lines: Vec<u8> = hex.chunks(70).flat_map(|l| [l, b"\r\n"].concat()).collect();
        let distant: Vec<u8> = (0..20_000u32)
            .map(|i| b"abcdefghij klmnop\r\n"[(i as usize * 7 + i as usize / 97) % 19])
            .collect();
        for data in [lines, distant, noise(3, 30_000, 26), noise(4, 9000, 4)] {
            let c = compress(&data);
            assert_eq!(decode(&c, 1 << 24, JNOS_RING).unwrap(), data, "{} bytes", data.len());
        }
    }

    #[test]
    fn bad_input_is_an_error_not_a_panic() {
        assert_eq!(decompress(b"ab", 100), Err(LzhufError::TooShort));
        assert_eq!(
            decompress(&[0xff, 0xff, 0xff, 0x7f], 1000),
            Err(LzhufError::BadLength(0x7fffffff))
        );
        // Garbage after a sane header decodes to something without panicking.
        let mut g = 500u32.to_le_bytes().to_vec();
        g.extend((0..300u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8));
        assert_eq!(decompress(&g, 1000).unwrap().len(), 500);
    }
}
