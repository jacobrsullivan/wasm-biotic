#![forbid(unsafe_code)]

//! Self-contained `#![no_std]` FIPS 180-4 SHA-256 / SHA-512 and strict RFC 8032
//! Ed25519 signature verification for the Wasm-Biotic `closure-evaluator`
//! component. Keeping these primitives pure and dependency-free avoids modifying
//! `components/Cargo.lock`.

use alloc::string::String;

const MASK51: u64 = (1u64 << 51) - 1;

const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

const SHA512_IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const SHA512_K: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

/// Computes the FIPS 180-4 SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut state = SHA256_IV;
    let mut chunks = bytes.chunks_exact(64);
    for block in &mut chunks {
        let mut exact = [0u8; 64];
        exact.copy_from_slice(block);
        sha256_compress(&mut state, &exact);
    }
    let rem = chunks.remainder();
    let bit_len = (bytes.len() as u64) * 8;
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    if rem.len() < 56 {
        pad[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let mut first = [0u8; 64];
        first.copy_from_slice(&pad[..64]);
        sha256_compress(&mut state, &first);
    } else {
        pad[120..128].copy_from_slice(&bit_len.to_be_bytes());
        let mut first = [0u8; 64];
        let mut second = [0u8; 64];
        first.copy_from_slice(&pad[..64]);
        second.copy_from_slice(&pad[64..128]);
        sha256_compress(&mut state, &first);
        sha256_compress(&mut state, &second);
    }
    let mut out = [0u8; 32];
    for (index, word) in state.iter().enumerate() {
        out[index * 4..(index + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Encodes `bytes` as lower-case hexadecimal.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Computes the lower-case SHA-256 hex digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    encode_hex(&sha256(bytes))
}

/// Decodes an exact-length lower-case hexadecimal string into `[u8; N]`.
pub fn decode_hex_exact<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 {
        return None;
    }
    let raw = value.as_bytes();
    let mut out = [0u8; N];
    for (slot, index) in out.iter_mut().zip((0..raw.len()).step_by(2)) {
        let high = decode_lower_nibble(raw[index])?;
        let low = decode_lower_nibble(raw[index + 1])?;
        *slot = (high << 4) | low;
    }
    Some(out)
}

const fn decode_lower_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for index in 0..16 {
        let base = index * 4;
        w[index] = u32::from_be_bytes([
            block[base],
            block[base + 1],
            block[base + 2],
            block[base + 3],
        ]);
    }
    for index in 16..64 {
        let s0 =
            w[index - 15].rotate_right(7) ^ w[index - 15].rotate_right(18) ^ (w[index - 15] >> 3);
        let s1 =
            w[index - 2].rotate_right(17) ^ w[index - 2].rotate_right(19) ^ (w[index - 2] >> 10);
        w[index] = w[index - 16]
            .wrapping_add(s0)
            .wrapping_add(w[index - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for index in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[index])
            .wrapping_add(w[index]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Incremental FIPS 180-4 SHA-512 state.
#[derive(Clone)]
pub struct Sha512 {
    state: [u64; 8],
    buffer: [u8; 128],
    buffered: usize,
    total_bytes: u128,
}

impl Sha512 {
    /// Creates an empty SHA-512 hasher.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: SHA512_IV,
            buffer: [0u8; 128],
            buffered: 0,
            total_bytes: 0,
        }
    }

    /// Absorbs `data` into the SHA-512 state.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u128);
        if self.buffered > 0 {
            let take = (128 - self.buffered).min(data.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered == 128 {
                sha512_compress(&mut self.state, &self.buffer);
                self.buffered = 0;
            }
        }
        let mut chunks = data.chunks_exact(128);
        for block in &mut chunks {
            let mut exact = [0u8; 128];
            exact.copy_from_slice(block);
            sha512_compress(&mut self.state, &exact);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            self.buffer[..rem.len()].copy_from_slice(rem);
            self.buffered = rem.len();
        }
    }

    /// Finalizes the SHA-512 digest.
    #[must_use]
    pub fn finalize(mut self) -> [u8; 64] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buffer[self.buffered] = 0x80;
        for slot in &mut self.buffer[self.buffered + 1..] {
            *slot = 0;
        }
        if self.buffered >= 112 {
            sha512_compress(&mut self.state, &self.buffer);
            self.buffer = [0u8; 128];
        }
        self.buffer[112..128].copy_from_slice(&bit_len.to_be_bytes());
        sha512_compress(&mut self.state, &self.buffer);
        let mut out = [0u8; 64];
        for (index, word) in self.state.iter().enumerate() {
            out[index * 8..(index + 1) * 8].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn sha512_compress(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    for index in 0..16 {
        let base = index * 8;
        w[index] = u64::from_be_bytes([
            block[base],
            block[base + 1],
            block[base + 2],
            block[base + 3],
            block[base + 4],
            block[base + 5],
            block[base + 6],
            block[base + 7],
        ]);
    }
    for index in 16..80 {
        let s0 =
            w[index - 15].rotate_right(1) ^ w[index - 15].rotate_right(8) ^ (w[index - 15] >> 7);
        let s1 =
            w[index - 2].rotate_right(19) ^ w[index - 2].rotate_right(61) ^ (w[index - 2] >> 6);
        w[index] = w[index - 16]
            .wrapping_add(s0)
            .wrapping_add(w[index - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for index in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA512_K[index])
            .wrapping_add(w[index]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[derive(Clone, Copy, Debug)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    const fn from_u64(value: u64) -> Self {
        Self([value & MASK51, value >> 51, 0, 0, 0])
    }

    #[inline(always)]
    const fn reduce(self) -> Self {
        let mut h0 = self.0[0];
        let mut h1 = self.0[1];
        let mut h2 = self.0[2];
        let mut h3 = self.0[3];
        let mut h4 = self.0[4];

        h1 += h0 >> 51;
        h0 &= MASK51;
        h2 += h1 >> 51;
        h1 &= MASK51;
        h3 += h2 >> 51;
        h2 &= MASK51;
        h4 += h3 >> 51;
        h3 &= MASK51;
        h0 += (h4 >> 51) * 19;
        h4 &= MASK51;
        h1 += h0 >> 51;
        h0 &= MASK51;

        Self([h0, h1, h2, h3, h4])
    }

    fn canonical_limbs(self) -> [u64; 5] {
        let mut h = self.reduce().reduce().0;
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;
        h[0] += 19 * q;
        let c0 = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c0;
        let c1 = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c1;
        let c2 = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c2;
        let c3 = h[3] >> 51;
        h[3] &= MASK51;
        h[4] = (h[4] + c3) & MASK51;
        h
    }

    fn to_bytes(self) -> [u8; 32] {
        let h = self.canonical_limbs();
        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    fn from_canonical_bytes(bytes: &[u8; 32]) -> Option<(Self, u8)> {
        let sign = bytes[31] >> 7;
        let mut cleared = *bytes;
        cleared[31] &= 0x7f;
        let w0 = u64::from_le_bytes([
            cleared[0], cleared[1], cleared[2], cleared[3], cleared[4], cleared[5], cleared[6],
            cleared[7],
        ]);
        let w1 = u64::from_le_bytes([
            cleared[8],
            cleared[9],
            cleared[10],
            cleared[11],
            cleared[12],
            cleared[13],
            cleared[14],
            cleared[15],
        ]);
        let w2 = u64::from_le_bytes([
            cleared[16],
            cleared[17],
            cleared[18],
            cleared[19],
            cleared[20],
            cleared[21],
            cleared[22],
            cleared[23],
        ]);
        let w3 = u64::from_le_bytes([
            cleared[24],
            cleared[25],
            cleared[26],
            cleared[27],
            cleared[28],
            cleared[29],
            cleared[30],
            cleared[31],
        ]);
        let element = Self([
            w0 & MASK51,
            ((w0 >> 51) | (w1 << 13)) & MASK51,
            ((w1 >> 38) | (w2 << 26)) & MASK51,
            ((w2 >> 25) | (w3 << 39)) & MASK51,
            (w3 >> 12) & MASK51,
        ]);
        if element.to_bytes() != cleared {
            return None;
        }
        Some((element, sign))
    }

    fn is_zero(self) -> bool {
        self.to_bytes() == [0u8; 32]
    }

    fn is_odd(self) -> u8 {
        self.to_bytes()[0] & 1
    }

    fn eq_mod_p(self, other: Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }

    fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
        .reduce()
    }

    fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    #[inline(always)]
    fn sub(self, rhs: Self) -> Self {
        // Add 4*p before subtracting so every limb remains strictly positive even if rhs limb is 2^51.
        const FOUR_P0: u64 = 4 * ((1u64 << 51) - 19);
        const FOUR_P: u64 = 4 * ((1u64 << 51) - 1);
        Self([
            self.0[0] + FOUR_P0 - rhs.0[0],
            self.0[1] + FOUR_P - rhs.0[1],
            self.0[2] + FOUR_P - rhs.0[2],
            self.0[3] + FOUR_P - rhs.0[3],
            self.0[4] + FOUR_P - rhs.0[4],
        ])
        .reduce()
    }

    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        let a = self.0;
        let b = rhs.0;
        let b1_19 = b[1] * 19;
        let b2_19 = b[2] * 19;
        let b3_19 = b[3] * 19;
        let b4_19 = b[4] * 19;

        let (p00_l, p00_h) = mul51_split(a[0], b[0]);
        let (p14_l, p14_h) = mul51_split(a[1], b4_19);
        let (p23_l, p23_h) = mul51_split(a[2], b3_19);
        let (p32_l, p32_h) = mul51_split(a[3], b2_19);
        let (p41_l, p41_h) = mul51_split(a[4], b1_19);
        let l0 = p00_l + p14_l + p23_l + p32_l + p41_l;
        let h0 = p00_h + p14_h + p23_h + p32_h + p41_h;

        let (p01_l, p01_h) = mul51_split(a[0], b[1]);
        let (p10_l, p10_h) = mul51_split(a[1], b[0]);
        let (p24_l, p24_h) = mul51_split(a[2], b4_19);
        let (p33_l, p33_h) = mul51_split(a[3], b3_19);
        let (p42_l, p42_h) = mul51_split(a[4], b2_19);
        let l1 = p01_l + p10_l + p24_l + p33_l + p42_l;
        let h1 = p01_h + p10_h + p24_h + p33_h + p42_h;

        let (p02_l, p02_h) = mul51_split(a[0], b[2]);
        let (p11_l, p11_h) = mul51_split(a[1], b[1]);
        let (p20_l, p20_h) = mul51_split(a[2], b[0]);
        let (p34_l, p34_h) = mul51_split(a[3], b4_19);
        let (p43_l, p43_h) = mul51_split(a[4], b3_19);
        let l2 = p02_l + p11_l + p20_l + p34_l + p43_l;
        let h2 = p02_h + p11_h + p20_h + p34_h + p43_h;

        let (p03_l, p03_h) = mul51_split(a[0], b[3]);
        let (p12_l, p12_h) = mul51_split(a[1], b[2]);
        let (p21_l, p21_h) = mul51_split(a[2], b[1]);
        let (p30_l, p30_h) = mul51_split(a[3], b[0]);
        let (p44_l, p44_h) = mul51_split(a[4], b4_19);
        let l3 = p03_l + p12_l + p21_l + p30_l + p44_l;
        let h3 = p03_h + p12_h + p21_h + p30_h + p44_h;

        let (p04_l, p04_h) = mul51_split(a[0], b[4]);
        let (p13_l, p13_h) = mul51_split(a[1], b[3]);
        let (p22_l, p22_h) = mul51_split(a[2], b[2]);
        let (p31_l, p31_h) = mul51_split(a[3], b[1]);
        let (p40_l, p40_h) = mul51_split(a[4], b[0]);
        let l4 = p04_l + p13_l + p22_l + p31_l + p40_l;
        let h4 = p04_h + p13_h + p22_h + p31_h + p40_h;

        finalize_51_accum(l0, h0, l1, h1, l2, h2, l3, h3, l4, h4)
    }

    #[inline(always)]
    fn square(self) -> Self {
        let a = self.0;
        let a0_2 = a[0] * 2;
        let a1_2 = a[1] * 2;
        let a1_38 = a[1] * 38;
        let a2_38 = a[2] * 38;
        let a3_19 = a[3] * 19;
        let a3_38 = a[3] * 38;
        let a4_19 = a[4] * 19;
        let a4_38 = a[4] * 38;

        let (s00_l, s00_h) = mul51_split(a[0], a[0]);
        let (s14_l, s14_h) = mul51_split(a[4], a1_38);
        let (s23_l, s23_h) = mul51_split(a[2], a3_38);
        let l0 = s00_l + s14_l + s23_l;
        let h0 = s00_h + s14_h + s23_h;

        let (s01_l, s01_h) = mul51_split(a0_2, a[1]);
        let (s24_l, s24_h) = mul51_split(a[2], a4_38);
        let (s33_l, s33_h) = mul51_split(a[3], a3_19);
        let l1 = s01_l + s24_l + s33_l;
        let h1 = s01_h + s24_h + s33_h;

        let (s02_l, s02_h) = mul51_split(a0_2, a[2]);
        let (s11_l, s11_h) = mul51_split(a[1], a[1]);
        let (s34_l, s34_h) = mul51_split(a[3], a4_38);
        let l2 = s02_l + s11_l + s34_l;
        let h2 = s02_h + s11_h + s34_h;

        let (s03_l, s03_h) = mul51_split(a0_2, a[3]);
        let (s12_l, s12_h) = mul51_split(a1_2, a[2]);
        let (s44_l, s44_h) = mul51_split(a[4], a4_19);
        let l3 = s03_l + s12_l + s44_l;
        let h3 = s03_h + s12_h + s44_h;

        let (s04_l, s04_h) = mul51_split(a0_2, a[4]);
        let (s13_l, s13_h) = mul51_split(a1_2, a[3]);
        let (s22_l, s22_h) = mul51_split(a[2], a[2]);
        let l4 = s04_l + s13_l + s22_l;
        let h4 = s04_h + s13_h + s22_h;

        finalize_51_accum(l0, h0, l1, h1, l2, h2, l3, h3, l4, h4)
    }

    #[inline(always)]
    fn square_n(mut self, count: u32) -> Self {
        let mut i = 0;
        while i < count {
            self = self.square();
            i += 1;
        }
        self
    }

    fn pow_2_250_minus_1_and_11(self) -> (Self, Self) {
        let z2 = self.square();
        let z9 = z2.square_n(2).mul(self);
        let z11 = z9.mul(z2);
        let z_5_0 = z11.square().mul(z9);
        let z_10_0 = z_5_0.square_n(5).mul(z_5_0);
        let z_20_0 = z_10_0.square_n(10).mul(z_10_0);
        let z_40_0 = z_20_0.square_n(20).mul(z_20_0);
        let z_50_0 = z_40_0.square_n(10).mul(z_10_0);
        let z_100_0 = z_50_0.square_n(50).mul(z_50_0);
        let z_200_0 = z_100_0.square_n(100).mul(z_100_0);
        let z_250_0 = z_200_0.square_n(50).mul(z_50_0);
        (z_250_0, z11)
    }

    #[cfg(test)]
    fn pow_le_bytes(self, exponent_le: &[u8; 32]) -> Self {
        let mut result = Self::ONE;
        let mut base = self;
        for byte in exponent_le {
            for bit in 0..8 {
                if (byte >> bit) & 1 == 1 {
                    result = result.mul(base);
                }
                base = base.square();
            }
        }
        result
    }

    fn invert(self) -> Self {
        // p - 2 = 2^255 - 21 = (2^250 - 1) * 32 + 11
        let (z_250_0, z11) = self.pow_2_250_minus_1_and_11();
        z_250_0.square_n(5).mul(z11)
    }
}

#[inline(always)]
const fn widening_mul_u64(a: u64, b: u64) -> (u64, u64) {
    let a_lo = a & 0xffff_ffff;
    let a_hi = a >> 32;
    let b_lo = b & 0xffff_ffff;
    let b_hi = b >> 32;

    let p0 = a_lo * b_lo;
    let p1 = a_lo * b_hi;
    let p2 = a_hi * b_lo;
    let p3 = a_hi * b_hi;

    let mid = (p0 >> 32) + (p1 & 0xffff_ffff) + (p2 & 0xffff_ffff);
    let lo = (p0 & 0xffff_ffff) | ((mid & 0xffff_ffff) << 32);
    let hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
    (lo, hi)
}

#[inline(always)]
const fn mul51_split(a: u64, b: u64) -> (u64, u64) {
    let (lo, hi) = widening_mul_u64(a, b);
    (lo & MASK51, (lo >> 51) | (hi << 13))
}

#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn finalize_51_accum(
    mut l0: u64,
    h0: u64,
    mut l1: u64,
    h1: u64,
    mut l2: u64,
    h2: u64,
    mut l3: u64,
    h3: u64,
    mut l4: u64,
    h4: u64,
) -> Fe {
    let c0 = h0 + (l0 >> 51);
    l0 &= MASK51;
    let mut l1_acc = l1 + (c0 & MASK51);
    let mut h1_acc = h1 + (c0 >> 51);

    let c1 = h1_acc + (l1_acc >> 51);
    l1 = l1_acc & MASK51;
    let mut l2_acc = l2 + (c1 & MASK51);
    let mut h2_acc = h2 + (c1 >> 51);

    let c2 = h2_acc + (l2_acc >> 51);
    l2 = l2_acc & MASK51;
    let mut l3_acc = l3 + (c2 & MASK51);
    let mut h3_acc = h3 + (c2 >> 51);

    let c3 = h3_acc + (l3_acc >> 51);
    l3 = l3_acc & MASK51;
    let l4_acc = l4 + (c3 & MASK51);
    let h4_acc = h4 + (c3 >> 51);

    let c4 = h4_acc + (l4_acc >> 51);
    l4 = l4_acc & MASK51;
    let (r_lo, r_hi) = mul51_split(c4, 19);
    l0 += r_lo;
    let c0_again = r_hi + (l0 >> 51);
    l0 &= MASK51;
    l1_acc = l1 + (c0_again & MASK51);
    h1_acc = c0_again >> 51;
    let c1_again = h1_acc + (l1_acc >> 51);
    l1 = l1_acc & MASK51;
    l2_acc = l2 + c1_again;
    h2_acc = l2_acc >> 51;
    l2 = l2_acc & MASK51;
    l3_acc = l3 + h2_acc;
    h3_acc = l3_acc >> 51;
    l3 = l3_acc & MASK51;
    l4 += h3_acc;

    Fe([l0, l1, l2, l3, l4]).reduce()
}

const CURVE_D: Fe = Fe([
    0x34dca135978a3,
    0x1a8283b156ebd,
    0x5e7a26001c029,
    0x739c663a03cbb,
    0x52036cee2b6ff,
]);

const TWO_CURVE_D: Fe = Fe([
    0x69b9426b2f159,
    0x35050762add7a,
    0x3cf44c0038052,
    0x6738cc7407977,
    0x2406d9dc56dff,
]);

const SQRT_M1: Fe = Fe([
    0x61b274a0ea0b0,
    0x0d5a5fc8f189d,
    0x7ef5e9cbd0c60,
    0x78595a6804c9e,
    0x2b8324804fc1d,
]);

const BASEPOINT: ExtendedPoint = ExtendedPoint {
    x: Fe([
        0x62d608f25d51a,
        0x412a4b4f6592a,
        0x75b7171a4b31d,
        0x1ff60527118fe,
        0x216936d3cd6e5,
    ]),
    y: Fe([
        0x6666666666658,
        0x4cccccccccccc,
        0x1999999999999,
        0x3333333333333,
        0x6666666666666,
    ]),
    z: Fe::ONE,
    t: Fe([
        0x68ab3a5b7dda3,
        0x00eea2a5eadbb,
        0x2af8df483c27e,
        0x332b375274732,
        0x67875f0fd78b7,
    ]),
};

fn pow_p_minus_5_div_8(value: Fe) -> Fe {
    // (p - 5) / 8 = 2^252 - 3 = (2^250 - 1) * 4 + 1
    let (z_250_0, _) = value.pow_2_250_minus_1_and_11();
    z_250_0.square_n(2).mul(value)
}

#[derive(Clone, Copy, Debug)]
struct ExtendedPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl ExtendedPoint {
    const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    fn from_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let (y, sign) = Fe::from_canonical_bytes(bytes)?;
        let y2 = y.square();
        let u = y2.sub(Fe::ONE);
        let v = CURVE_D.mul(y2).add(Fe::ONE);
        let v3 = v.square().mul(v);
        let v7 = v3.square().mul(v);
        let uv3 = u.mul(v3);
        let uv7 = u.mul(v7);
        let mut x = uv3.mul(pow_p_minus_5_div_8(uv7));
        let vx2 = v.mul(x.square());
        if !vx2.eq_mod_p(u) {
            if vx2.eq_mod_p(u.neg()) {
                x = x.mul(SQRT_M1);
            } else {
                return None;
            }
        }
        if x.is_zero() && sign == 1 {
            return None;
        }
        if x.is_odd() != sign {
            x = x.neg();
        }
        Some(Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        })
    }

    fn to_bytes(self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let x = self.x.mul(z_inv);
        let y = self.y.mul(z_inv);
        let mut out = y.to_bytes();
        out[31] |= x.is_odd() << 7;
        out
    }

    fn eq_projective(self, rhs: Self) -> bool {
        self.x.mul(rhs.z).eq_mod_p(rhs.x.mul(self.z))
            && self.y.mul(rhs.z).eq_mod_p(rhs.y.mul(self.z))
    }

    fn is_identity(self) -> bool {
        self.x.is_zero() && self.y.eq_mod_p(self.z)
    }

    fn is_small_order(self) -> bool {
        let p2 = self.double();
        let p4 = p2.double();
        let p8 = p4.double();
        p8.is_identity()
    }

    fn double(self) -> Self {
        let a = self.x.square();
        let b = self.y.square();
        let z2 = self.z.square();
        let c = z2.add(z2);
        let h = a.add(b);
        let x_plus_y_sq = self.x.add(self.y).square();
        let e = h.sub(x_plus_y_sq);
        let g = a.sub(b);
        let f = c.add(g);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn add(self, rhs: Self) -> Self {
        let a = self.y.sub(self.x).mul(rhs.y.sub(rhs.x));
        let b = self.y.add(self.x).mul(rhs.y.add(rhs.x));
        let c = self.t.mul(TWO_CURVE_D).mul(rhs.t);
        let d = self.z.mul(rhs.z.add(rhs.z));
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    fn scalar_mul(self, scalar_le: &[u8; 32]) -> Self {
        let mut table = [Self::IDENTITY; 16];
        table[1] = self;
        table[2] = self.double();
        let mut index = 3;
        while index < 16 {
            table[index] = table[index - 1].add(self);
            index += 1;
        }
        let mut acc = Self::IDENTITY;
        let mut started = false;
        for byte_index in (0..32).rev() {
            let byte = scalar_le[byte_index];
            for nibble in [byte >> 4, byte & 0x0f] {
                if started {
                    acc = acc.double().double().double().double();
                }
                if nibble != 0 {
                    acc = if started {
                        acc.add(table[nibble as usize])
                    } else {
                        started = true;
                        table[nibble as usize]
                    };
                }
            }
        }
        acc
    }
}

const fn basepoint() -> ExtendedPoint {
    BASEPOINT
}

const GROUP_ORDER_L_BYTES: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

const GROUP_ORDER_L_WORDS: [u64; 5] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
    0x0000_0000_0000_0000,
];

const fn group_order_l_bytes() -> [u8; 32] {
    GROUP_ORDER_L_BYTES
}

fn is_canonical_scalar(scalar_le: &[u8; 32]) -> bool {
    for index in (0..32).rev() {
        if scalar_le[index] < GROUP_ORDER_L_BYTES[index] {
            return true;
        }
        if scalar_le[index] > GROUP_ORDER_L_BYTES[index] {
            return false;
        }
    }
    false
}

fn words_ge(lhs: &[u64; 5], rhs: &[u64; 5]) -> bool {
    for index in (0..5).rev() {
        if lhs[index] > rhs[index] {
            return true;
        }
        if lhs[index] < rhs[index] {
            return false;
        }
    }
    true
}

fn words_sub_assign(lhs: &mut [u64; 5], rhs: &[u64; 5]) {
    let mut borrow = false;
    for index in 0..5 {
        let (diff1, b1) = lhs[index].overflowing_sub(rhs[index]);
        let (diff2, b2) = diff1.overflowing_sub(u64::from(borrow));
        lhs[index] = diff2;
        borrow = b1 || b2;
    }
}

fn reduce_sha512_mod_l(digest_le: &[u8; 64]) -> [u8; 32] {
    let mut rem = [0u64; 5];
    for byte_index in (0..64).rev() {
        let byte = digest_le[byte_index];
        for bit in (0..8).rev() {
            let mut carry = ((byte >> bit) & 1) as u64;
            for word in &mut rem {
                let next_carry = *word >> 63;
                *word = (*word << 1) | carry;
                carry = next_carry;
            }
            if words_ge(&rem, &GROUP_ORDER_L_WORDS) {
                words_sub_assign(&mut rem, &GROUP_ORDER_L_WORDS);
            }
        }
    }
    let mut out = [0u8; 32];
    for index in 0..4 {
        out[index * 8..(index + 1) * 8].copy_from_slice(&rem[index].to_le_bytes());
    }
    out
}

/// Returns `true` iff `public_key` is a canonical, non-small-order RFC 8032
/// Ed25519 public key.
#[must_use]
pub fn is_valid_ed25519_public_key(public_key: &[u8; 32]) -> bool {
    let Some(point) = ExtendedPoint::from_bytes(public_key) else {
        return false;
    };
    !point.is_small_order()
}

/// Strict RFC 8032 Ed25519 verification rejecting non-canonical encodings and
/// small-order public keys.
#[must_use]
pub fn verify_ed25519(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[0..32]);
    s_bytes.copy_from_slice(&signature[32..64]);

    if !is_canonical_scalar(&s_bytes) {
        return false;
    }
    let Some(a_point) = ExtendedPoint::from_bytes(public_key) else {
        return false;
    };
    if a_point.is_small_order() {
        return false;
    }
    let Some(r_point) = ExtendedPoint::from_bytes(&r_bytes) else {
        return false;
    };

    let mut hasher = Sha512::new();
    hasher.update(&r_bytes);
    hasher.update(public_key);
    hasher.update(message);
    let k = reduce_sha512_mod_l(&hasher.finalize());

    let lhs = basepoint().scalar_mul(&s_bytes);
    let rhs = r_point.add(a_point.scalar_mul(&k));
    lhs.eq_projective(rhs)
}

#[cfg(test)]
pub(crate) fn test_ed25519_public_key(seed: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha512::new();
    h.update(seed);
    let digest = h.finalize();
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&digest[0..32]);
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    basepoint().scalar_mul(&scalar).to_bytes()
}

#[cfg(test)]
pub(crate) fn test_ed25519_sign(seed: &[u8; 32], message: &[u8]) -> ([u8; 32], [u8; 64]) {
    let mut h = Sha512::new();
    h.update(seed);
    let digest = h.finalize();
    let mut a = [0u8; 32];
    a.copy_from_slice(&digest[0..32]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    let public_key = basepoint().scalar_mul(&a).to_bytes();

    let mut rh = Sha512::new();
    rh.update(&digest[32..64]);
    rh.update(message);
    let r = reduce_sha512_mod_l(&rh.finalize());
    let r_bytes = basepoint().scalar_mul(&r).to_bytes();

    let mut kh = Sha512::new();
    kh.update(&r_bytes);
    kh.update(&public_key);
    kh.update(message);
    let k = reduce_sha512_mod_l(&kh.finalize());

    let mut prod = [0u8; 64];
    for (index, slot) in r.iter().enumerate() {
        prod[index] = *slot;
    }
    for i in 0..32 {
        let mut carry = 0u16;
        for j in 0..32 {
            let acc = (prod[i + j] as u16) + (k[i] as u16) * (a[j] as u16) + carry;
            prod[i + j] = (acc & 0xff) as u8;
            carry = acc >> 8;
        }
        let mut pos = i + 32;
        while carry > 0 && pos < 64 {
            let acc = (prod[pos] as u16) + carry;
            prod[pos] = (acc & 0xff) as u8;
            carry = acc >> 8;
            pos += 1;
        }
    }
    let s_bytes = reduce_sha512_mod_l(&prod);
    let mut sig = [0u8; 64];
    sig[0..32].copy_from_slice(&r_bytes);
    sig[32..64].copy_from_slice(&s_bytes);
    (public_key, sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_and_sha512_match_fips_180_4_test_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mut h512 = Sha512::new();
        h512.update(b"abc");
        assert_eq!(
            encode_hex(&h512.finalize()),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn ed25519_verifies_rfc_8032_section_7_1_vectors_and_rejects_tampering() {
        // RFC 8032 Section 7.1 TEST 1 (empty message)
        let pk1 = decode_hex_exact::<32>(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        .unwrap();
        let sig1 = decode_hex_exact::<64>(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .unwrap();
        let sk1 = decode_hex_exact::<32>(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        )
        .unwrap();
        assert_eq!(test_ed25519_sign(&sk1, b""), (pk1, sig1));
        assert!(verify_ed25519(&pk1, b"", &sig1));
        assert!(!verify_ed25519(&pk1, b"x", &sig1));

        // RFC 8032 Section 7.1 TEST 2 (1-byte 0x72)
        let pk2 = decode_hex_exact::<32>(
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        )
        .unwrap();
        let sig2 = decode_hex_exact::<64>(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        )
        .unwrap();
        assert!(verify_ed25519(&pk2, &[0x72], &sig2));

        // RFC 8032 Section 7.1 TEST 3 (2-byte 0xaf82)
        let pk3 = decode_hex_exact::<32>(
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        )
        .unwrap();
        let sig3 = decode_hex_exact::<64>(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        )
        .unwrap();
        assert!(verify_ed25519(&pk3, &[0xaf, 0x82], &sig3));

        // Bit-flipped signature rejected
        let mut tampered_sig = sig3;
        tampered_sig[10] ^= 0x01;
        assert!(!verify_ed25519(&pk3, &[0xaf, 0x82], &tampered_sig));

        // Non-canonical S >= L rejected
        let mut noncanonical_s = sig1;
        noncanonical_s[32..64].copy_from_slice(&group_order_l_bytes());
        assert!(!verify_ed25519(&pk1, b"", &noncanonical_s));

        // Identity / low-order public key rejected
        let mut identity_pk = [0u8; 32];
        identity_pk[0] = 1;
        assert!(!is_valid_ed25519_public_key(&identity_pk));
        assert!(!verify_ed25519(&identity_pk, b"", &sig1));
    }

    #[test]
    fn precomputed_ed25519_constants_match_algebraic_definitions() {
        let algebraic_d = Fe::from_u64(121_665)
            .neg()
            .mul(Fe::from_u64(121_666).invert());
        assert!(CURVE_D.eq_mod_p(algebraic_d));
        assert!(TWO_CURVE_D.eq_mod_p(algebraic_d.add(algebraic_d)));

        let mut exp = [0xffu8; 32];
        exp[0] = 0xfb;
        exp[31] = 0x1f;
        let algebraic_sqrt_m1 = Fe::from_u64(2).pow_le_bytes(&exp);
        assert!(SQRT_M1.eq_mod_p(algebraic_sqrt_m1));

        let by = Fe::from_u64(4).mul(Fe::from_u64(5).invert()).to_bytes();
        let algebraic_basepoint = ExtendedPoint::from_bytes(&by).unwrap();
        assert_eq!(BASEPOINT.to_bytes(), algebraic_basepoint.to_bytes());
        assert!(BASEPOINT.eq_projective(algebraic_basepoint));
    }
}
