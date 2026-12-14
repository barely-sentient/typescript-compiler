// ============================================================================
// stdlib/crypto.ts — the `crypto` module: hashes/HMAC/PBKDF2 in pure
// TypeScript over Buffer, plus a one-method codegen primitive
// (`crypto-primitives`.randomBytes: BCryptGenRandom / getrandom).
//
// NOTE on constants: this compiler types numeric literals > Int32 range
// as Float (IEEE bits), which corrupts integer ops — so every 32/64-bit
// constant below is built from byte literals via u32() (all < 256).
// ============================================================================

import * as cp from 'crypto-primitives';

function u32(a, b, c, d) {
  return ((a << 24) | (b << 16) | (c << 8) | d);
}

const MASK32 = u32(255, 255, 255, 255);

function rotr32(x, n) {
  return ((x >>> n) | (x << (32 - n))) & MASK32;
}

function rotl32(x, n) {
  return ((x << n) | (x >>> (32 - n))) & MASK32;
}

// ---- tables (exact integer-computed constants, byte-quad encoded) ----

const MD5_K = [u32(215,106,164,120), u32(232,199,183,86), u32(36,32,112,219), u32(193,189,206,238), u32(245,124,15,175), u32(71,135,198,42), u32(168,48,70,19), u32(253,70,149,1), u32(105,128,152,216), u32(139,68,247,175), u32(255,255,91,177), u32(137,92,215,190), u32(107,144,17,34), u32(253,152,113,147), u32(166,121,67,142), u32(73,180,8,33), u32(246,30,37,98), u32(192,64,179,64), u32(38,94,90,81), u32(233,182,199,170), u32(214,47,16,93), u32(2,68,20,83), u32(216,161,230,129), u32(231,211,251,200), u32(33,225,205,230), u32(195,55,7,214), u32(244,213,13,135), u32(69,90,20,237), u32(169,227,233,5), u32(252,239,163,248), u32(103,111,2,217), u32(141,42,76,138), u32(255,250,57,66), u32(135,113,246,129), u32(109,157,97,34), u32(253,229,56,12), u32(164,190,234,68), u32(75,222,207,169), u32(246,187,75,96), u32(190,191,188,112), u32(40,155,126,198), u32(234,161,39,250), u32(212,239,48,133), u32(4,136,29,5), u32(217,212,208,57), u32(230,219,153,229), u32(31,162,124,248), u32(196,172,86,101), u32(244,41,34,68), u32(67,42,255,151), u32(171,148,35,167), u32(252,147,160,57), u32(101,91,89,195), u32(143,12,204,146), u32(255,239,244,125), u32(133,132,93,209), u32(111,168,126,79), u32(254,44,230,224), u32(163,1,67,20), u32(78,8,17,161), u32(247,83,126,130), u32(189,58,242,53), u32(42,215,210,187), u32(235,134,211,145)];
const SHA256_K = [u32(66,138,47,152), u32(113,55,68,145), u32(181,192,251,207), u32(233,181,219,165), u32(57,86,194,91), u32(89,241,17,241), u32(146,63,130,164), u32(171,28,94,213), u32(216,7,170,152), u32(18,131,91,1), u32(36,49,133,190), u32(85,12,125,195), u32(114,190,93,116), u32(128,222,177,254), u32(155,220,6,167), u32(193,155,241,116), u32(228,155,105,193), u32(239,190,71,134), u32(15,193,157,198), u32(36,12,161,204), u32(45,233,44,111), u32(74,116,132,170), u32(92,176,169,220), u32(118,249,136,218), u32(152,62,81,82), u32(168,49,198,109), u32(176,3,39,200), u32(191,89,127,199), u32(198,224,11,243), u32(213,167,145,71), u32(6,202,99,81), u32(20,41,41,103), u32(39,183,10,133), u32(46,27,33,56), u32(77,44,109,252), u32(83,56,13,19), u32(101,10,115,84), u32(118,106,10,187), u32(129,194,201,46), u32(146,114,44,133), u32(162,191,232,161), u32(168,26,102,75), u32(194,75,139,112), u32(199,108,81,163), u32(209,146,232,25), u32(214,153,6,36), u32(244,14,53,133), u32(16,106,160,112), u32(25,164,193,22), u32(30,55,108,8), u32(39,72,119,76), u32(52,176,188,181), u32(57,28,12,179), u32(78,216,170,74), u32(91,156,202,79), u32(104,46,111,243), u32(116,143,130,238), u32(120,165,99,111), u32(132,200,120,20), u32(140,199,2,8), u32(144,190,255,250), u32(164,80,108,235), u32(190,249,163,247), u32(198,113,120,242)];
const SHA512_K_HI = [u32(66,138,47,152), u32(113,55,68,145), u32(181,192,251,207), u32(233,181,219,165), u32(57,86,194,91), u32(89,241,17,241), u32(146,63,130,164), u32(171,28,94,213), u32(216,7,170,152), u32(18,131,91,1), u32(36,49,133,190), u32(85,12,125,195), u32(114,190,93,116), u32(128,222,177,254), u32(155,220,6,167), u32(193,155,241,116), u32(228,155,105,193), u32(239,190,71,134), u32(15,193,157,198), u32(36,12,161,204), u32(45,233,44,111), u32(74,116,132,170), u32(92,176,169,220), u32(118,249,136,218), u32(152,62,81,82), u32(168,49,198,109), u32(176,3,39,200), u32(191,89,127,199), u32(198,224,11,243), u32(213,167,145,71), u32(6,202,99,81), u32(20,41,41,103), u32(39,183,10,133), u32(46,27,33,56), u32(77,44,109,252), u32(83,56,13,19), u32(101,10,115,84), u32(118,106,10,187), u32(129,194,201,46), u32(146,114,44,133), u32(162,191,232,161), u32(168,26,102,75), u32(194,75,139,112), u32(199,108,81,163), u32(209,146,232,25), u32(214,153,6,36), u32(244,14,53,133), u32(16,106,160,112), u32(25,164,193,22), u32(30,55,108,8), u32(39,72,119,76), u32(52,176,188,181), u32(57,28,12,179), u32(78,216,170,74), u32(91,156,202,79), u32(104,46,111,243), u32(116,143,130,238), u32(120,165,99,111), u32(132,200,120,20), u32(140,199,2,8), u32(144,190,255,250), u32(164,80,108,235), u32(190,249,163,247), u32(198,113,120,242), u32(202,39,62,206), u32(209,134,184,199), u32(234,218,125,214), u32(245,125,79,127), u32(6,240,103,170), u32(10,99,125,197), u32(17,63,152,4), u32(27,113,11,53), u32(40,219,119,245), u32(50,202,171,123), u32(60,158,190,10), u32(67,29,103,196), u32(76,197,212,190), u32(89,127,41,156), u32(95,203,111,171), u32(108,68,25,140)];
const SHA512_K_LO = [u32(215,40,174,34), u32(35,239,101,205), u32(236,77,59,47), u32(129,137,219,188), u32(243,72,181,56), u32(182,5,208,25), u32(175,25,79,155), u32(218,109,129,24), u32(163,3,2,66), u32(69,112,111,190), u32(78,228,178,140), u32(213,255,180,226), u32(242,123,137,111), u32(59,22,150,177), u32(37,199,18,53), u32(207,105,38,148), u32(158,241,74,210), u32(56,79,37,227), u32(139,140,213,181), u32(119,172,156,101), u32(89,43,2,117), u32(110,166,228,131), u32(189,65,251,212), u32(131,17,83,181), u32(238,102,223,171), u32(45,180,50,16), u32(152,251,33,63), u32(190,239,14,228), u32(61,168,143,194), u32(147,10,167,37), u32(224,3,130,111), u32(10,14,110,112), u32(70,210,47,252), u32(92,38,201,38), u32(90,196,42,237), u32(157,149,179,223), u32(139,175,99,222), u32(60,119,178,168), u32(71,237,174,230), u32(20,130,53,59), u32(76,241,3,100), u32(188,66,48,1), u32(208,248,151,145), u32(6,84,190,48), u32(214,239,82,24), u32(85,101,169,16), u32(87,113,32,42), u32(50,187,209,184), u32(184,210,208,200), u32(81,65,171,83), u32(223,142,235,153), u32(225,155,72,168), u32(197,201,90,99), u32(227,65,138,203), u32(119,99,227,115), u32(214,178,184,163), u32(93,239,178,252), u32(67,23,47,96), u32(161,240,171,114), u32(26,100,57,236), u32(35,99,30,40), u32(222,130,189,233), u32(178,198,121,21), u32(227,114,83,43), u32(234,38,97,156), u32(33,192,194,7), u32(205,224,235,30), u32(238,110,209,120), u32(114,23,111,186), u32(162,200,152,166), u32(190,249,13,174), u32(19,28,71,27), u32(35,4,125,132), u32(64,199,36,147), u32(21,201,190,188), u32(156,16,13,76), u32(203,62,66,182), u32(252,101,126,42), u32(58,214,250,236), u32(74,71,88,23)];

// ---- byte helpers ----

function toBytes(data, encoding) {
  if (typeof data === 'string') {
    if (encoding === 'hex') return Buffer.from(data, 'hex');
    if (encoding === 'base64') return Buffer.from(data, 'base64');
    if (encoding === undefined || encoding === 'utf8' || encoding === 'utf-8') return Buffer.from(data);
    const e = new Error('Unknown encoding: ' + encoding);
    e.code = 'ERR_UNKNOWN_ENCODING';
    throw e;
  }
  if (Buffer.isBuffer(data)) return data;
  const e2 = new Error('data must be a string or Buffer');
  e2.code = 'ERR_INVALID_ARG_TYPE';
  throw e2;
}

function concatBuffers(parts) {
  let total = 0;
  for (let i = 0; i < parts.length; i++) total = total + parts[i].length;
  const out = Buffer.alloc(total);
  let at = 0;
  for (let p = 0; p < parts.length; p++) {
    const part = parts[p];
    for (let i = 0; i < part.length; i++) out[at + i] = part[i];
    at = at + part.length;
  }
  return out;
}

function rd32be(buf, off) {
  return ((buf[off] << 24) | (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3]) & MASK32;
}

function rd32le(buf, off) {
  return (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) & MASK32;
}

function wr32be(buf, off, v) {
  buf[off] = (v >>> 24) & 255;
  buf[off + 1] = (v >>> 16) & 255;
  buf[off + 2] = (v >>> 8) & 255;
  buf[off + 3] = v & 255;
}

function wr32le(buf, off, v) {
  buf[off] = v & 255;
  buf[off + 1] = (v >>> 8) & 255;
  buf[off + 2] = (v >>> 16) & 255;
  buf[off + 3] = (v >>> 24) & 255;
}

// Pad for SHA-1/SHA-2 (big-endian length) and MD5 (little-endian).
function padBE(bytes, blockSize) {
  const bitLen = bytes.length * 8;
  const withLen = bytes.length + 1 + 8;
  const rem = withLen % blockSize;
  const padZeros = rem === 0 ? 0 : blockSize - rem;
  const out = Buffer.alloc(withLen + padZeros);
  for (let i = 0; i < bytes.length; i++) out[i] = bytes[i];
  out[bytes.length] = 128;
  const loPos = out.length - 8;
  const hi = bitLen >>> 32;
  const lo = bitLen & MASK32;
  wr32be(out, loPos, hi);
  wr32be(out, loPos + 4, lo);
  return out;
}

function padLE(bytes) {
  const bitLen = bytes.length * 8;
  const withLen = bytes.length + 1 + 8;
  const rem = withLen % 64;
  const padZeros = rem === 0 ? 0 : 64 - rem;
  const out = Buffer.alloc(withLen + padZeros);
  for (let i = 0; i < bytes.length; i++) out[i] = bytes[i];
  out[bytes.length] = 128;
  const loPos = out.length - 8;
  const hi = bitLen >>> 32;
  const lo = bitLen & MASK32;
  wr32le(out, loPos, lo);
  wr32le(out, loPos + 4, hi);
  return out;
}

// ---- MD5 ----

function md5Hash(bytes) {
  const S = [7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
             5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
             4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
             6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
  let a0 = u32(103,69,35,1);
  let b0 = u32(239,205,171,137);
  let c0 = u32(152,186,220,254);
  let d0 = u32(16,50,84,118);
  const msg = padLE(bytes);
  const M = [];
  for (let off = 0; off < msg.length; off = off + 64) {
    let A = a0, B = b0, C = c0, D = d0;
    for (let j = 0; j < 16; j++) M[j] = rd32le(msg, off + j * 4);
    for (let i = 0; i < 64; i++) {
      let F;
      let g;
      if (i < 16) { F = (B & C) | (~B & D); g = i; }
      else if (i < 32) { F = (D & B) | (~D & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | ~D); g = (7 * i) % 16; }
      F = (F + A + MD5_K[i] + M[g]) & MASK32;
      A = D; D = C;
      C = B;
      B = (B + rotl32(F, S[i])) & MASK32;
    }
    a0 = (a0 + A) & MASK32;
    b0 = (b0 + B) & MASK32;
    c0 = (c0 + C) & MASK32;
    d0 = (d0 + D) & MASK32;
  }
  const out = Buffer.alloc(16);
  wr32le(out, 0, a0); wr32le(out, 4, b0); wr32le(out, 8, c0); wr32le(out, 12, d0);
  return out;
}

// ---- SHA-1 ----

function sha1Hash(bytes) {
  let h0 = u32(103,69,35,1);
  let h1 = u32(239,205,171,137);
  let h2 = u32(152,186,220,254);
  let h3 = u32(16,50,84,118);
  let h4 = u32(195,210,225,240);
  const msg = padBE(bytes, 64);
  const W = [];
  for (let off = 0; off < msg.length; off = off + 64) {
    for (let t = 0; t < 16; t++) W[t] = rd32be(msg, off + t * 4);
    for (let t = 16; t < 80; t++) W[t] = rotl32(W[t - 3] ^ W[t - 8] ^ W[t - 14] ^ W[t - 16], 1);
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let t = 0; t < 80; t++) {
      let f;
      let k;
      if (t < 20) { f = (b & c) | (~b & d); k = u32(90,130,121,153); }
      else if (t < 40) { f = b ^ c ^ d; k = u32(110,217,235,161); }
      else if (t < 60) { f = (b & c) | (b & d) | (c & d); k = u32(143,27,188,220); }
      else { f = b ^ c ^ d; k = u32(202,98,193,214); }
      const tmp = (rotl32(a, 5) + f + e + k + W[t]) & MASK32;
      e = d; d = c; c = rotl32(b, 30); b = a; a = tmp;
    }
    h0 = (h0 + a) & MASK32;
    h1 = (h1 + b) & MASK32;
    h2 = (h2 + c) & MASK32;
    h3 = (h3 + d) & MASK32;
    h4 = (h4 + e) & MASK32;
  }
  const out = Buffer.alloc(20);
  wr32be(out, 0, h0); wr32be(out, 4, h1); wr32be(out, 8, h2); wr32be(out, 12, h3); wr32be(out, 16, h4);
  return out;
}

// ---- SHA-256 core (SHA-224 via alternate IV + truncation) ----

function sha256Core(bytes, iv, outLen) {
  const H = [iv[0], iv[1], iv[2], iv[3], iv[4], iv[5], iv[6], iv[7]];
  const msg = padBE(bytes, 64);
  const W = [];
  for (let off = 0; off < msg.length; off = off + 64) {
    for (let t = 0; t < 16; t++) W[t] = rd32be(msg, off + t * 4);
    for (let t = 16; t < 64; t++) {
      const s0 = rotr32(W[t - 15], 7) ^ rotr32(W[t - 15], 18) ^ (W[t - 15] >>> 3);
      const s1 = rotr32(W[t - 2], 17) ^ rotr32(W[t - 2], 19) ^ (W[t - 2] >>> 10);
      W[t] = (W[t - 16] + s0 + W[t - 7] + s1) & MASK32;
    }
    let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (let t = 0; t < 64; t++) {
      const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[t] + W[t]) & MASK32;
      const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) & MASK32;
      h = g; g = f; f = e;
      e = (d + t1) & MASK32;
      d = c; c = b; b = a;
      a = (t1 + t2) & MASK32;
    }
    H[0] = (H[0] + a) & MASK32;
    H[1] = (H[1] + b) & MASK32;
    H[2] = (H[2] + c) & MASK32;
    H[3] = (H[3] + d) & MASK32;
    H[4] = (H[4] + e) & MASK32;
    H[5] = (H[5] + f) & MASK32;
    H[6] = (H[6] + g) & MASK32;
    H[7] = (H[7] + h) & MASK32;
  }
  const full = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) wr32be(full, i * 4, H[i]);
  if (outLen === 32) return full;
  const out = Buffer.alloc(outLen);
  for (let i = 0; i < outLen; i++) out[i] = full[i];
  return out;
}

const SHA256_IV = [u32(106,9,230,103), u32(187,103,174,133), u32(60,110,243,114), u32(165,79,245,58), u32(81,14,82,127), u32(155,5,104,140), u32(31,131,217,171), u32(91,224,205,25)];
const SHA224_IV = [u32(193,5,158,216), u32(54,124,213,7), u32(48,112,221,23), u32(247,14,89,57), u32(255,192,11,49), u32(104,88,21,17), u32(100,249,143,167), u32(190,250,79,164)];

// ---- SHA-512 core (SHA-384 via alternate IV + truncation) ----
// 64-bit words are (hi,lo) u32 pairs held in parallel arrays.

function add64(ah, al, bh, bl) {
  let lo = (al + bl) & MASK32;
  let carry = 0;
  if (al + bl > MASK32) carry = 1;
  const hi = (ah + bh + carry) & MASK32;
  return [hi, lo];
}

function rotr64(h, l, n) {
  if (n < 32) {
    return [
      ((h >>> n) | (l << (32 - n))) & MASK32,
      ((l >>> n) | (h << (32 - n))) & MASK32,
    ];
  }
  const m = n - 32;
  return [
    ((l >>> m) | (h << (32 - m))) & MASK32,
    ((h >>> m) | (l << (32 - m))) & MASK32,
  ];
}

function shr64(h, l, n) {
  return [(h >>> n) & MASK32, ((l >>> n) | (h << (32 - n))) & MASK32];
}

function sha512Core(bytes, ivHi, ivLo, outLen) {
  const HH = [ivHi[0], ivHi[1], ivHi[2], ivHi[3], ivHi[4], ivHi[5], ivHi[6], ivHi[7]];
  const HL = [ivLo[0], ivLo[1], ivLo[2], ivLo[3], ivLo[4], ivLo[5], ivLo[6], ivLo[7]];
  const msg = padBE(bytes, 128);
  const WH = [];
  const WL = [];
  for (let off = 0; off < msg.length; off = off + 128) {
    for (let t = 0; t < 16; t++) {
      WH[t] = rd32be(msg, off + t * 8);
      WL[t] = rd32be(msg, off + t * 8 + 4);
    }
    for (let t = 16; t < 80; t++) {
      const s0a = rotr64(WH[t - 15], WL[t - 15], 1);
      const s0b = rotr64(WH[t - 15], WL[t - 15], 8);
      const s0c = shr64(WH[t - 15], WL[t - 15], 7);
      let sh = (s0a[0] ^ s0b[0] ^ s0c[0]) & MASK32;
      let sl = (s0a[1] ^ s0b[1] ^ s0c[1]) & MASK32;
      const s1a = rotr64(WH[t - 2], WL[t - 2], 19);
      const s1b = rotr64(WH[t - 2], WL[t - 2], 61);
      const s1c = shr64(WH[t - 2], WL[t - 2], 6);
      let th = (s1a[0] ^ s1b[0] ^ s1c[0]) & MASK32;
      let tl = (s1a[1] ^ s1b[1] ^ s1c[1]) & MASK32;
      const p1 = add64(WH[t - 16], WL[t - 16], sh, sl);
      const p2 = add64(WH[t - 7], WL[t - 7], th, tl);
      const p3 = add64(p1[0], p1[1], p2[0], p2[1]);
      WH[t] = p3[0];
      WL[t] = p3[1];
    }
    let aH = HH[0], aL = HL[0];
    let bH = HH[1], bL = HL[1];
    let cH = HH[2], cL = HL[2];
    let dH = HH[3], dL = HL[3];
    let eH = HH[4], eL = HL[4];
    let fH = HH[5], fL = HL[5];
    let gH = HH[6], gL = HL[6];
    let hH = HH[7], hL = HL[7];
    for (let t = 0; t < 80; t++) {
      const S1a = rotr64(eH, eL, 14);
      const S1b = rotr64(eH, eL, 18);
      const S1c = rotr64(eH, eL, 41);
      const chH = ((eH & fH) ^ (~eH & gH)) & MASK32;
      const chL = ((eL & fL) ^ (~eL & gL)) & MASK32;
      let acc = add64(hH, hL, S1a[0] ^ S1b[0] ^ S1c[0], S1a[1] ^ S1b[1] ^ S1c[1]);
      acc = add64(acc[0], acc[1], chH, chL);
      acc = add64(acc[0], acc[1], SHA512_K_HI[t], SHA512_K_LO[t]);
      acc = add64(acc[0], acc[1], WH[t], WL[t]);
      const S0a = rotr64(aH, aL, 28);
      const S0b = rotr64(aH, aL, 34);
      const S0c = rotr64(aH, aL, 39);
      const majH = ((aH & bH) ^ (aH & cH) ^ (bH & cH)) & MASK32;
      const majL = ((aL & bL) ^ (aL & cL) ^ (bL & cL)) & MASK32;
      const t2 = add64((S0a[0] ^ S0b[0] ^ S0c[0]) & MASK32, (S0a[1] ^ S0b[1] ^ S0c[1]) & MASK32, majH, majL);
      hH = gH; hL = gL;
      gH = fH; gL = fL;
      fH = eH; fL = eL;
      const ne = add64(dH, dL, acc[0], acc[1]);
      eH = ne[0]; eL = ne[1];
      dH = cH; dL = cL;
      cH = bH; cL = bL;
      bH = aH; bL = aL;
      const na = add64(acc[0], acc[1], t2[0], t2[1]);
      aH = na[0]; aL = na[1];
    }
    const statesH = [aH, bH, cH, dH, eH, fH, gH, hH];
    const statesL = [aL, bL, cL, dL, eL, fL, gL, hL];
    for (let i = 0; i < 8; i++) {
      const s = add64(HH[i], HL[i], statesH[i], statesL[i]);
      HH[i] = s[0];
      HL[i] = s[1];
    }
  }
  const full = Buffer.alloc(64);
  for (let i = 0; i < 8; i++) {
    wr32be(full, i * 8, HH[i]);
    wr32be(full, i * 8 + 4, HL[i]);
  }
  if (outLen === 64) return full;
  const out = Buffer.alloc(outLen);
  for (let i = 0; i < outLen; i++) out[i] = full[i];
  return out;
}

const SHA512_IV_HI = [u32(106,9,230,103), u32(187,103,174,133), u32(60,110,243,114), u32(165,79,245,58), u32(81,14,82,127), u32(155,5,104,140), u32(31,131,217,171), u32(91,224,205,25)];
const SHA512_IV_LO = [u32(243,188,201,8), u32(132,202,167,59), u32(254,148,248,43), u32(95,29,54,241), u32(173,230,130,209), u32(43,62,108,31), u32(251,65,189,107), u32(19,126,33,121)];
const SHA384_IV_HI = [u32(203,187,157,93), u32(98,154,41,42), u32(145,89,1,90), u32(21,47,236,216), u32(103,51,38,103), u32(142,180,74,135), u32(219,12,46,13), u32(71,181,72,29)];
const SHA384_IV_LO = [u32(193,5,158,216), u32(54,124,213,7), u32(48,112,221,23), u32(247,14,89,57), u32(255,192,11,49), u32(104,88,21,17), u32(100,249,143,167), u32(190,250,79,164)];

// ---- hash dispatch ----

function hashBytes(algo, bytes) {
  if (algo === 'md5') return md5Hash(bytes);
  if (algo === 'sha1') return sha1Hash(bytes);
  if (algo === 'sha256') return sha256Core(bytes, SHA256_IV, 32);
  if (algo === 'sha224') return sha256Core(bytes, SHA224_IV, 28);
  if (algo === 'sha512') return sha512Core(bytes, SHA512_IV_HI, SHA512_IV_LO, 64);
  if (algo === 'sha384') return sha512Core(bytes, SHA384_IV_HI, SHA384_IV_LO, 48);
  const e = new Error("Unknown crypto hash algorithm '" + algo + "'");
  e.code = 'ERR_CRYPTO_UNKNOWN_HASH';
  throw e;
}

function blockSizeOf(algo) {
  if (algo === 'sha384' || algo === 'sha512') return 128;
  return 64;
}

function outLenOf(algo) {
  if (algo === 'md5') return 16;
  if (algo === 'sha1') return 20;
  if (algo === 'sha224') return 28;
  if (algo === 'sha256') return 32;
  if (algo === 'sha384') return 48;
  return 64;
}

function normalizeAlgo(algo) {
  if (typeof algo !== 'string') {
    const e = new Error('algorithm must be a string');
    e.code = 'ERR_INVALID_ARG_TYPE';
    throw e;
  }
  return algo.toLowerCase();
}

function isSupportedHash(algo) {
  // NOTE: Array.includes compares strings by reference in this runtime;
  // explicit === checks are required for runtime-built strings.
  return algo === 'md5' || algo === 'sha1' || algo === 'sha224'
      || algo === 'sha256' || algo === 'sha384' || algo === 'sha512';
}

export function createHash(algorithm) {
  const algo = normalizeAlgo(algorithm);
  if (!isSupportedHash(algo)) {
    const e = new Error("Unknown crypto hash algorithm '" + algorithm + "'");
    e.code = 'ERR_CRYPTO_UNKNOWN_HASH';
    throw e;
  }
  const parts = [];
  const hash = {
    update: (data, encoding) => {
      parts.push(toBytes(data, encoding));
      return hash;
    },
    digest: (encoding) => {
      const digest = hashBytes(algo, concatBuffers(parts));
      if (encoding === 'hex') return digest.toString('hex');
      if (encoding === 'base64') return digest.toString('base64');
      if (encoding === undefined) return digest;
      const e = new Error('Unknown encoding: ' + encoding);
      e.code = 'ERR_UNKNOWN_ENCODING';
      throw e;
    },
  };
  return hash;
}

export function getHashes() {
  return ['md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512'];
}

// ---- HMAC / PBKDF2 ----

function hmacBytes(algo, keyBytes, msgBytes) {
  const blockSize = blockSizeOf(algo);
  let key = keyBytes;
  if (key.length > blockSize) key = hashBytes(algo, key);
  const ipad = Buffer.alloc(blockSize);
  const opad = Buffer.alloc(blockSize);
  for (let i = 0; i < blockSize; i++) {
    const kb = i < key.length ? key[i] : 0;
    ipad[i] = kb ^ 54;
    opad[i] = kb ^ 92;
  }
  const inner = hashBytes(algo, concatBuffers([ipad, msgBytes]));
  return hashBytes(algo, concatBuffers([opad, inner]));
}

export function createHmac(algorithm, key) {
  const algo = normalizeAlgo(algorithm);
  if (!isSupportedHash(algo)) {
    const e = new Error("Unknown crypto hash algorithm '" + algorithm + "'");
    e.code = 'ERR_CRYPTO_UNKNOWN_HASH';
    throw e;
  }
  const keyBytes = toBytes(key, 'utf8');
  const parts = [];
  const hmac = {
    update: (data, encoding) => {
      parts.push(toBytes(data, encoding));
      return hmac;
    },
    digest: (encoding) => {
      const digest = hmacBytes(algo, keyBytes, concatBuffers(parts));
      if (encoding === 'hex') return digest.toString('hex');
      if (encoding === 'base64') return digest.toString('base64');
      if (encoding === undefined) return digest;
      const e = new Error('Unknown encoding: ' + encoding);
      e.code = 'ERR_UNKNOWN_ENCODING';
      throw e;
    },
  };
  return hmac;
}

export function pbkdf2Sync(password, salt, iterations, keylen, digestName) {
  const algo = normalizeAlgo(digestName === undefined ? 'sha1' : digestName);
  const pw = toBytes(password, 'utf8');
  const saltBytes = toBytes(salt, 'utf8');
  const outLen = outLenOf(algo);
  const derived = Buffer.alloc(keylen);
  let offset = 0;
  let blockIndex = 1;
  while (offset < keylen) {
    const firstMsg = Buffer.alloc(saltBytes.length + 4);
    for (let i = 0; i < saltBytes.length; i++) firstMsg[i] = saltBytes[i];
    firstMsg[saltBytes.length] = (blockIndex >>> 24) & 255;
    firstMsg[saltBytes.length + 1] = (blockIndex >>> 16) & 255;
    firstMsg[saltBytes.length + 2] = (blockIndex >>> 8) & 255;
    firstMsg[saltBytes.length + 3] = blockIndex & 255;
    let u = hmacBytes(algo, pw, firstMsg);
    const t = Buffer.alloc(outLen);
    for (let i = 0; i < outLen; i++) t[i] = u[i];
    for (let iter = 1; iter < iterations; iter++) {
      u = hmacBytes(algo, pw, u);
      for (let i = 0; i < outLen; i++) t[i] = t[i] ^ u[i];
    }
    const take = keylen - offset < outLen ? keylen - offset : outLen;
    for (let i = 0; i < take; i++) derived[offset + i] = t[i];
    offset = offset + take;
    blockIndex = blockIndex + 1;
  }
  return derived;
}

export function pbkdf2(password, salt, iterations, keylen, digestName, callback) {
  let cb = callback;
  let digest = digestName;
  if (typeof digestName === 'function') { cb = digestName; digest = undefined; }
  if (typeof cb !== 'function') {
    const e = new Error('pbkdf2 requires a callback (use pbkdf2Sync for the synchronous form)');
    e.code = 'ERR_INVALID_ARG_TYPE';
    throw e;
  }
  let derived;
  try {
    derived = pbkdf2Sync(password, salt, iterations, keylen, digest);
  } catch (e) {
    cb(e);
    return;
  }
  cb(null, derived);
}

// ---- random ----

function randomBufferOrThrow(size) {
  const buf = cp.randomBytes(size);
  if (buf === null) {
    const e = new Error('randomBytes failed (entropy source error)');
    e.code = 'ERR_CRYPTO_RANDOM_FAILURE';
    throw e;
  }
  return buf;
}

export function randomBytes(size, callback) {
  const buf = randomBufferOrThrow(size);
  if (typeof callback === 'function') {
    callback(null, buf);
    return undefined;
  }
  return buf;
}

export function randomInt(min, max, callback) {
  let lo = min;
  let hi = max;
  let cb = callback;
  if (typeof max === 'function') { cb = max; hi = undefined; }
  if (hi === undefined) { hi = lo; lo = 0; }
  const range = hi - lo;
  if (range <= 0) {
    const e = new Error('randomInt range must be positive');
    e.code = 'ERR_OUT_OF_RANGE';
    throw e;
  }
  const span = MASK32 + 1;
  const limit = span - (span % range);
  let value = 0;
  for (;;) {
    const bytes = randomBufferOrThrow(4);
    const draw = ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) & MASK32;
    if (draw < limit) { value = lo + (draw % range); break; }
  }
  if (typeof cb === 'function') {
    cb(null, value);
    return undefined;
  }
  return value;
}

export function randomUUID() {
  const b = randomBufferOrThrow(16);
  b[6] = (b[6] & 15) | 64;
  b[8] = (b[8] & 63) | 128;
  const hex = b.toString('hex');
  return hex.slice(0, 8) + '-' + hex.slice(8, 12) + '-' + hex.slice(12, 16) + '-' + hex.slice(16, 20) + '-' + hex.slice(20, 32);
}

export function timingSafeEqual(a, b) {
  const ba = toBytes(a, 'utf8');
  const bb = toBytes(b, 'utf8');
  if (ba.length !== bb.length) {
    const e = new RangeError('Input buffers must have the same byte length');
    e.code = 'ERR_CRYPTO_TIMING_SAFE_EQUAL_LENGTH';
    throw e;
  }
  let diff = 0;
  for (let i = 0; i < ba.length; i++) diff = diff | (ba[i] ^ bb[i]);
  return diff === 0;
}

// ---- unsupported surface (throws naming the API) ----

function unsupported(name) {
  return function () {
    const e = new Error(name + ' is not supported in this runtime');
    e.code = 'ERR_CRYPTO_UNSUPPORTED_OPERATION';
    throw e;
  };
}

export const createCipher = unsupported('crypto.createCipher');
export const createCipheriv = unsupported('crypto.createCipheriv');
export const createDecipher = unsupported('crypto.createDecipher');
export const createDecipheriv = unsupported('crypto.createDecipheriv');
export const createECDH = unsupported('crypto.createECDH');
export const createDiffieHellman = unsupported('crypto.createDiffieHellman');
export const generateKeyPair = unsupported('crypto.generateKeyPair');
export const generateKeyPairSync = unsupported('crypto.generateKeyPairSync');
export const generatePrime = unsupported('crypto.generatePrime');
export const generatePrimeSync = unsupported('crypto.generatePrimeSync');
export const sign = unsupported('crypto.sign');
export const verify = unsupported('crypto.verify');
export const publicEncrypt = unsupported('crypto.publicEncrypt');
export const privateDecrypt = unsupported('crypto.privateDecrypt');
export const createSign = unsupported('crypto.createSign');
export const createVerify = unsupported('crypto.createVerify');
export const getCiphers = unsupported('crypto.getCiphers');
export const getCurves = unsupported('crypto.getCurves');

// Default-import surface (`import crypto from 'crypto'`).
const cryptoNamespace = {
  createHash: createHash,
  createHmac: createHmac,
  pbkdf2: pbkdf2,
  pbkdf2Sync: pbkdf2Sync,
  randomBytes: randomBytes,
  randomInt: randomInt,
  randomUUID: randomUUID,
  timingSafeEqual: timingSafeEqual,
  getHashes: getHashes,
  createCipher: createCipher,
  createCipheriv: createCipheriv,
  createDecipher: createDecipher,
  createDecipheriv: createDecipheriv,
  createECDH: createECDH,
  createDiffieHellman: createDiffieHellman,
  generateKeyPair: generateKeyPair,
  generateKeyPairSync: generateKeyPairSync,
  generatePrime: generatePrime,
  generatePrimeSync: generatePrimeSync,
  sign: sign,
  verify: verify,
  publicEncrypt: publicEncrypt,
  privateDecrypt: privateDecrypt,
  createSign: createSign,
  createVerify: createVerify,
  getCiphers: getCiphers,
  getCurves: getCurves,
};
export default cryptoNamespace;
