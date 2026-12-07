// Self-contained pure JS QR Code (Byte mode, ECC-L, versions 1-14) -> inline SVG.
// Zero external CDN calls, strictly complies with zero-leak CSP.

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
})();

function gfMul(a, b) {
  return (a === 0 || b === 0) ? 0 : EXP[LOG[a] + LOG[b]];
}

function rsGenPoly(ecLen) {
  let poly = [1];
  for (let i = 0; i < ecLen; i++) {
    const next = new Array(poly.length + 1).fill(0);
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], EXP[i]);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data, ecLen) {
  const gen = rsGenPoly(ecLen);
  const res = new Array(data.length + ecLen).fill(0);
  for (let i = 0; i < data.length; i++) res[i] = data[i];
  for (let i = 0; i < data.length; i++) {
    const factor = res[i];
    if (factor === 0) continue;
    for (let j = 0; j < gen.length; j++) {
      res[i + j] ^= gfMul(gen[j], factor);
    }
  }
  return res.slice(data.length);
}

// [version, totalCodewords, ecPerBlock, blocksG1, dataPerBlockG1, blocksG2, dataPerBlockG2] for ECC-L
const VERSIONS = [
  [1, 26, 7, 1, 19, 0, 0],
  [2, 44, 10, 1, 34, 0, 0],
  [3, 70, 15, 1, 55, 0, 0],
  [4, 100, 20, 1, 80, 0, 0],
  [5, 134, 26, 1, 108, 0, 0],
  [6, 172, 18, 2, 68, 0, 0],
  [7, 196, 20, 2, 78, 0, 0],
  [8, 242, 24, 2, 97, 0, 0],
  [9, 292, 30, 2, 116, 0, 0],
  [10, 346, 18, 2, 68, 2, 69],
  [11, 404, 20, 4, 81, 0, 0],
  [12, 466, 24, 2, 92, 2, 93],
  [13, 532, 26, 4, 107, 0, 0],
  [14, 581, 30, 3, 115, 1, 116],
];

const ALIGN_POS = {
  2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
  7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50],
  11: [6, 30, 54], 12: [6, 32, 58], 13: [6, 34, 62], 14: [6, 26, 46, 66],
};

function encodeBytes(text) {
  const bytes = new TextEncoder().encode(text);
  let spec = null;
  for (const v of VERSIONS) {
    const cap = v[3] * v[4] + v[5] * v[6];
    const hdrBits = v[0] < 10 ? 12 : 20;
    if (bytes.length * 8 + hdrBits <= cap * 8) { spec = v; break; }
  }
  if (!spec) return null;

  const [ver, , ecLen, b1, d1, b2, d2] = spec;
  const totalData = b1 * d1 + b2 * d2;
  const bits = [];
  const pushBits = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >> i) & 1); };

  pushBits(0b0100, 4); // Byte mode
  pushBits(bytes.length, ver < 10 ? 8 : 16);
  for (const b of bytes) pushBits(b, 8);
  for (let i = 0; i < 4 && bits.length < totalData * 8; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);

  const cw = [];
  for (let i = 0; i < bits.length; i += 8) {
    let val = 0;
    for (let j = 0; j < 8; j++) val = (val << 1) | bits[i + j];
    cw.push(val);
  }
  let pad = 0;
  while (cw.length < totalData) {
    cw.push(pad % 2 === 0 ? 0xec : 0x11);
    pad++;
  }

  const blocks = [];
  const ecs = [];
  let off = 0;
  for (let i = 0; i < b1; i++) {
    const blk = cw.slice(off, off + d1); off += d1;
    blocks.push(blk); ecs.push(rsRemainder(blk, ecLen));
  }
  for (let i = 0; i < b2; i++) {
    const blk = cw.slice(off, off + d2); off += d2;
    blocks.push(blk); ecs.push(rsRemainder(blk, ecLen));
  }

  const finalCW = [];
  const maxD = Math.max(d1, d2);
  for (let i = 0; i < maxD; i++) {
    for (const blk of blocks) if (i < blk.length) finalCW.push(blk[i]);
  }
  for (let i = 0; i < ecLen; i++) {
    for (const ec of ecs) finalCW.push(ec[i]);
  }

  const size = ver * 4 + 17;
  const mat = Array.from({ length: size }, () => new Int8Array(size).fill(-1));
  const resv = Array.from({ length: size }, () => new Uint8Array(size));

  const setFunc = (r, c, v) => {
    if (r >= 0 && r < size && c >= 0 && c < size) { mat[r][c] = v ? 1 : 0; resv[r][c] = 1; }
  };
  const placeFinder = (r0, c0) => {
    for (let r = -1; r <= 7; r++) {
      for (let c = -1; c <= 7; c++) {
        const inside = r >= 0 && r <= 6 && c >= 0 && c <= 6;
        const dark = inside && (r === 0 || r === 6 || c === 0 || c === 6 || (r >= 2 && r <= 4 && c >= 2 && c <= 4));
        setFunc(r0 + r, c0 + c, dark);
      }
    }
  };
  placeFinder(0, 0);
  placeFinder(0, size - 7);
  placeFinder(size - 7, 0);

  const centers = ALIGN_POS[ver] || [];
  for (const r of centers) {
    for (const c of centers) {
      if (resv[r][c]) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          setFunc(r + dr, c + dc, Math.abs(dr) === 2 || Math.abs(dc) === 2 || (dr === 0 && dc === 0));
        }
      }
    }
  }

  for (let i = 8; i < size - 8; i++) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }
  setFunc(size - 8, 8, true);

  // Reserve format & version info
  for (let i = 0; i < 9; i++) {
    if (!resv[8][i]) resv[8][i] = 1;
    if (!resv[i][8]) resv[i][8] = 1;
  }
  for (let i = 0; i < 8; i++) {
    resv[8][size - 1 - i] = 1;
    if (i < 7) resv[size - 1 - i][8] = 1;
  }
  if (ver >= 7) {
    for (let i = 0; i < 6; i++) for (let j = 0; j < 3; j++) {
      resv[i][size - 11 + j] = 1;
      resv[size - 11 + j][i] = 1;
    }
  }

  const bitStream = [];
  for (const byte of finalCW) for (let b = 7; b >= 0; b--) bitStream.push((byte >> b) & 1);

  let bi = 0;
  let up = true;
  for (let col = size - 1; col > 0; col -= 2) {
    if (col === 6) col--;
    for (let i = 0; i < size; i++) {
      const r = up ? size - 1 - i : i;
      for (const c of [col, col - 1]) {
        if (!resv[r][c]) {
          const bit = bi < bitStream.length ? bitStream[bi++] : 0;
          const masked = ((r + c) % 2 === 0) ? (bit ^ 1) : bit; // mask 0
          mat[r][c] = masked;
        }
      }
    }
    up = !up;
  }

  // Format info for ECC-L (01) + Mask 0 (000) => 5-bit 01000, BCH + mask 101010000010010 => 0x77c4
  const fmt = 0x77c4;
  const fBits = [];
  for (let i = 14; i >= 0; i--) fBits.push((fmt >> i) & 1);
  const fCoords1 = [[8,0],[8,1],[8,2],[8,3],[8,4],[8,5],[8,7],[8,8],[7,8],[5,8],[4,8],[3,8],[2,8],[1,8],[0,8]];
  for (let i = 0; i < 15; i++) mat[fCoords1[i][0]][fCoords1[i][1]] = fBits[i];
  for (let i = 0; i < 7; i++) mat[size - 1 - i][8] = fBits[i];
  for (let i = 7; i < 15; i++) mat[8][size - 15 + i] = fBits[i];

  if (ver >= 7) {
    let v = ver << 12;
    for (let i = 17; i >= 12; i--) if ((v >> i) & 1) v ^= (0x1f25 << (i - 12));
    const vInfo = (ver << 12) | v;
    for (let i = 0; i < 18; i++) {
      const bit = (vInfo >> i) & 1;
      const r = Math.floor(i / 3), c = size - 11 + (i % 3);
      mat[r][c] = bit;
      mat[c][r] = bit;
    }
  }
  return mat;
}

export function renderQRSvg(text, px = 148) {
  const mat = encodeBytes(text);
  if (!mat) {
    return `<div style="font-size:11px;color:#333;padding:8px">链接较长，请直接复制</div>`;
  }
  const n = mat.length;
  const quiet = 2;
  const total = n + quiet * 2;
  let paths = '';
  for (let r = 0; r < n; r++) {
    for (let c = 0; c < n; c++) {
      if (mat[r][c] === 1) {
        paths += `M${c + quiet},${r + quiet}h1v1h-1z`;
      }
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${px}" height="${px}" viewBox="0 0 ${total} ${total}" shape-rendering="crispEdges"><rect width="${total}" height="${total}" fill="#ffffff"/><path d="${paths}" fill="#111111"/></svg>`;
}
