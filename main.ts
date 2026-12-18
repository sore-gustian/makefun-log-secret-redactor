import { readdirSync, readFileSync, writeFileSync } from "node:fs";

// Byte scanner: every character the three patterns can match is ASCII,
// and UTF-8 continuation/lead bytes are all >= 0x80, so they can never
// be mistaken for pattern characters and always count as non-word bytes
// for the card boundary. Working on bytes skips decode/encode entirely.
const WORD = 1; // [A-Za-z0-9_]
const KEYCH = 2; // [A-Za-z0-9_-]
const LOCAL = 4; // [A-Za-z0-9._%+-]
const DOM = 8; // [A-Za-z0-9.-]
const CLS = new Uint8Array(256);
for (let c = 48; c <= 57; c++) CLS[c] = WORD | KEYCH | LOCAL | DOM;
for (let c = 65; c <= 90; c++) CLS[c] = WORD | KEYCH | LOCAL | DOM;
for (let c = 97; c <= 122; c++) CLS[c] = WORD | KEYCH | LOCAL | DOM;
CLS[95] = WORD | KEYCH | LOCAL; // _
CLS[45] = KEYCH | LOCAL | DOM; // -
CLS[46] = LOCAL | DOM; // .
CLS[37] = LOCAL; // %
CLS[43] = LOCAL; // +
const KEY_NEEDLE = Buffer.from("k_");

function copyGap(dst: Buffer, src: Buffer, writePos: number, from: number, to: number): number {
  const gap = to - from;
  if (gap > 0) {
    if (gap < 64) {
      for (let k = from; k < to; k++) dst[writePos++] = src[k];
    } else {
      src.copy(dst, writePos, from, to);
      writePos += gap;
    }
  }
  return writePos;
}

// Pass 1: /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g -> [KEY] (always shrinks)
function redactKeys(buf: Buffer): Buffer {
  const len = buf.length;
  if (len < 15) return buf;
  let pos = 0;
  let writePos = -1;
  let lastEnd = 0;
  while (pos <= len - 14) {
    const idx = buf.indexOf(KEY_NEEDLE, pos);
    if (idx === -1 || idx > len - 14) break;
    let start = -1;
    if (idx >= 1) {
      const prev = buf[idx - 1];
      if (prev === 115 || prev === 112) start = idx - 1; // sk_ / pk_
      else if (prev === 102 && idx >= 2 && buf[idx - 2] === 109) start = idx - 2; // mfk_
    }
    if (start === -1) {
      pos = idx + 2;
      continue;
    }
    let end = idx + 2;
    while (end < len && (CLS[buf[end]] & KEYCH)) end++;
    if (end - idx < 14) {
      // Suffix under 12 chars; any nested prefix inside it is shorter still.
      pos = end;
      continue;
    }
    if (writePos === -1) writePos = start;
    else writePos = copyGap(buf, buf, writePos, lastEnd, start);
    buf[writePos] = 91;
    buf[writePos + 1] = 75;
    buf[writePos + 2] = 69;
    buf[writePos + 3] = 89;
    buf[writePos + 4] = 93;
    writePos += 5;
    lastEnd = end;
    pos = end;
  }
  if (writePos === -1) return buf;
  writePos = copyGap(buf, buf, writePos, lastEnd, len);
  return buf.subarray(0, writePos);
}

// Pass 2: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
// A 6-byte match grows by one, so spill to a fresh buffer only if the
// write cursor would overtake the match being read.
function redactEmails(buf: Buffer): Buffer {
  const len = buf.length;
  if (len < 6) return buf;
  let pos = 1;
  let dst = buf;
  let writePos = -1;
  let lastEnd = 0;
  while (pos <= len - 5) {
    const at = buf.indexOf(64, pos);
    if (at === -1 || at > len - 5) break;
    if (at === lastEnd || !(CLS[buf[at - 1]] & LOCAL)) {
      pos = at + 1;
      continue;
    }
    // Forward domain scan, remembering the last valid ".letters" end:
    // that is exactly where the greedy regex with backtracking lands.
    let i = at + 1;
    let bestEnd = -1;
    while (i < len) {
      const c = buf[i];
      if (c === 46 && i > at + 1) {
        let j = i + 1;
        while (j < len && ((buf[j] | 32) - 97) >>> 0 < 26) j++;
        if (j - i >= 3) bestEnd = j;
        i = j;
        continue;
      }
      if (!(CLS[c] & DOM)) break;
      i++;
    }
    if (bestEnd === -1) {
      pos = i;
      continue;
    }
    let start = at - 1;
    while (start > lastEnd && (CLS[buf[start - 1]] & LOCAL)) start--;
    if (writePos === -1) {
      if (start + 7 > bestEnd) {
        const rem = len - bestEnd;
        dst = Buffer.allocUnsafe(start + 7 + rem + ((rem / 6) | 0));
        buf.copy(dst, 0, 0, start);
      }
      writePos = start;
    } else {
      const gap = start - lastEnd;
      if (dst === buf && writePos + gap + 7 > bestEnd) {
        const rem = len - bestEnd;
        dst = Buffer.allocUnsafe(writePos + gap + 7 + rem + ((rem / 6) | 0));
        buf.copy(dst, 0, 0, writePos);
      }
      writePos = copyGap(dst, buf, writePos, lastEnd, start);
    }
    dst[writePos] = 91;
    dst[writePos + 1] = 69;
    dst[writePos + 2] = 77;
    dst[writePos + 3] = 65;
    dst[writePos + 4] = 73;
    dst[writePos + 5] = 76;
    dst[writePos + 6] = 93;
    writePos += 7;
    lastEnd = bestEnd;
    pos = bestEnd;
  }
  if (writePos === -1) return buf;
  writePos = copyGap(dst, buf, writePos, lastEnd, len);
  return dst.subarray(0, writePos);
}

// Pass 3: /\b(?:\d{4}[- ]?){3}\d{4}\b/g -> [CARD] (always shrinks)
function redactCards(buf: Buffer): Buffer {
  const len = buf.length;
  if (len < 16) return buf;
  const limit = len - 16;
  let i = 0;
  let writePos = -1;
  let lastEnd = 0;
  while (i <= limit) {
    // If buf[i+3] is not a digit, no four-digit group starts at i..i+3.
    if (((buf[i + 3] - 48) >>> 0) > 9) { i += 4; continue; }
    if (((buf[i + 2] - 48) >>> 0) > 9) { i += 3; continue; }
    if (((buf[i + 1] - 48) >>> 0) > 9) { i += 2; continue; }
    if (((buf[i] - 48) >>> 0) > 9) { i += 1; continue; }
    if (i > 0 && (CLS[buf[i - 1]] & WORD)) {
      // No boundary here; starts inside this digit run have none either.
      i += 4;
      while (i <= limit && ((buf[i] - 48) >>> 0) < 10) i++;
      continue;
    }
    let p = i + 4;
    let ok = true;
    for (let g = 0; g < 3; g++) {
      const sep = buf[p];
      if (sep === 45 || sep === 32) p++;
      if (p + 4 > len ||
          ((buf[p] - 48) >>> 0) > 9 || ((buf[p + 1] - 48) >>> 0) > 9 ||
          ((buf[p + 2] - 48) >>> 0) > 9 || ((buf[p + 3] - 48) >>> 0) > 9) {
        ok = false;
        break;
      }
      p += 4;
    }
    if (ok && (p === len || !(CLS[buf[p]] & WORD))) {
      if (writePos === -1) writePos = i;
      else writePos = copyGap(buf, buf, writePos, lastEnd, i);
      buf[writePos] = 91;
      buf[writePos + 1] = 67;
      buf[writePos + 2] = 65;
      buf[writePos + 3] = 82;
      buf[writePos + 4] = 68;
      buf[writePos + 5] = 93;
      writePos += 6;
      lastEnd = p;
      i = p;
      continue;
    }
    i += 4; // i+1..i+3 are preceded by digits, so no boundary there
  }
  if (writePos === -1) return buf;
  writePos = copyGap(buf, buf, writePos, lastEnd, len);
  return buf.subarray(0, writePos);
}

const inName = readdirSync("/input")[0];
let buf = readFileSync("/input/" + inName);
buf = redactKeys(buf);
buf = redactEmails(buf);
buf = redactCards(buf);
writeFileSync("/output/" + inName.slice(0, -3) + ".out", buf);
