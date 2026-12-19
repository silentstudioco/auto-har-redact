// Pure ES2024 ZIP Support Bundle reader/writer + OOXML .xlsx generator with Fail-Closed ZIP-bomb protection.
// Works identically in modern Browsers (DecompressionStream/CompressionStream) and Node.js >= 22.

import { sanitizeSpreadsheetCell } from "./detectors.mjs";

export const DEFAULT_ZIP_LIMITS = Object.freeze({
  maxEntries: 100,
  maxTotalUncompressedBytes: 50 * 1024 * 1024,
  maxSingleEntryBytes: 25 * 1024 * 1024,
  maxCompressionRatio: 100
});

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function isUnsafeZipPath(name) {
  if (!name || typeof name !== "string") {
    return true;
  }
  if (name.startsWith("/") || name.startsWith("\\") || /^[A-Za-z]:/.test(name)) {
    return true;
  }
  const parts = name.replace(/\\/g, "/").split("/");
  return parts.some((seg) => seg === ".." || seg.includes("\0"));
}

async function inflateRawBounded(compressedBytes, maxBytes) {
  const ds = new DecompressionStream("deflate-raw");
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();

  const writePromise = writer.write(compressedBytes).then(() => writer.close()).catch(() => {});
  const chunks = [];
  let total = 0;

  while (true) {
    const { value, done } = await reader.read();
    if (done) {
      break;
    }
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new Error(`ZIP_BOMB_LIMIT_EXCEEDED: entry exceeded ${maxBytes} bytes during decompression`);
    }
    chunks.push(value);
  }
  await writePromise;

  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export async function extractZipBundle(inputBytes, customLimits = {}) {
  const limits = { ...DEFAULT_ZIP_LIMITS, ...customLimits };
  const bytes = inputBytes instanceof Uint8Array ? inputBytes : new Uint8Array(inputBytes);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  if (bytes.byteLength < 22) {
    throw new Error("INVALID_ZIP: archive too small");
  }

  // Locate End of Central Directory (EOCD) signature 0x06054b50
  let eocdOffset = -1;
  const minSearch = Math.max(0, bytes.byteLength - 65557);
  for (let i = bytes.byteLength - 22; i >= minSearch; i -= 1) {
    if (view.getUint32(i, true) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) {
    throw new Error("INVALID_ZIP: central directory not found");
  }

  const totalEntries = view.getUint16(eocdOffset + 10, true);
  if (totalEntries > limits.maxEntries) {
    throw new Error(`ZIP_BOMB_LIMIT_EXCEEDED: ${totalEntries} entries exceeds limit of ${limits.maxEntries}`);
  }

  const cdSize = view.getUint32(eocdOffset + 12, true);
  const cdOffset = view.getUint32(eocdOffset + 16, true);
  if (cdOffset === 0xffffffff || cdSize === 0xffffffff) {
    throw new Error("ZIP64_NOT_SUPPORTED_FAIL_CLOSED");
  }
  if (cdOffset + cdSize > bytes.byteLength) {
    throw new Error("INVALID_ZIP: corrupt central directory bounds");
  }

  const entries = [];
  let ptr = cdOffset;
  let cumulativeUncompressed = 0;
  const decoder = new TextDecoder("utf-8", { fatal: true });

  for (let idx = 0; idx < totalEntries; idx += 1) {
    if (ptr + 46 > bytes.byteLength || view.getUint32(ptr, true) !== 0x02014b50) {
      throw new Error("INVALID_ZIP: corrupt central directory entry");
    }
    const flags = view.getUint16(ptr + 8, true);
    if ((flags & 0x0001) !== 0) {
      throw new Error("ENCRYPTED_ZIP_NOT_SUPPORTED_FAIL_CLOSED");
    }
    const method = view.getUint16(ptr + 10, true);
    const expectedCrc = view.getUint32(ptr + 16, true);
    const compSize = view.getUint32(ptr + 20, true);
    const uncompSize = view.getUint32(ptr + 24, true);
    const nameLen = view.getUint16(ptr + 28, true);
    const extraLen = view.getUint16(ptr + 30, true);
    const commentLen = view.getUint16(ptr + 32, true);
    const localHeaderOffset = view.getUint32(ptr + 42, true);

    const nameBytes = bytes.subarray(ptr + 46, ptr + 46 + nameLen);
    const rawName = decoder.decode(nameBytes);
    ptr += 46 + nameLen + extraLen + commentLen;

    if (rawName.endsWith("/")) {
      continue;
    }
    if (isUnsafeZipPath(rawName)) {
      throw new Error(`UNSAFE_ZIP_PATH: ${rawName}`);
    }
    if (rawName.toLowerCase().endsWith(".zip")) {
      throw new Error(`NESTED_ZIP_REJECTED_FAIL_CLOSED: ${rawName}`);
    }
    if (uncompSize > limits.maxSingleEntryBytes) {
      throw new Error(`ZIP_BOMB_LIMIT_EXCEEDED: entry ${rawName} exceeds ${limits.maxSingleEntryBytes} bytes`);
    }
    if (compSize > 0 && uncompSize / compSize > limits.maxCompressionRatio) {
      throw new Error(`ZIP_BOMB_RATIO_EXCEEDED: entry ${rawName} exceeds ${limits.maxCompressionRatio}x compression ratio`);
    }

    if (localHeaderOffset + 30 > bytes.byteLength || view.getUint32(localHeaderOffset, true) !== 0x04034b50) {
      throw new Error(`INVALID_ZIP: corrupt local header for ${rawName}`);
    }
    const localNameLen = view.getUint16(localHeaderOffset + 26, true);
    const localExtraLen = view.getUint16(localHeaderOffset + 28, true);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + compSize;
    if (dataEnd > bytes.byteLength) {
      throw new Error(`INVALID_ZIP: truncated entry data for ${rawName}`);
    }

    const compressedSlice = bytes.subarray(dataStart, dataEnd);
    const remainingBudget = Math.min(
      limits.maxSingleEntryBytes,
      limits.maxTotalUncompressedBytes - cumulativeUncompressed
    );

    let rawContent;
    if (method === 0) {
      if (compressedSlice.byteLength > remainingBudget) {
        throw new Error("ZIP_BOMB_LIMIT_EXCEEDED: total archive size budget exceeded");
      }
      rawContent = new Uint8Array(compressedSlice);
    } else if (method === 8) {
      rawContent = await inflateRawBounded(compressedSlice, remainingBudget);
      if (compSize > 0 && rawContent.byteLength / compSize > limits.maxCompressionRatio) {
        throw new Error(`ZIP_BOMB_RATIO_EXCEEDED: runtime ratio exceeded for ${rawName}`);
      }
    } else {
      throw new Error(`UNSUPPORTED_ZIP_METHOD: ${method}`);
    }

    const actualCrc = crc32(rawContent);
    if (actualCrc !== expectedCrc) {
      throw new Error(`INVALID_ZIP_CRC: checksum mismatch for ${rawName}`);
    }
    cumulativeUncompressed += rawContent.byteLength;
    let decodedText = null;
    if (limits.allowBinary) {
      try {
        decodedText = decoder.decode(rawContent);
      } catch {
        decodedText = null;
      }
    } else {
      decodedText = decoder.decode(rawContent);
    }
    entries.push({
      name: rawName,
      bytes: rawContent,
      text: decodedText
    });
  }

  return entries;
}

export function createZipArchive(files) {
  // Pure STORE (method 0) deterministic archive builder for sanitized bundles and OOXML .xlsx exports.
  const encoder = new TextEncoder();
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const file of files) {
    const cleanName = String(file.name).replace(/^\/+/, "");
    if (isUnsafeZipPath(cleanName)) {
      throw new Error(`UNSAFE_ZIP_PATH: ${cleanName}`);
    }
    const nameBytes = encoder.encode(cleanName);
    const contentBytes = file.bytes instanceof Uint8Array
      ? file.bytes
      : encoder.encode(String(file.content ?? ""));
    const checksum = crc32(contentBytes);

    const localHeader = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(localHeader.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(6, 0x0800, true); // UTF-8 flag
    lv.setUint16(8, 0, true); // STORE
    lv.setUint16(10, 0, true);
    lv.setUint16(12, 0x21, true);
    lv.setUint32(14, checksum, true);
    lv.setUint32(18, contentBytes.length, true);
    lv.setUint32(22, contentBytes.length, true);
    lv.setUint16(26, nameBytes.length, true);
    lv.setUint16(28, 0, true);
    localHeader.set(nameBytes, 30);

    const centralHeader = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(centralHeader.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, 0x0800, true);
    cv.setUint16(10, 0, true);
    cv.setUint16(12, 0, true);
    cv.setUint16(14, 0x21, true);
    cv.setUint32(16, checksum, true);
    cv.setUint32(20, contentBytes.length, true);
    cv.setUint32(24, contentBytes.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint16(30, 0, true);
    cv.setUint16(32, 0, true);
    cv.setUint16(34, 0, true);
    cv.setUint16(36, 0, true);
    cv.setUint32(38, 0, true);
    cv.setUint32(42, offset, true);
    centralHeader.set(nameBytes, 46);

    localParts.push(localHeader, contentBytes);
    centralParts.push(centralHeader);
    offset += localHeader.length + contentBytes.length;
  }

  let cdSize = 0;
  for (const part of centralParts) {
    cdSize += part.length;
  }
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(4, 0, true);
  ev.setUint16(6, 0, true);
  ev.setUint16(8, files.length, true);
  ev.setUint16(10, files.length, true);
  ev.setUint32(12, cdSize, true);
  ev.setUint32(16, offset, true);
  ev.setUint16(20, 0, true);

  const totalSize = offset + cdSize + eocd.length;
  const archive = new Uint8Array(totalSize);
  let cursor = 0;
  for (const part of localParts) {
    archive.set(part, cursor);
    cursor += part.length;
  }
  for (const part of centralParts) {
    archive.set(part, cursor);
    cursor += part.length;
  }
  archive.set(eocd, cursor);
  return archive;
}

function escapeXml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function columnLetters(colIndexZeroBased) {
  let n = colIndexZeroBased + 1;
  let letters = "";
  while (n > 0) {
    const rem = (n - 1) % 26;
    letters = String.fromCharCode(65 + rem) + letters;
    n = Math.floor((n - 1) / 26);
  }
  return letters;
}

export function buildSafeXlsxWorkbook(sheetName, headers, rows) {
  const safeTitle = String(sheetName || "AuditSummary").replace(/[^A-Za-z0-9 _-]/g, "").slice(0, 31) || "AuditSummary";
  const allRows = [headers, ...rows];
  const rowXmlList = allRows.map((row, rIdx) => {
    const rNum = rIdx + 1;
    const cellsXml = row.map((cellVal, cIdx) => {
      const ref = `${columnLetters(cIdx)}${rNum}`;
      const safeText = escapeXml(sanitizeSpreadsheetCell(cellVal));
      return `<c r="${ref}" t="inlineStr"><is><t xml:space="preserve">${safeText}</t></is></c>`;
    }).join("");
    return `<row r="${rNum}">${cellsXml}</row>`;
  }).join("");

  const contentTypes = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
    `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
    `<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
    `<Default Extension="xml" ContentType="application/xml"/>` +
    `<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>` +
    `<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>` +
    `</Types>`;

  const rootRels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
    `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
    `<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>` +
    `</Relationships>`;

  const workbookXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
    `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">` +
    `<sheets><sheet name="${escapeXml(safeTitle)}" sheetId="1" r:id="rId1"/></sheets>` +
    `</workbook>`;

  const workbookRels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
    `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
    `<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>` +
    `</Relationships>`;

  const sheetXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
    `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">` +
    `<sheetData>${rowXmlList}</sheetData>` +
    `</worksheet>`;

  return createZipArchive([
    { name: "[Content_Types].xml", content: contentTypes },
    { name: "_rels/.rels", content: rootRels },
    { name: "xl/workbook.xml", content: workbookXml },
    { name: "xl/_rels/workbook.xml.rels", content: workbookRels },
    { name: "xl/worksheets/sheet1.xml", content: sheetXml }
  ]);
}
