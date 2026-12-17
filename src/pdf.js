import fs from 'node:fs/promises';
import path from 'node:path';
import zlib from 'node:zlib';

export const PORTAL_LIMITS = [
  { id: '500kb', label: '500 KB (strict web/visa portals)', maxBytes: 500 * 1024 },
  { id: '1mb', label: '1 MB (HR/tax/banking portals)', maxBytes: 1024 * 1024 },
  { id: '2mb', label: '2 MB (standard government portals)', maxBytes: 2 * 1024 * 1024 },
  { id: '6mb_uscis', label: '6 MB (USCIS online filing limit)', maxBytes: 6 * 1024 * 1024 },
];

const ACTIVE_CONTENT_TOKENS = [
  {
    token: '/JavaScript',
    pattern: /\/JavaScript(?![A-Za-z0-9_])/g,
    severity: 'high',
    description: 'Embedded PDF JavaScript action dictionary.',
  },
  {
    token: '/JS',
    pattern: /\/JS(?![A-Za-z0-9_])/g,
    severity: 'high',
    description: 'Inline or referenced JavaScript code entry.',
  },
  {
    token: '/OpenAction',
    pattern: /\/OpenAction(?![A-Za-z0-9_])/g,
    severity: 'high',
    description: 'Action triggered automatically when the document opens.',
  },
  {
    token: '/AA',
    pattern: /\/AA(?![A-Za-z0-9_])/g,
    severity: 'high',
    description: 'Additional Actions triggered on page open/close, focus, or field events.',
  },
  {
    token: '/Launch',
    pattern: /\/Launch(?![A-Za-z0-9_])/g,
    severity: 'high',
    description: 'Action attempting to launch an external application or file.',
  },
  {
    token: '/SubmitForm',
    pattern: /\/SubmitForm(?![A-Za-z0-9_])/g,
    severity: 'medium',
    description: 'Form submission action capable of sending field data to a remote URL.',
  },
  {
    token: '/URI',
    pattern: /\/URI(?![A-Za-z0-9_])/g,
    severity: 'low',
    description: 'External hyperlink action (normal in documents, worth auditing in untrusted files).',
  },
];

// Exact byte-length-preserving replacement tokens so PDF xref byte offsets remain valid (ISO 32000-1 §7.3.7).
const NEUTRALIZE_MAP = [
  { token: '/JavaScript', replacement: '/NoScriptXX', pattern: /\/JavaScript(?![A-Za-z0-9_])/g },
  { token: '/JS', replacement: '/NX', pattern: /\/JS(?![A-Za-z0-9_])/g },
  { token: '/OpenAction', replacement: '/NoOpAction', pattern: /\/OpenAction(?![A-Za-z0-9_])/g },
  { token: '/AA', replacement: '/XA', pattern: /\/AA(?![A-Za-z0-9_])/g },
  { token: '/Launch', replacement: '/NoLnch', pattern: /\/Launch(?![A-Za-z0-9_])/g },
  { token: '/SubmitForm', replacement: '/NoSubmForm', pattern: /\/SubmitForm(?![A-Za-z0-9_])/g },
];

const URI_NEUTRALIZE = {
  token: '/URI',
  replacement: '/NRI',
  pattern: /\/URI(?![A-Za-z0-9_])/g,
};

export const MAX_PDF_BYTES = 25 * 1024 * 1024; // 25 MB hard cap
export const MAX_INFLATE_BYTES = 8 * 1024 * 1024; // 8 MB per FlateDecode stream (anti-zip-bomb)

/**
 * Load a PDF from either a local file path or a base64 string.
 * Everything stays strictly on the local machine.
 */
export async function loadPdfBuffer({ path: filePath, base64 } = {}) {
  if (!filePath && !base64) {
    throw new Error('Provide either "path" (local PDF file path) or "base64" (base64-encoded PDF).');
  }
  let buffer;
  let source;
  if (filePath) {
    const resolved = path.resolve(filePath);
    const stat = await fs.stat(resolved);
    if (stat.size > MAX_PDF_BYTES) {
      throw new Error(`Input (${resolved}) exceeds maximum allowed size of ${MAX_PDF_BYTES} bytes.`);
    }
    buffer = await fs.readFile(resolved);
    source = resolved;
  } else {
    const cleaned = String(base64).replace(/^data:application\/pdf;base64,/, '').trim();
    if (cleaned.length > Math.ceil((MAX_PDF_BYTES * 4) / 3) + 16) {
      throw new Error(`Base64 PDF input exceeds maximum allowed size of ${MAX_PDF_BYTES} bytes.`);
    }
    buffer = Buffer.from(cleaned, 'base64');
    if (buffer.length > MAX_PDF_BYTES) {
      throw new Error(`Decoded PDF input exceeds maximum allowed size of ${MAX_PDF_BYTES} bytes.`);
    }
    source = '<base64>';
  }

  const headerWindow = buffer.subarray(0, Math.min(1024, buffer.length)).toString('latin1');
  const headerIdx = headerWindow.indexOf('%PDF-');
  if (headerIdx === -1) {
    throw new Error(`Input (${source}) does not contain a valid %PDF- header.`);
  }
  const versionMatch = headerWindow.slice(headerIdx).match(/^%PDF-(\d+\.\d+)/);
  const pdfVersion = versionMatch ? versionMatch[1] : 'unknown';

  return { buffer, source, pdfVersion };
}

/**
 * Find byte ranges of all `stream ... endstream` blocks in a PDF buffer.
 * Returns array of { dictStart, streamKeywordIndex, dataStart, dataEnd, endstreamEnd, dictText }.
 */
export function findPdfStreams(buffer) {
  const text = buffer.toString('latin1');
  const streams = [];
  const streamRe = /(?:^|[\r\n\s>\]])stream(\r\n|\n|\r)/g;
  let match;

  while ((match = streamRe.exec(text)) !== null) {
    const streamKwStart = match.index + match[0].indexOf('stream');
    const dataStart = streamKwStart + 'stream'.length + match[1].length;
    const endIdx = text.indexOf('endstream', dataStart);
    if (endIdx === -1) break;

    let dataEnd = endIdx;
    if (dataEnd > dataStart && buffer[dataEnd - 1] === 0x0a) dataEnd -= 1;
    if (dataEnd > dataStart && buffer[dataEnd - 1] === 0x0d) dataEnd -= 1;

    const dictLookbackStart = Math.max(0, streamKwStart - 1024);
    const dictSlice = text.slice(dictLookbackStart, streamKwStart);
    const lastDictOpen = dictSlice.lastIndexOf('<<');
    const dictText = lastDictOpen !== -1 ? dictSlice.slice(lastDictOpen) : dictSlice;

    streams.push({
      streamKwStart,
      dataStart,
      dataEnd,
      endstreamEnd: endIdx + 'endstream'.length,
      dictText,
    });
    streamRe.lastIndex = endIdx + 'endstream'.length;
  }

  return streams;
}

/**
 * Extract only non-stream PDF structural text (dictionaries, object headers, annotations, trailers).
 */
function extractStructureText(buffer, streams) {
  if (streams.length === 0) return buffer.toString('latin1');
  const parts = [];
  let cursor = 0;
  for (const s of streams) {
    if (s.dataStart > cursor) {
      parts.push(buffer.subarray(cursor, s.dataStart).toString('latin1'));
    }
    cursor = s.endstreamEnd;
  }
  if (cursor < buffer.length) {
    parts.push(buffer.subarray(cursor).toString('latin1'));
  }
  return parts.join('\n');
}

/**
 * Try to decompress a PDF stream if it uses FlateDecode (or return raw bytes if uncompressed).
 */
function decodeStreamBytes(buffer, streamInfo) {
  const raw = buffer.subarray(streamInfo.dataStart, streamInfo.dataEnd);
  const dict = streamInfo.dictText;

  // Skip obvious binary image/font streams to avoid noise.
  if (/\/Subtype\s*\/Image(?![A-Za-z0-9_])/.test(dict)) {
    return { text: '', decompressed: false, skipped: true };
  }

  const isFlate = /\/FlateDecode(?![A-Za-z0-9_])/.test(dict);
  if (isFlate) {
    try {
      const inflated = zlib.inflateSync(raw, { maxOutputLength: MAX_INFLATE_BYTES });
      return { text: inflated.toString('latin1'), decompressed: true, skipped: false };
    } catch {
      try {
        const inflatedRaw = zlib.inflateRawSync(raw, { maxOutputLength: MAX_INFLATE_BYTES });
        return { text: inflatedRaw.toString('latin1'), decompressed: true, skipped: false };
      } catch {
        return { text: '', decompressed: false, skipped: false };
      }
    }
  }

  // Skip other non-text binary filters.
  if (/\/(DCTDecode|JPXDecode|JBIG2Decode|CCITTFaxDecode)(?![A-Za-z0-9_])/.test(dict)) {
    return { text: '', decompressed: false, skipped: true };
  }

  return { text: raw.toString('latin1'), decompressed: false, skipped: false };
}

/**
 * Decode PDF literal string escapes inside `(...)`.
 */
function decodePdfLiteralString(raw) {
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch !== '\\') {
      out += ch;
      continue;
    }
    i += 1;
    if (i >= raw.length) break;
    const next = raw[i];
    if (next === 'n') out += '\n';
    else if (next === 'r') out += '\r';
    else if (next === 't') out += '\t';
    else if (next === 'b') out += '\b';
    else if (next === 'f') out += '\f';
    else if (next === '(' || next === ')' || next === '\\') out += next;
    else if (next === '\r' && raw[i + 1] === '\n') i += 1;
    else if (next === '\n' || next === '\r') {
      // line continuation
    } else if (next >= '0' && next <= '7') {
      let oct = next;
      if (i + 1 < raw.length && raw[i + 1] >= '0' && raw[i + 1] <= '7') {
        oct += raw[++i];
        if (i + 1 < raw.length && raw[i + 1] >= '0' && raw[i + 1] <= '7') {
          oct += raw[++i];
        }
      }
      out += String.fromCharCode(parseInt(oct, 8));
    } else {
      out += next;
    }
  }
  return out;
}

/**
 * Decode PDF hex string `<...>` (supports ASCII and UTF-16BE with BOM FEFF).
 */
function decodePdfHexString(hexRaw) {
  const clean = hexRaw.replace(/\s+/g, '');
  if (!clean || !/^[0-9A-Fa-f]+$/.test(clean)) return '';
  const padded = clean.length % 2 === 1 ? `${clean}0` : clean;
  const bytes = Buffer.from(padded, 'hex');
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    let out = '';
    for (let i = 2; i + 1 < bytes.length; i += 2) {
      out += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
    }
    return out;
  }
  return bytes.toString('latin1');
}

/**
 * Extract human-readable text segments from a PDF content stream or structure text.
 * Handles `(literal) Tj`, `[(a) -20 (b)] TJ`, `<hex> Tj`, and dictionary metadata literal strings.
 */
export function extractTextFromPdfChunk(chunkText) {
  const segments = [];

  // 1. Extract TJ arrays so split glyphs like [(123) -10 (-45-) 5 (6789)] TJ are reassembled.
  const tjArrayRe = /\[([^\]]{1,8000})\]\s*TJ/g;
  let m;
  while ((m = tjArrayRe.exec(chunkText)) !== null) {
    const body = m[1];
    let assembled = '';
    let i = 0;
    while (i < body.length) {
      if (body[i] === '(') {
        let depth = 1;
        let j = i + 1;
        while (j < body.length && depth > 0) {
          if (body[j] === '\\') {
            j += 2;
            continue;
          }
          if (body[j] === '(') depth += 1;
          else if (body[j] === ')') depth -= 1;
          j += 1;
        }
        assembled += decodePdfLiteralString(body.slice(i + 1, j - 1));
        i = j;
      } else if (body[i] === '<' && body[i + 1] !== '<') {
        const end = body.indexOf('>', i + 1);
        if (end === -1) break;
        assembled += decodePdfHexString(body.slice(i + 1, end));
        i = end + 1;
      } else {
        // Large negative kerning offset often represents a space in PDF TJ arrays
        const numMatch = body.slice(i).match(/^-?\d+(?:\.\d+)?/);
        if (numMatch) {
          const val = parseFloat(numMatch[0]);
          if (val <= -150) assembled += ' ';
          i += numMatch[0].length;
        } else {
          i += 1;
        }
      }
    }
    if (assembled.trim()) segments.push(assembled);
  }

  // 2. Extract standalone literal strings `(...)` (covers `Tj`, `'`, `"`, `/Contents (...)`, `/Title (...)`).
  let idx = 0;
  while (idx < chunkText.length) {
    if (chunkText[idx] === '(') {
      let depth = 1;
      let j = idx + 1;
      while (j < chunkText.length && depth > 0) {
        if (chunkText[j] === '\\') {
          j += 2;
          continue;
        }
        if (chunkText[j] === '(') depth += 1;
        else if (chunkText[j] === ')') depth -= 1;
        j += 1;
      }
      if (depth === 0) {
        const decoded = decodePdfLiteralString(chunkText.slice(idx + 1, j - 1));
        if (decoded.trim()) segments.push(decoded);
        idx = j;
        continue;
      }
    }
    idx += 1;
  }

  // 3. Extract hex strings `<...>` (skipping `<<` dictionary delimiters).
  const hexRe = /(?<!<)<([0-9A-Fa-f\s]{4,4000})>(?!>)/g;
  while ((m = hexRe.exec(chunkText)) !== null) {
    const decoded = decodePdfHexString(m[1]);
    if (decoded.trim() && /[\x20-\x7E]/.test(decoded)) {
      segments.push(decoded);
    }
  }

  return segments.join('\n');
}

/**
 * Validate a Turkish TC Kimlik (11-digit national ID) using the official checksum rules.
 */
export function isValidTcKimlik(raw) {
  const digits = String(raw).replace(/\D/g, '');
  if (digits.length !== 11 || digits[0] === '0') return false;
  if (/^(\d)\1{10}$/.test(digits)) return false;
  const d = Array.from(digits, Number);
  const oddSum = d[0] + d[2] + d[4] + d[6] + d[8];
  const evenSum = d[1] + d[3] + d[5] + d[7];
  const d10 = ((oddSum * 7 - evenSum) % 10 + 10) % 10;
  if (d10 !== d[9]) return false;
  const sumFirst10 = d.slice(0, 10).reduce((a, b) => a + b, 0);
  return sumFirst10 % 10 === d[10];
}

/**
 * Validate a Brazilian CPF (11-digit taxpayer ID) using official Mod-11 check digits.
 */
export function isValidBrazilCpf(raw) {
  const digits = String(raw).replace(/\D/g, '');
  if (digits.length !== 11) return false;
  if (/^(\d)\1{10}$/.test(digits)) return false;
  const d = Array.from(digits, Number);

  let sum1 = 0;
  for (let i = 0; i < 9; i += 1) sum1 += d[i] * (10 - i);
  const rem1 = (sum1 * 10) % 11;
  const check1 = rem1 === 10 ? 0 : rem1;
  if (check1 !== d[9]) return false;

  let sum2 = 0;
  for (let i = 0; i < 10; i += 1) sum2 += d[i] * (11 - i);
  const rem2 = (sum2 * 10) % 11;
  const check2 = rem2 === 10 ? 0 : rem2;
  return check2 === d[10];
}

function maskSensitiveValue(type, value) {
  if (type === 'email') {
    const [local, domain] = value.split('@');
    if (!domain) return '***';
    const prefix = local.length <= 2 ? local[0] : local.slice(0, 2);
    return `${prefix}***@${domain}`;
  }
  if (type === 'us_ssn' && value.length >= 4) {
    return `***-**-${value.slice(-4)}`;
  }
  const visible = value.length >= 8 ? 4 : Math.min(4, Math.max(2, Math.floor(value.length / 4)));
  return `${'*'.repeat(Math.max(3, value.length - visible))}${value.slice(-visible)}`;
}

/**
 * Tool 1: inspect_pdf
 */
export async function inspectPdf(options = {}) {
  const { buffer, source, pdfVersion } = await loadPdfBuffer(options);
  const streams = findPdfStreams(buffer);
  const structureText = extractStructureText(buffer, streams);

  const sizeBytes = buffer.length;
  const sizeKB = Number((sizeBytes / 1024).toFixed(2));
  const sizeMB = Number((sizeBytes / (1024 * 1024)).toFixed(3));

  const portalLimits = PORTAL_LIMITS.map((limit) => ({
    id: limit.id,
    label: limit.label,
    maxBytes: limit.maxBytes,
    pass: sizeBytes <= limit.maxBytes,
    overByBytes: sizeBytes > limit.maxBytes ? sizeBytes - limit.maxBytes : 0,
  }));

  // Page count estimate: count `/Type /Page` (not `/Pages`), fallback to `/Pages` `/Count`.
  const pageMatches = structureText.match(/\/Type\s*\/Page(?![a-zA-Z])/g);
  let pageCountEstimate = pageMatches ? pageMatches.length : 0;
  if (pageCountEstimate === 0) {
    const countMatches = [...structureText.matchAll(/\/Type\s*\/Pages[\s\S]{0,200}?\/Count\s+(\d+)/g)];
    if (countMatches.length > 0) {
      pageCountEstimate = Math.max(...countMatches.map((m) => parseInt(m[1], 10)));
    }
  }

  // AcroForm detection
  const hasAcroForm = /\/AcroForm(?![A-Za-z0-9_])/.test(structureText);
  const fieldMatches = structureText.match(/\/FT\s*\/(Tx|Btn|Ch|Sig)(?![A-Za-z0-9_])/g);
  const fieldCountEstimate = fieldMatches ? fieldMatches.length : 0;
  const hasSignatures = /\/FT\s*\/Sig(?![A-Za-z0-9_])|\/ByteRange\s*\[/.test(structureText);

  // XFA ("Please wait...") detection across structure + decoded streams
  const xfaMarkers = [];
  if (/\/XFA(?![A-Za-z0-9_])/.test(structureText)) xfaMarkers.push('/XFA dictionary entry');
  if (/\/NeedsRendering\s+true/i.test(structureText)) xfaMarkers.push('/NeedsRendering true (Dynamic XFA)');

  let hasPleaseWaitPlaceholder = /please wait\.\.\.|if this message is not eventually replaced/i.test(structureText);
  let hasXdpXml = /<xdp:xdp|http:\/\/www\.xfa\.org\/schema\//i.test(structureText);

  for (const s of streams) {
    const decoded = decodeStreamBytes(buffer, s);
    if (!decoded.text) continue;
    const textForCheck = `${decoded.text}\n${extractTextFromPdfChunk(decoded.text)}`;
    if (!hasPleaseWaitPlaceholder && /please wait\.\.\.|if this message is not eventually replaced/i.test(textForCheck)) {
      hasPleaseWaitPlaceholder = true;
    }
    if (!hasXdpXml && /<xdp:xdp|http:\/\/www\.xfa\.org\/schema\//i.test(decoded.text)) {
      hasXdpXml = true;
    }
  }

  if (hasXdpXml) xfaMarkers.push('XFA/XDP XML payload');
  if (hasPleaseWaitPlaceholder) xfaMarkers.push('"Please wait... If this message is not eventually replaced" placeholder');

  const isXfa = xfaMarkers.length > 0;
  const isDynamicXfa = isXfa && (hasPleaseWaitPlaceholder || /\/NeedsRendering\s+true/i.test(structureText) || /dynamic/i.test(structureText));

  // Active content scan on structure text
  const activeFindings = [];
  for (const rule of ACTIVE_CONTENT_TOKENS) {
    const matches = structureText.match(rule.pattern);
    if (matches && matches.length > 0) {
      activeFindings.push({
        token: rule.token,
        count: matches.length,
        severity: rule.severity,
        description: rule.description,
      });
    }
  }

  const hasHighRisk = activeFindings.some((f) => f.severity === 'high');
  const hasMediumRisk = activeFindings.some((f) => f.severity === 'medium');
  const riskLevel = hasHighRisk ? 'high' : hasMediumRisk ? 'medium' : activeFindings.length > 0 ? 'low' : 'none';
  const isEncrypted = /\/Encrypt(?![A-Za-z0-9_])/.test(structureText);

  const xfaGuidance = isXfa
    ? 'This PDF contains Adobe XFA markup. Chrome, Safari, Firefox, and macOS Preview cannot render Dynamic XFA forms and instead display the "Please wait..." fallback page. Open it in Adobe Acrobat Reader on desktop, print to a flattened static PDF, or inspect and convert locally via https://formise.app/tools/please-wait-pdf-fixer (zero upload).'
    : 'No XFA markers found. Standard PDF viewers (Chrome, Safari, Preview, mobile browsers) should render this file normally.';

  return {
    file: source,
    pdfVersion,
    sizeBytes,
    sizeKB,
    sizeMB,
    portalLimits,
    pageCountEstimate,
    isEncrypted,
    acroForm: {
      hasAcroForm,
      fieldCountEstimate,
      hasSignatures,
    },
    xfa: {
      isXfa,
      isDynamicXfa,
      hasPleaseWaitPlaceholder,
      markers: xfaMarkers,
      guidance: xfaGuidance,
    },
    activeContent: {
      hasRisks: activeFindings.length > 0,
      riskLevel,
      findings: activeFindings,
      sanitizationHint: hasHighRisk || hasMediumRisk
        ? 'Run strip_pdf_scripts to write a local sanitized copy with /JavaScript, /JS, /OpenAction, /AA, /Launch, and /SubmitForm neutralized.'
        : null,
    },
    localOnly: true,
    browserUi: 'https://formise.app/tools',
  };
}

/**
 * Tool 2: check_redaction_leak
 */
export async function checkRedactionLeak(options = {}) {
  const { maskMatches = true, customPatterns = [] } = options;
  const { buffer, source } = await loadPdfBuffer(options);
  const streams = findPdfStreams(buffer);
  const structureText = extractStructureText(buffer, streams);

  let flateStreamsDecompressed = 0;
  let streamsScanned = 0;
  let hasBlackOverlayIndicators = /\/Subtype\s*\/(Redact|Square|Ink)(?![A-Za-z0-9_])/.test(structureText);

  const textSources = [];
  const structExtracted = extractTextFromPdfChunk(structureText);
  if (structExtracted.trim()) {
    textSources.push({ location: 'pdf-structure-and-annotations', text: structExtracted });
  }

  for (let i = 0; i < streams.length; i += 1) {
    const decoded = decodeStreamBytes(buffer, streams[i]);
    if (decoded.skipped) continue;
    streamsScanned += 1;
    if (decoded.decompressed) flateStreamsDecompressed += 1;
    if (!decoded.text) continue;

    // Detect filled black/dark rectangle operators typical of visual-only "black box" redactions.
    if (
      !hasBlackOverlayIndicators &&
      /(?:^|\s)(?:0(?:\.0+)?\s+g|0(?:\.0+)?\s+0(?:\.0+)?\s+0(?:\.0+)?\s+rg)\b[\s\S]{0,120}\bre\b[\s\S]{0,40}\b(?:f\*?|F|B\*?)\b/.test(
        decoded.text,
      )
    ) {
      hasBlackOverlayIndicators = true;
    }

    const extracted = extractTextFromPdfChunk(decoded.text);
    if (extracted.trim()) {
      textSources.push({
        location: `stream-${i + 1}${decoded.decompressed ? ' (FlateDecode)' : ''}`,
        text: extracted,
      });
    }
  }

  const findings = [];
  const seen = new Set();

  const recordFinding = (type, value, location) => {
    const key = `${type}|${value}|${location}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({
      type,
      value: maskMatches ? maskSensitiveValue(type, value) : value,
      masked: maskMatches,
      location,
    });
  };

  for (const src of textSources) {
    const txt = src.text;

    // 1. US SSN (XXX-XX-XXXX or XXX XX XXXX with valid SSA area/group/serial rules)
    const ssnRe = /(?<!\d)(?!000|666|9\d\d)(\d{3})[-\s](?!00)(\d{2})[-\s](?!0000)(\d{4})(?!\d)/g;
    for (const m of txt.matchAll(ssnRe)) {
      recordFinding('us_ssn', m[0], src.location);
    }

    // 2. Turkish TC Kimlik No (11 digits validated with official TCKN checksum)
    const tcknRe = /(?<!\d)([1-9]\d{10})(?!\d)/g;
    for (const m of txt.matchAll(tcknRe)) {
      if (isValidTcKimlik(m[1])) {
        recordFinding('tr_tc_kimlik', m[1], src.location);
      }
    }

    // 3. Brazilian CPF (formatted XXX.XXX.XXX-XX or 11 digits validated with Mod-11 check digits)
    const cpfFormattedRe = /(?<!\d)(\d{3}\.\d{3}\.\d{3}-\d{2})(?!\d)/g;
    for (const m of txt.matchAll(cpfFormattedRe)) {
      if (isValidBrazilCpf(m[1])) {
        recordFinding('br_cpf', m[1], src.location);
      }
    }
    const cpfRawRe = /(?<!\d)(\d{11})(?!\d)/g;
    for (const m of txt.matchAll(cpfRawRe)) {
      // Avoid double-tagging an 11-digit number already flagged as valid TCKN unless CPF check passes and TCKN does not
      if (isValidBrazilCpf(m[1]) && !isValidTcKimlik(m[1])) {
        recordFinding('br_cpf', m[1], src.location);
      }
    }

    // 4. Email addresses
    const emailRe = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
    for (const m of txt.matchAll(emailRe)) {
      recordFinding('email', m[0], src.location);
    }

    // 5. Phone numbers (US/international formatted numbers)
    const phoneRe = /(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\d)/g;
    for (const m of txt.matchAll(phoneRe)) {
      // Skip if identical to an SSN match
      if (/^\d{3}-\d{2}-\d{4}$/.test(m[0])) continue;
      recordFinding('phone', m[0], src.location);
    }

    // 6. Optional custom literal/regex patterns
    for (const rawPattern of customPatterns) {
      if (!rawPattern || typeof rawPattern !== 'string') continue;
      try {
        const re = new RegExp(rawPattern, 'gi');
        for (const m of txt.matchAll(re)) {
          if (m[0]) recordFinding(`custom:${rawPattern}`, m[0], src.location);
        }
      } catch {
        // Fallback to case-insensitive substring check if not valid regex
        if (txt.toLowerCase().includes(rawPattern.toLowerCase())) {
          recordFinding(`custom:${rawPattern}`, rawPattern, src.location);
        }
      }
    }
  }

  const leaked = findings.length > 0;
  let recommendation;
  if (leaked && hasBlackOverlayIndicators) {
    recommendation =
      'CRITICAL: Extractable sensitive text is STILL present in the PDF text layer alongside dark rectangle/overlay elements. Anyone can copy-paste it or run pdftotext to recover it. Re-redact using true pixel rasterization (for example, locally in your browser with zero upload at https://formise.app/tools/permanently-redact-ssn-from-pdf).';
  } else if (leaked) {
    recommendation =
      'Sensitive text patterns are still extractable in the PDF text layer. Before sharing, permanently burn redactions into flattened page pixels (local zero-upload tool: https://formise.app/tools/permanently-redact-ssn-from-pdf).';
  } else {
    recommendation =
      'No extractable SSN, Turkish TC Kimlik, Brazilian CPF, email, or phone patterns were found in the scanned PDF text streams or metadata. Note: scanned images require visual review.';
  }

  return {
    file: source,
    leaked,
    totalFindings: findings.length,
    hasBlackOverlayIndicators,
    streamsScanned,
    flateStreamsDecompressed,
    findings,
    recommendation,
    localOnly: true,
    browserUi: 'https://formise.app/tools/permanently-redact-ssn-from-pdf',
  };
}

/**
 * Tool 3: strip_pdf_scripts
 * Writes a local sanitized copy neutralizing dangerous PDF action tokens
 * outside binary streams using exact byte-length-preserving replacements
 * so PDF xref offsets stay intact.
 */
export async function stripPdfScripts(options = {}) {
  const { inputPath, outputPath, base64, stripUri = false } = options;
  const { buffer, source } = await loadPdfBuffer({ path: inputPath, base64 });
  const streams = findPdfStreams(buffer);

  const rules = stripUri ? [...NEUTRALIZE_MAP, URI_NEUTRALIZE] : NEUTRALIZE_MAP;
  const neutralizedByToken = {};
  let neutralizedCount = 0;

  // Operate strictly on non-stream structural byte ranges so binary/compressed streams are never altered.
  const out = Buffer.from(buffer);
  const ranges = [];
  let cursor = 0;
  for (const s of streams) {
    if (s.dataStart > cursor) {
      ranges.push([cursor, s.dataStart]);
    }
    cursor = s.endstreamEnd;
  }
  if (cursor < out.length) {
    ranges.push([cursor, out.length]);
  }

  for (const [start, end] of ranges) {
    let segment = out.subarray(start, end).toString('latin1');
    let modified = false;

    for (const rule of rules) {
      const matches = segment.match(rule.pattern);
      if (matches && matches.length > 0) {
        neutralizedByToken[rule.token] = (neutralizedByToken[rule.token] || 0) + matches.length;
        neutralizedCount += matches.length;
        segment = segment.replace(rule.pattern, rule.replacement);
        modified = true;
      }
    }

    if (modified) {
      const replacedBuf = Buffer.from(segment, 'latin1');
      if (replacedBuf.length !== end - start) {
        throw new Error('Internal invariant violated: byte-length-preserving replacement changed length.');
      }
      replacedBuf.copy(out, start);
    }
  }

  // Verify the output contains zero remaining active script tokens.
  const verifyStreams = findPdfStreams(out);
  const verifyStruct = extractStructureText(out, verifyStreams);
  const remaining = rules
    .filter((rule) => new RegExp(rule.pattern.source).test(verifyStruct))
    .map((r) => r.token);

  let resolvedOutputPath = null;
  if (inputPath || outputPath) {
    if (outputPath) {
      resolvedOutputPath = path.resolve(outputPath);
    } else {
      const resolvedIn = path.resolve(inputPath);
      const parsed = path.parse(resolvedIn);
      resolvedOutputPath = path.join(parsed.dir, `${parsed.name}.sanitized${parsed.ext || '.pdf'}`);
    }
    if (inputPath && path.resolve(inputPath) === resolvedOutputPath) {
      throw new Error('Refusing to overwrite inputPath in-place; specify a distinct outputPath.');
    }
    await fs.writeFile(resolvedOutputPath, out);
  }

  return {
    inputFile: source,
    outputPath: resolvedOutputPath,
    outputBase64: resolvedOutputPath ? undefined : out.toString('base64'),
    originalBytes: buffer.length,
    outputBytes: out.length,
    xrefOffsetsPreserved: buffer.length === out.length,
    neutralizedCount,
    neutralizedByToken,
    verifiedClean: remaining.length === 0,
    remainingTokens: remaining,
    localOnly: true,
    note: 'Neutralized dangerous PDF action keys using byte-length-preserving tokens outside compressed streams so xref offsets remain intact.',
  };
}
