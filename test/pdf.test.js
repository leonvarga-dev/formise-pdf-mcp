import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  inspectPdf,
  checkRedactionLeak,
  stripPdfScripts,
  isValidTcKimlik,
  isValidBrazilCpf,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN_PATH = path.resolve(__dirname, '../bin/formise-pdf-mcp.js');

/**
 * Helper: build a valid minimal synthetic PDF with real xref table.
 */
function buildSyntheticPdf({
  pageContent = 'BT /F1 12 Tf 72 720 Td (Hello clean world) Tj ET',
  compressStream = false,
  extraCatalog = '',
  extraObjects = [],
} = {}) {
  const rawStream = Buffer.from(pageContent, 'latin1');
  const streamData = compressStream ? zlib.deflateSync(rawStream) : rawStream;
  const filterPart = compressStream ? '/Filter /FlateDecode ' : '';

  const objects = [
    `1 0 obj\n<< /Type /Catalog /Pages 2 0 R ${extraCatalog} >>\nendobj\n`,
    `2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n`,
    `3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>\nendobj\n`,
    Buffer.concat([
      Buffer.from(`4 0 obj\n<< ${filterPart}/Length ${streamData.length} >>\nstream\n`, 'latin1'),
      streamData,
      Buffer.from('\nendstream\nendobj\n', 'latin1'),
    ]),
    ...extraObjects,
  ];

  const chunks = [Buffer.from('%PDF-1.7\n', 'latin1')];
  const offsets = [0];
  let cursor = chunks[0].length;

  for (const obj of objects) {
    const buf = Buffer.isBuffer(obj) ? obj : Buffer.from(obj, 'latin1');
    offsets.push(cursor);
    chunks.push(buf);
    cursor += buf.length;
  }

  const xrefOffset = cursor;
  let xref = `xref\n0 ${offsets.length}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i += 1) {
    xref += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  const trailer = `trailer\n<< /Size ${offsets.length} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  chunks.push(Buffer.from(xref + trailer, 'latin1'));
  return Buffer.concat(chunks);
}

test('checksum validators for Turkish TC Kimlik and Brazilian CPF', () => {
  assert.equal(isValidTcKimlik('10000000146'), true);
  assert.equal(isValidTcKimlik('10000000147'), false);
  assert.equal(isValidTcKimlik('01234567890'), false);

  assert.equal(isValidBrazilCpf('52998224725'), true);
  assert.equal(isValidBrazilCpf('529.982.247-25'), true);
  assert.equal(isValidBrazilCpf('529.982.247-26'), false);
  assert.equal(isValidBrazilCpf('111.111.111-11'), false);
});

test('inspect_pdf: clean PDF passes portal limits and has no XFA or active script risks', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'formise-pdf-test-'));
  const cleanPath = path.join(dir, 'clean.pdf');
  await fs.writeFile(cleanPath, buildSyntheticPdf());

  const result = await inspectPdf({ path: cleanPath });
  assert.equal(result.pdfVersion, '1.7');
  assert.equal(result.pageCountEstimate, 1);
  assert.equal(result.xfa.isXfa, false);
  assert.equal(result.activeContent.hasRisks, false);
  assert.equal(result.activeContent.riskLevel, 'none');
  assert.equal(result.portalLimits.every((l) => l.pass), true);
  assert.equal(result.localOnly, true);
});

test('inspect_pdf: detects Dynamic XFA ("Please wait...") and AcroForm fields', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'formise-pdf-xfa-'));
  const xfaPath = path.join(dir, 'xfa-form.pdf');
  const xfaPdf = buildSyntheticPdf({
    pageContent:
      'BT /F1 12 Tf 72 720 Td (Please wait... If this message is not eventually replaced by the proper contents of the document, your PDF viewer may not be able to display this type of document.) Tj ET',
    compressStream: true,
    extraCatalog: '/NeedsRendering true /AcroForm 5 0 R',
    extraObjects: [
      '5 0 obj\n<< /XFA 6 0 R /Fields [7 0 R] >>\nendobj\n',
      '6 0 obj\n<< /Length 58 >>\nstream\n<xdp:xdp xmlns:xdp="http://www.xfa.org/schema/xfa-data/1.0/"/>\nendstream\nendobj\n',
      '7 0 obj\n<< /FT /Tx /T (FullName) >>\nendobj\n',
    ],
  });
  await fs.writeFile(xfaPath, xfaPdf);

  const result = await inspectPdf({ path: xfaPath });
  assert.equal(result.acroForm.hasAcroForm, true);
  assert.equal(result.acroForm.fieldCountEstimate, 1);
  assert.equal(result.xfa.isXfa, true);
  assert.equal(result.xfa.isDynamicXfa, true);
  assert.equal(result.xfa.hasPleaseWaitPlaceholder, true);
  assert.ok(result.xfa.markers.length >= 3);
  assert.match(result.xfa.guidance, /formise\.app\/tools\/please-wait-pdf-fixer/);
});

test('check_redaction_leak: catches fake black-box redaction over SSN, TC Kimlik, CPF, email, phone inside FlateDecode stream', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'formise-pdf-leak-'));
  const leakedPath = path.join(dir, 'fake-redacted.pdf');
  const streamWithFakeBlackBox = [
    'BT /F1 11 Tf 72 700 Td (Applicant SSN: 123-45-6789) Tj ET',
    'BT /F1 11 Tf 72 680 Td [(TCKN: ) -10 (10000000146) -200 (CPF: 529.982.247-25)] TJ ET',
    'BT /F1 11 Tf 72 660 Td (Contact: jane.doe@example.com or (415) 555-0199) Tj ET',
    // Black rectangle drawn visually on top of the SSN without deleting the text underneath:
    '0 0 0 rg 70 695 200 18 re f',
  ].join('\n');

  await fs.writeFile(
    leakedPath,
    buildSyntheticPdf({ pageContent: streamWithFakeBlackBox, compressStream: true }),
  );

  const result = await checkRedactionLeak({ path: leakedPath });
  assert.equal(result.leaked, true);
  assert.equal(result.flateStreamsDecompressed, 1);
  assert.equal(result.hasBlackOverlayIndicators, true);
  const types = new Set(result.findings.map((f) => f.type));
  assert.ok(types.has('us_ssn'), 'should detect US SSN');
  assert.ok(types.has('tr_tc_kimlik'), 'should detect valid Turkish TC Kimlik');
  assert.ok(types.has('br_cpf'), 'should detect valid Brazilian CPF');
  assert.ok(types.has('email'), 'should detect email');
  assert.ok(types.has('phone'), 'should detect phone');
  assert.match(result.recommendation, /CRITICAL/);

  // Verify masking works by default and --unmask returns raw values
  const ssnMasked = result.findings.find((f) => f.type === 'us_ssn');
  assert.ok(ssnMasked.value.includes('*'));
  assert.ok(ssnMasked.value.endsWith('6789'));

  const unmasked = await checkRedactionLeak({ path: leakedPath, maskMatches: false });
  assert.equal(unmasked.findings.find((f) => f.type === 'us_ssn').value, '123-45-6789');
});

test('strip_pdf_scripts: neutralizes /JavaScript, /JS, /OpenAction, /AA, /Launch while preserving exact byte length & streams', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'formise-pdf-js-'));
  const dirtyPath = path.join(dir, 'scripted.pdf');
  const cleanOutPath = path.join(dir, 'scripted.clean.pdf');

  const jsPdf = buildSyntheticPdf({
    pageContent: 'BT /F1 12 Tf 72 720 Td (Invoice #42) Tj ET',
    compressStream: true,
    extraCatalog: '/OpenAction 5 0 R /AA << /WC 5 0 R >>',
    extraObjects: [
      '5 0 obj\n<< /Type /Action /S /JavaScript /JS (app.alert("hi")) >>\nendobj\n',
      '6 0 obj\n<< /Type /Action /S /Launch /F (cmd.exe) >>\nendobj\n',
    ],
  });
  await fs.writeFile(dirtyPath, jsPdf);

  const before = await inspectPdf({ path: dirtyPath });
  assert.equal(before.activeContent.hasRisks, true);
  assert.equal(before.activeContent.riskLevel, 'high');

  const stripped = await stripPdfScripts({ inputPath: dirtyPath, outputPath: cleanOutPath });
  assert.equal(stripped.verifiedClean, true);
  assert.equal(stripped.xrefOffsetsPreserved, true);
  assert.equal(stripped.originalBytes, stripped.outputBytes);
  assert.ok(stripped.neutralizedCount >= 5);
  assert.equal(stripped.neutralizedByToken['/JavaScript'], 1);
  assert.equal(stripped.neutralizedByToken['/JS'], 1);
  assert.equal(stripped.neutralizedByToken['/OpenAction'], 1);
  assert.equal(stripped.neutralizedByToken['/AA'], 1);
  assert.equal(stripped.neutralizedByToken['/Launch'], 1);

  const after = await inspectPdf({ path: cleanOutPath });
  assert.equal(after.activeContent.hasRisks, false);
  assert.equal(after.activeContent.riskLevel, 'none');
  // Ensure compressed content stream was NOT corrupted and still extracts text cleanly
  const leakCheck = await checkRedactionLeak({
    path: cleanOutPath,
    customPatterns: ['Invoice #42'],
  });
  assert.equal(leakCheck.flateStreamsDecompressed, 1);
  assert.equal(leakCheck.totalFindings, 1);
});

test('MCP stdio JSON-RPC 2.0 round-trip: initialize -> notifications/initialized -> tools/list -> tools/call', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'formise-mcp-stdio-'));
  const testPdfPath = path.join(dir, 'sample.pdf');
  await fs.writeFile(
    testPdfPath,
    buildSyntheticPdf({
      pageContent: 'BT /F1 12 Tf 72 720 Td (SSN: 456-78-9012) Tj ET\n0 0 0 rg 70 715 150 16 re f',
      compressStream: true,
    }),
  );

  const child = spawn(process.execPath, [BIN_PATH], {
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const responses = [];
  let stderrBuf = '';
  child.stderr.on('data', (chunk) => {
    stderrBuf += chunk.toString('utf8');
  });

  let stdoutBuf = '';
  const waitForResponses = (expectedCount) =>
    new Promise((resolve, reject) => {
      const timeout = setTimeout(() => {
        reject(new Error(`Timed out waiting for ${expectedCount} MCP responses; got ${responses.length}. stderr=${stderrBuf}`));
      }, 5000);

      const onData = (chunk) => {
        stdoutBuf += chunk.toString('utf8');
        let nl;
        while ((nl = stdoutBuf.indexOf('\n')) !== -1) {
          const line = stdoutBuf.slice(0, nl).trim();
          stdoutBuf = stdoutBuf.slice(nl + 1);
          if (line) responses.push(JSON.parse(line));
        }
        if (responses.length >= expectedCount) {
          clearTimeout(timeout);
          child.stdout.off('data', onData);
          resolve();
        }
      };
      child.stdout.on('data', onData);
    });

  const done = waitForResponses(4);

  const send = (obj) => child.stdin.write(`${JSON.stringify(obj)}\n`);
  send({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: {
      protocolVersion: '2025-03-26',
      capabilities: {},
      clientInfo: { name: 'node-test-client', version: '1.0.0' },
    },
  });
  send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  send({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  send({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: { name: 'inspect_pdf', arguments: { path: testPdfPath } },
  });
  send({
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: { name: 'check_redaction_leak', arguments: { path: testPdfPath } },
  });

  await done;
  child.stdin.end();

  assert.equal(stderrBuf, '');
  assert.equal(responses[0].id, 1);
  assert.equal(responses[0].result.protocolVersion, '2025-03-26');
  assert.equal(responses[0].result.serverInfo.name, 'formise-pdf-mcp');

  assert.equal(responses[1].id, 2);
  const toolNames = responses[1].result.tools.map((t) => t.name);
  assert.deepEqual(toolNames, ['inspect_pdf', 'check_redaction_leak', 'strip_pdf_scripts']);

  assert.equal(responses[2].id, 3);
  assert.equal(responses[2].result.isError, false);
  const inspected = JSON.parse(responses[2].result.content[0].text);
  assert.equal(inspected.pageCountEstimate, 1);

  assert.equal(responses[3].id, 4);
  assert.equal(responses[3].result.isError, false);
  const leaked = JSON.parse(responses[3].result.content[0].text);
  assert.equal(leaked.leaked, true);
  assert.equal(leaked.hasBlackOverlayIndicators, true);
  assert.equal(leaked.findings[0].type, 'us_ssn');
});
