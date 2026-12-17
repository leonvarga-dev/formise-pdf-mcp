import readline from 'node:readline';
import { inspectPdf, checkRedactionLeak, stripPdfScripts } from './pdf.js';

export const SERVER_INFO = {
  name: 'formise-pdf-mcp',
  version: '1.0.0',
};

const SUPPORTED_PROTOCOL_VERSIONS = ['2025-03-26', '2024-11-05'];

export const TOOLS = [
  {
    name: 'inspect_pdf',
    description:
      'Inspect a local PDF (zero upload) for exact byte size vs common government/portal limits (500 KB, 1 MB, 2 MB, 6 MB USCIS), page count estimate, AcroForm fields, Dynamic XFA ("Please wait...") markers, and active content risks (/JavaScript, /JS, /OpenAction, /AA, /Launch, /SubmitForm, /URI).',
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'Absolute or relative local path to the PDF file.',
        },
        base64: {
          type: 'string',
          description: 'Optional base64-encoded PDF contents (alternative to path).',
        },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: 'check_redaction_leak',
    description:
      'Scan a local PDF (including FlateDecode streams, literal/hex strings, and annotations) for still-extractable sensitive text — US SSN, Turkish TC Kimlik (checksum-validated), Brazilian CPF (Mod-11 validated), emails, and phone numbers — to verify whether a "redacted" PDF actually deleted text or only drew a black box over it.',
    inputSchema: {
      type: 'object',
      properties: {
        path: {
          type: 'string',
          description: 'Absolute or relative local path to the PDF file.',
        },
        base64: {
          type: 'string',
          description: 'Optional base64-encoded PDF contents (alternative to path).',
        },
        maskMatches: {
          type: 'boolean',
          description: 'Mask detected PII values in output (default: true). Set false to inspect exact strings locally.',
          default: true,
        },
        customPatterns: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional list of additional regex or literal strings to check for leaks (e.g., client name or account number).',
        },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: 'strip_pdf_scripts',
    description:
      'Write a local sanitized copy of a PDF with dangerous active tokens (/JavaScript, /JS, /OpenAction, /AA, /Launch, /SubmitForm, and optionally /URI) neutralized outside compressed streams using byte-length-preserving replacements so xref offsets remain intact.',
    inputSchema: {
      type: 'object',
      properties: {
        inputPath: {
          type: 'string',
          description: 'Local path to the input PDF file.',
        },
        outputPath: {
          type: 'string',
          description: 'Optional output path for the sanitized PDF (defaults to <input>.sanitized.pdf).',
        },
        base64: {
          type: 'string',
          description: 'Optional base64-encoded input PDF (returns outputBase64 when inputPath/outputPath are omitted).',
        },
        stripUri: {
          type: 'boolean',
          description: 'Also neutralize /URI hyperlink tokens (default: false).',
          default: false,
        },
      },
      additionalProperties: false,
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
];

export async function handleJsonRpcMessage(message) {
  if (!message || typeof message !== 'object' || message.jsonrpc !== '2.0') {
    return {
      jsonrpc: '2.0',
      id: message?.id ?? null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request.' },
    };
  }

  const { id, method, params } = message;
  const isNotification = id === undefined || id === null;

  // Notifications must never produce a response.
  if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
    return null;
  }

  if (method === 'initialize') {
    const requestedVersion = params?.protocolVersion;
    const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(requestedVersion)
      ? requestedVersion
      : SUPPORTED_PROTOCOL_VERSIONS[0];
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: SERVER_INFO,
        instructions:
          'All tools run 100% locally with zero file uploads. Use inspect_pdf, check_redaction_leak, and strip_pdf_scripts on local PDF paths or base64 payloads.',
      },
    };
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: { tools: TOOLS },
    };
  }

  if (method === 'tools/call') {
    const toolName = params?.name;
    const args = params?.arguments ?? {};
    try {
      let data;
      if (toolName === 'inspect_pdf') {
        data = await inspectPdf(args);
      } else if (toolName === 'check_redaction_leak') {
        data = await checkRedactionLeak(args);
      } else if (toolName === 'strip_pdf_scripts') {
        data = await stripPdfScripts(args);
      } else {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32602, message: `Unknown tool: ${String(toolName)}` },
        };
      }

      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [
            {
              type: 'text',
              text: JSON.stringify(data, null, 2),
            },
          ],
          isError: false,
        },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [
            {
              type: 'text',
              text: `Error running ${String(toolName)}: ${err instanceof Error ? err.message : String(err)}`,
            },
          ],
          isError: true,
        },
      };
    }
  }

  if (isNotification) {
    return null;
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${String(method)}` },
  };
}

export function startStdioServer(input = process.stdin, output = process.stdout) {
  const rl = readline.createInterface({ input, crlfDelay: Infinity });

  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      const parseErr = {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error: invalid JSON.' },
      };
      output.write(`${JSON.stringify(parseErr)}\n`);
      return;
    }

    const response = await handleJsonRpcMessage(msg);
    if (response !== null) {
      output.write(`${JSON.stringify(response)}\n`);
    }
  });

  return rl;
}
