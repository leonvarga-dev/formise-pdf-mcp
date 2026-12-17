#!/usr/bin/env node
import { inspectPdf, checkRedactionLeak, stripPdfScripts } from '../src/pdf.js';
import { SERVER_INFO, startStdioServer } from '../src/mcp.js';

function printHelp() {
  const help = `formise-pdf-mcp v${SERVER_INFO.version} — 100% local zero-upload PDF diagnostic CLI & MCP server

Usage:
  formise-pdf-mcp                                Start MCP stdio server (default)
  formise-pdf-mcp mcp                            Start MCP stdio server explicitly
  formise-pdf-mcp inspect <file.pdf>             Check size limits, AcroForm, XFA ("Please wait..."), and active scripts
  formise-pdf-mcp check-redaction <file.pdf> [--unmask] [--pattern <regex>]
                                                 Scan text streams/metadata for leaked SSN, TC Kimlik, CPF, email, phone
  formise-pdf-mcp strip-scripts <in.pdf> [out.pdf] [--strip-uri]
                                                 Write a local sanitized PDF copy neutralizing /JavaScript, /OpenAction, /AA, /Launch
  formise-pdf-mcp --help | --version

Free visual browser tools (zero upload): https://formise.app/tools
`;
  process.stdout.write(help);
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === 'mcp' || cmd === '--stdio') {
    startStdioServer();
    return;
  }

  if (cmd === '-h' || cmd === '--help' || cmd === 'help') {
    printHelp();
    return;
  }

  if (cmd === '-v' || cmd === '--version') {
    process.stdout.write(`${SERVER_INFO.version}\n`);
    return;
  }

  try {
    if (cmd === 'inspect') {
      const filePath = args[1];
      if (!filePath) throw new Error('Usage: formise-pdf-mcp inspect <file.pdf>');
      const res = await inspectPdf({ path: filePath });
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      return;
    }

    if (cmd === 'check-redaction' || cmd === 'check') {
      const filePath = args[1];
      if (!filePath) throw new Error('Usage: formise-pdf-mcp check-redaction <file.pdf> [--unmask] [--pattern <regex>]');
      const maskMatches = !args.includes('--unmask');
      const customPatterns = [];
      for (let i = 2; i < args.length; i += 1) {
        if (args[i] === '--pattern' && args[i + 1]) {
          customPatterns.push(args[i + 1]);
          i += 1;
        }
      }
      const res = await checkRedactionLeak({ path: filePath, maskMatches, customPatterns });
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      if (res.leaked) process.exitCode = 2;
      return;
    }

    if (cmd === 'strip-scripts' || cmd === 'strip') {
      const positional = args.slice(1).filter((a) => !a.startsWith('--'));
      const inputPath = positional[0];
      const outputPath = positional[1];
      if (!inputPath) throw new Error('Usage: formise-pdf-mcp strip-scripts <in.pdf> [out.pdf] [--strip-uri]');
      const stripUri = args.includes('--strip-uri');
      const res = await stripPdfScripts({ inputPath, outputPath, stripUri });
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      return;
    }

    throw new Error(`Unknown command "${cmd}". Run "formise-pdf-mcp --help" for usage.`);
  } catch (err) {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  }
}

main();
