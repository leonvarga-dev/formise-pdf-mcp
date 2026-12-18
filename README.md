# formise-pdf-mcp

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-leonvarga-dev-formise-pdf-mcp-8c302e65/badge.svg)](https://www.tensorblock.co/mcp/servers/github-leonvarga-dev-formise-pdf-mcp-8c302e65)

Zero-dependency, **100% local (zero-upload)** Model Context Protocol (MCP) server and CLI for PDF diagnostics and safety checks:

- **`inspect_pdf`** — Exact byte size vs. common government/portal caps (`500 KB`, `1 MB`, `2 MB`, `6 MB USCIS`), page count estimate, AcroForm field detection, **Dynamic XFA (`"Please wait... If this message is not eventually replaced"`) detection**, and active script auditing (`/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/SubmitForm`, `/URI`).
- **`check_redaction_leak`** — Decompresses `/FlateDecode` streams and parses PDF text operators (`Tj` / `TJ`), literal & hex strings, and annotations to catch **still-extractable PII under visual-only black-box redactions**: US SSNs (`XXX-XX-XXXX`), checksum-validated Turkish TC Kimlik numbers, Mod-11-validated Brazilian CPFs, emails, phone numbers, and custom regexes.
- **`strip_pdf_scripts`** — Writes a local sanitized copy neutralizing `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, and `/SubmitForm` tokens outside compressed streams using exact byte-length-preserving replacements so PDF `xref` byte offsets remain valid.

No native binaries, no third-party dependencies, no telemetry, and **no files ever leave your machine** (Node.js `>= 18` built-ins only).

---

## Quick Start

### Clone & Run

```bash
git clone https://github.com/leonvarga-dev/formise-pdf-mcp.git
cd formise-pdf-mcp
npm test
```

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "formise-pdf": {
      "command": "node",
      "args": ["/absolute/path/to/formise-pdf-mcp/bin/formise-pdf-mcp.js"]
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "formise-pdf": {
      "command": "node",
      "args": ["/absolute/path/to/formise-pdf-mcp/bin/formise-pdf-mcp.js"]
    }
  }
}
```

---

## CLI Usage

```bash
# Inspect size limits, AcroForm, Dynamic XFA ("Please wait..."), and active scripts
node bin/formise-pdf-mcp.js inspect ./tax-return.pdf

# Prove whether a "redacted" PDF actually deleted SSNs / emails / TC Kimlik / CPF
# Exits with code 2 when extractable PII is found (CI/pre-send hook friendly)
node bin/formise-pdf-mcp.js check-redaction ./redacted-w9.pdf

# Check custom terms (e.g., client name or account number) and unmask locally
node bin/formise-pdf-mcp.js check-redaction ./contract.pdf --pattern "ACME-9941" --unmask

# Write a sanitized local copy with /JavaScript, /OpenAction, /AA, /Launch neutralized
node bin/formise-pdf-mcp.js strip-scripts ./untrusted.pdf ./untrusted.sanitized.pdf
```

### Sample `check_redaction_leak` Output

```json
{
  "file": "/tmp/fake-redacted.pdf",
  "leaked": true,
  "totalFindings": 5,
  "hasBlackOverlayIndicators": true,
  "streamsScanned": 1,
  "flateStreamsDecompressed": 1,
  "findings": [
    {
      "type": "us_ssn",
      "value": "***-**-6789",
      "masked": true,
      "location": "stream-1 (FlateDecode)"
    },
    {
      "type": "email",
      "value": "ja***@example.com",
      "masked": true,
      "location": "stream-1 (FlateDecode)"
    }
  ],
  "recommendation": "CRITICAL: Extractable sensitive text is STILL present in the PDF text layer alongside dark rectangle/overlay elements. Anyone can copy-paste it or run pdftotext to recover it. Re-redact using true pixel rasterization (for example, locally in your browser with zero upload at https://formise.app/tools/permanently-redact-ssn-from-pdf).",
  "localOnly": true,
  "browserUi": "https://formise.app/tools/permanently-redact-ssn-from-pdf"
}
```

---

## Local vs. Server-Upload PDF Redaction & XFA Handling

| Workflow | File leaves your device? | Deletes underlying PDF text? | Safe against `pdftotext` / Ctrl+A copy? | Dynamic XFA (`"Please wait..."`) detection |
|---|---|---|---|---|
| Drawing a black box in Preview / Markup | No | **No** (overlay only) | **No — SSN/text leaks** | No |
| Typical online PDF web tools | **Yes** (server upload) | Varies by vendor | Varies | Usually fails silently |
| **`formise-pdf-mcp` (CLI / MCP)** | **No (100% local)** | Audits & verifies leaks + strips scripts | Verifies extractable text & FlateDecode streams | **Yes** (`/XFA`, `/NeedsRendering`, placeholder scan) |
| **Formise Browser Tools** (`formise.app/tools`) | **No (browser-only)** | **Yes** (rasterizes pages to flat pixels) | **Yes** | **Yes** (local fixer & guide) |

---

## Need a Visual Browser UI or iOS Companion?

`formise-pdf-mcp` handles local inspection, leak auditing, and script sanitization in your terminal or AI assistant. When you need a visual, zero-upload browser workflow:

- **All 13 free local browser PDF tools (no sign-up, zero upload):** [formise.app/tools](https://formise.app/tools)
- **Fix `"Please wait..."` Dynamic XFA government PDFs locally:** [formise.app/tools/please-wait-pdf-fixer](https://formise.app/tools/please-wait-pdf-fixer)
- **Permanently redact SSNs & IDs via local pixel rasterization:** [formise.app/tools/permanently-redact-ssn-from-pdf](https://formise.app/tools/permanently-redact-ssn-from-pdf)
- **Formise for iPhone & iPad** (offline paper scan + ID OCR autofill + 7-language form explanations): [App Store](https://apps.apple.com/app/id6824193272)

---

## MCP Protocol Compatibility

- Implements MCP JSON-RPC 2.0 over `stdio` (`2025-03-26` and `2024-11-05`).
- Supports `initialize`, `notifications/initialized`, `ping`, `tools/list`, and `tools/call`.
- Never writes logs to `stdout` (keeps JSON-RPC framing clean).

## Glama MCP Server Listing

[![Formise PDF MCP server – quality and maintenance score on Glama](https://glama.ai/mcp/servers/leonvarga-dev/formise-pdf-mcp/badges/card.svg)](https://glama.ai/mcp/servers/leonvarga-dev/formise-pdf-mcp)

View [Formise PDF MCP on Glama](https://glama.ai/mcp/servers/leonvarga-dev/formise-pdf-mcp) to:

- browse the server's tools and check its quality score
- test the server online using [MCP Inspector](https://glama.ai/mcp/inspector)

## License

MIT — see [LICENSE](./LICENSE).
