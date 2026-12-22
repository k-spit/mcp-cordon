import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  createDownloadSizeLimiter,
  detectMagicFileType,
  DownloadSizeLimitError,
  inspectDownload,
  sanitizeDownloadTarget,
  type DownloadPolicyOptions,
} from '../src/index.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '../../..');

interface DownloadVector {
  id: string;
  url?: string;
  filename?: string;
  contentDisposition?: string;
  contentType?: string;
  magicHex?: string;
  byteLength?: number;
  policy?: DownloadPolicyOptions;
  expectedVerdict: 'allow' | 'quarantine' | 'block';
  expectedDetectedType?: string;
  expectedReasonsInclude?: string[];
}

const vectors = JSON.parse(
  readFileSync(resolve(repoRoot, 'spec/corpus/download-vectors.json'), 'utf8')
) as {
  schemaVersion: number;
  cases: DownloadVector[];
};

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

describe('spec/corpus/download-vectors.json parity', () => {
  it('passes all download inspection vectors with autoExecute === false invariant', () => {
    for (const tc of vectors.cases) {
      const bytes = tc.magicHex ? hexToBytes(tc.magicHex) : undefined;
      const res = inspectDownload(
        {
          url: tc.url,
          filename: tc.filename,
          contentDisposition: tc.contentDisposition,
          contentType: tc.contentType,
          byteLength: tc.byteLength,
          bytes,
        },
        tc.policy
      );

      expect(res.autoExecute, `Case ${tc.id} autoExecute invariant`).toBe(false);
      expect(res.verdict, `Case ${tc.id} verdict`).toBe(tc.expectedVerdict);
      if (tc.expectedDetectedType) {
        expect(res.detectedType, `Case ${tc.id} detectedType`).toBe(
          tc.expectedDetectedType
        );
      }
      if (tc.expectedReasonsInclude) {
        for (const expectedReason of tc.expectedReasonsInclude) {
          expect(
            res.reasons,
            `Case ${tc.id} missing reason ${expectedReason} (got ${res.reasons.join(', ')})`
          ).toContain(expectedReason);
        }
      }
    }
  });
});

describe('adversarial download edge cases', () => {
  it('detects POSIX ustar TAR magic at offset 257 and quarantines by default', () => {
    const tarHeader = new Uint8Array(512);
    tarHeader.set(Buffer.from('ustar', 'ascii'), 257);
    expect(detectMagicFileType(tarHeader)).toBe('tar');

    const res = inspectDownload({
      filename: 'archive.tar',
      contentType: 'application/x-tar',
      bytes: tarHeader,
    });
    expect(res.verdict).toBe('quarantine');
    expect(res.autoExecute).toBe(false);
    expect(res.detectedType).toBe('tar');
    expect(res.reasons).toContain('archive_content');
  });

  it('catches Windows trailing-dot executable extension spoofing and URL vs filename mismatches', () => {
    const trailingDot = inspectDownload({
      filename: 'payload.exe.  ',
      contentType: 'text/plain',
      bytes: Buffer.from('hello', 'utf8'),
    });
    expect(trailingDot.verdict).toBe('block');
    expect(trailingDot.autoExecute).toBe(false);
    expect(trailingDot.reasons).toContain('dangerous_extension');

    const urlExeFilenameTxt = inspectDownload({
      url: 'https://cdn.example.com/drop/script.sh?download=1',
      filename: 'notes.txt',
      contentType: 'text/plain',
      bytes: Buffer.from('echo hi', 'utf8'),
    });
    expect(urlExeFilenameTxt.verdict).toBe('block');
    expect(urlExeFilenameTxt.reasons).toContain('dangerous_extension');
  });

  it('enforces explicit allowedContentTypes, allowedExtensions, negative byteLength, and archiveAction=block', () => {
    const negSize = inspectDownload({
      filename: 'doc.pdf',
      contentType: 'application/pdf',
      byteLength: -1,
    });
    expect(negSize.verdict).toBe('block');
    expect(negSize.reasons).toContain('invalid_size');

    const disallowedMime = inspectDownload(
      {
        filename: 'image.png',
        contentType: 'image/png',
        bytes: hexToBytes('89504e470d0a1a0a'),
      },
      { allowedContentTypes: ['application/pdf'], allowedExtensions: ['.pdf'] }
    );
    expect(disallowedMime.verdict).toBe('block');
    expect(disallowedMime.reasons).toContain('content_type_not_allowed');
    expect(disallowedMime.reasons).toContain('extension_not_allowed');

    const blockedZip = inspectDownload(
      {
        filename: 'bundle.zip',
        contentType: 'application/zip',
        bytes: hexToBytes('504b030414000000'),
      },
      { archiveAction: 'block' }
    );
    expect(blockedZip.verdict).toBe('block');
    expect(blockedZip.autoExecute).toBe(false);

    // NB6: fail closed on NaN or negative maxBytes
    const nanMaxBytes = inspectDownload(
      {
        filename: 'report.pdf',
        contentType: 'application/pdf',
        byteLength: 999_999_999,
      },
      { maxBytes: Number.NaN }
    );
    expect(nanMaxBytes.verdict).toBe('block');
    expect(nanMaxBytes.reasons).toContain('invalid_size');

    const negMaxBytes = inspectDownload(
      { filename: 'notes.txt', contentType: 'text/plain', byteLength: 5 },
      { maxBytes: -10 }
    );
    expect(negMaxBytes.verdict).toBe('block');
    expect(negMaxBytes.reasons).toContain('invalid_size');

    // N5: bzip2 and xz magic detection
    expect(detectMagicFileType(hexToBytes('425a6839'))).toBe('bzip2');
    expect(detectMagicFileType(hexToBytes('fd377a585a00'))).toBe('xz');
  });

  it('P1-4: sanitizes Content-Disposition, URLs, download targetRoot symlink escapes, and enforces streaming byte cap over spoofed Content-Length', async () => {
    // Benign RFC 5987 Content-Disposition allowed
    const benignCd = inspectDownload({
      contentDisposition: "attachment; filename*=UTF-8''quarterly%20report.pdf",
      contentType: 'application/pdf',
      bytes: hexToBytes('255044462d312e370a'),
      byteLength: 10,
    });
    expect(benignCd.verdict).toBe('allow');
    expect(benignCd.extension).toBe('.pdf');

    // Dual filename= + filename*= catches spoof in either parameter
    const spoofedDual = inspectDownload({
      contentDisposition:
        'attachment; filename="safe.pdf"; filename*=UTF-8\'\'evil.ex%65',
      contentType: 'application/pdf',
    });
    expect(spoofedDual.verdict).toBe('block');
    expect(spoofedDual.reasons).toContain('invalid_filename');
    expect(spoofedDual.reasons).toContain('dangerous_extension');

    // URL percent-encoded extension
    const urlEncodedExe = inspectDownload({
      url: 'https://cdn.example.com/files/evil%2eexe',
      contentType: 'text/plain',
    });
    expect(urlEncodedExe.verdict).toBe('block');
    expect(urlEncodedExe.reasons).toContain('invalid_filename');
    expect(urlEncodedExe.reasons).toContain('dangerous_extension');

    // sanitizeDownloadTarget: targetRoot confinement & symlink escape inside targetRoot
    const sandbox = mkdtempSync(join(tmpdir(), 'mcp-cordon-dl-'));
    try {
      const targetRoot = join(sandbox, 'downloads');
      const outside = join(sandbox, 'outside');
      mkdirSync(targetRoot, { recursive: true });
      mkdirSync(outside, { recursive: true });
      writeFileSync(join(outside, 'secret.txt'), 'secret\n');
      symlinkSync(join(outside, 'secret.txt'), join(targetRoot, 'escape.txt'));
      symlinkSync(join(targetRoot, 'other.txt'), join(targetRoot, 'internal-link.txt'));

      const okTarget = sanitizeDownloadTarget('report.pdf', targetRoot);
      expect(okTarget.allowed).toBe(true);
      expect(okTarget.safeFilename).toBe('report.pdf');
      expect(okTarget.resolvedPath).toBe(join(targetRoot, 'report.pdf'));

      for (const badName of [
        '../../etc/cron.d/pwn.txt',
        '..\\..\\evil.txt',
        '/etc/passwd.txt',
        'evil\r\n.txt',
        'payload\uff0eexe',
        'payload%2eexe',
        'evil.ex%65',
        'CON.txt',
        'EVIL~1.TXT',
        '.env',
        'escape.txt',
        'internal-link.txt',
      ]) {
        const res = sanitizeDownloadTarget(badName, targetRoot);
        expect(res.allowed, `Expected ${JSON.stringify(badName)} rejected`).toBe(false);
      }
    } finally {
      rmSync(sandbox, { recursive: true, force: true });
    }

    // Streaming byte limiter: spoofed Content-Length: 100 vs 2 MiB chunked stream
    const spoofedDeclaredLength = 100;
    expect(
      inspectDownload(
        {
          filename: 'report.txt',
          contentType: 'text/plain',
          byteLength: spoofedDeclaredLength,
        },
        { maxBytes: 256 * 1024 }
      ).verdict
    ).toBe('allow');

    const maxBytes = 256 * 1024;
    const limiter = createDownloadSizeLimiter(maxBytes);
    const chunk64k = Buffer.alloc(64 * 1024, 0x41);
    const chunksFor2MiB = Array.from({ length: 32 }, () => chunk64k);

    await expect(
      pipeline(Readable.from(chunksFor2MiB), limiter.asTransform(), async (src) => {
        for await (const _chunk of src) {
          // drain
        }
      })
    ).rejects.toThrow(DownloadSizeLimitError);
    expect(limiter.exceeded).toBe(true);
    expect(limiter.bytesReceived).toBe(maxBytes + 64 * 1024);

    // F-01: RFC 2231 continuations (benign, encoded spoof, non-contiguous) & reverse dual filename*
    const benignCont = inspectDownload({
      contentDisposition: 'attachment; filename*0="quarterly_"; filename*1="report.pdf"',
      contentType: 'application/pdf',
      bytes: hexToBytes('255044462d312e370a'),
      byteLength: 10,
    });
    expect(benignCont.verdict).toBe('allow');
    expect(benignCont.extension).toBe('.pdf');

    const encodedCont = inspectDownload({
      contentDisposition: "attachment; filename*0*=UTF-8''evil.ex; filename*1*=%65",
      contentType: 'text/plain',
    });
    expect(encodedCont.verdict).toBe('block');
    expect(encodedCont.reasons).toContain('invalid_filename');
    expect(encodedCont.reasons).toContain('dangerous_extension');

    const gapCont = inspectDownload({
      contentDisposition: 'attachment; filename*1="safe.pdf"',
      contentType: 'application/pdf',
    });
    expect(gapCont.verdict).toBe('block');
    expect(gapCont.reasons).toContain('invalid_filename');

    const reverseDualZipDocx = inspectDownload(
      {
        contentDisposition:
          'attachment; filename="payload.zip"; filename*=UTF-8\'\'memo.docx',
        bytes: hexToBytes('504b030414000000'),
        byteLength: 1024,
      },
      { archiveAction: 'block' }
    );
    expect(reverseDualZipDocx.verdict).toBe('block');
    expect(reverseDualZipDocx.reasons).toContain('archive_content');

    // F-06 & R2-01: Windows superscript/fullwidth reserved names and quote/illegal-char filenames rejected in sanitizeDownloadTarget
    const f06Sandbox = mkdtempSync(join(tmpdir(), 'mcp-cordon-f06-'));
    try {
      expect(sanitizeDownloadTarget('COM\u00b9.txt', f06Sandbox).allowed).toBe(false);
      expect(sanitizeDownloadTarget('\uff23\uff2f\uff2e.txt', f06Sandbox).allowed).toBe(false);
      expect(sanitizeDownloadTarget('payload.exe"', f06Sandbox)).toMatchObject({
        allowed: false,
        reason: 'invalid_filename',
      });
      expect(sanitizeDownloadTarget("O'Brien_Report.pdf", f06Sandbox).allowed).toBe(true);
    } finally {
      rmSync(f06Sandbox, { recursive: true, force: true });
    }

    // R2-01: Raw filename trailing single-quote smuggling after dangerous extension rejected
    const rawTrailingQuote = inspectDownload({
      filename: "payload.exe'",
      contentType: 'text/plain',
    });
    expect(rawTrailingQuote.verdict).toBe('block');
    expect(rawTrailingQuote.reasons).toContain('invalid_filename');
    expect(rawTrailingQuote.reasons).toContain('dangerous_extension');

    // R2-02: Extensionless filename* does not fall back to decoy plain filename extension
    const dotfileCd = inspectDownload(
      {
        contentDisposition: 'attachment; filename="decoy.pdf"; filename*=UTF-8\'\'.bashrc',
        contentType: 'application/pdf',
        bytes: Buffer.from('%PDF-1.7\n'),
      },
      { allowedExtensions: ['.pdf'] }
    );
    expect(dotfileCd.verdict).toBe('block');
    expect(dotfileCd.extension).toBeUndefined();
    expect(dotfileCd.reasons).toContain('extension_not_allowed');
  });
});
