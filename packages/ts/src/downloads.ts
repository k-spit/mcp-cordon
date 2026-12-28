/**
 * Download content-type, extension, byte-size, leading magic-byte inspection,
 * filename/Content-Disposition sanitization, symlink-safe target confinement,
 * and streaming cumulative byte-limit enforcement with a strict `autoExecute: false` invariant.
 *
 * Strictly zero runtime dependencies (Node built-ins only).
 * Core `inspectDownload` and `detectMagicFileType` remain strictly zero-I/O.
 */

import { closeSync, constants as fsConstants, lstatSync, openSync, writeSync } from 'node:fs';
import { join } from 'node:path';
import { Transform, type TransformCallback } from 'node:stream';
import {
  checkPath,
  resolvePathSymlinkSafe,
  SymlinkLoopError,
  type PathDenyReason,
} from './paths.js';
import { resolveRecoveryHint } from './recovery.js';

export type DownloadVerdict = 'allow' | 'quarantine' | 'block';

export type MagicFileType =
  | 'elf'
  | 'pe_mz'
  | 'macho_32'
  | 'macho_64'
  | 'macho_universal'
  | 'java_class'
  | 'shebang_script'
  | 'windows_lnk'
  | 'ole_compound'
  | 'wasm'
  | 'zip'
  | 'gzip'
  | 'tar'
  | 'rar'
  | 'seven_zip'
  | 'bzip2'
  | 'xz'
  | 'zstd'
  | 'pdf'
  | 'png'
  | 'jpeg'
  | 'gif'
  | 'webp';

export type DownloadReason =
  | 'executable_magic'
  | 'dangerous_extension'
  | 'dangerous_content_type'
  | 'content_mismatch'
  | 'max_bytes_exceeded'
  | 'invalid_size'
  | 'invalid_filename'
  | 'archive_content'
  | 'archive_bomb'
  | 'zip_slip'
  | 'ole_compound_content'
  | 'content_type_not_allowed'
  | 'extension_not_allowed';

export interface DownloadInspectionInput {
  /** Source URL of the download (used to extract filename/extension if `filename` is omitted). */
  url?: string;
  /** Suggested filename (e.g. from `Content-Disposition` or URL path). */
  filename?: string;
  /** Optional raw HTTP `Content-Disposition` header (`filename=` and RFC 5987 `filename*=`). */
  contentDisposition?: string;
  /** Declared HTTP `Content-Type` header (parameters like `; charset=utf-8` are stripped). */
  contentType?: string;
  /** Total payload size in bytes (e.g. from `Content-Length` or downloaded buffer size). */
  byteLength?: number;
  /** Leading bytes (or full payload bytes) used for magic-signature sniffing. */
  bytes?: Uint8Array;
}

export interface DownloadPolicyOptions {
  /** Maximum permitted payload size in bytes. Defaults to `10 * 1024 * 1024` (10 MiB). */
  maxBytes?: number;
  /** Optional explicit allowlist of permitted lowercase MIME types (e.g. `['application/pdf', 'image/png']`). */
  allowedContentTypes?: readonly string[];
  /** Optional explicit allowlist of permitted lowercase extensions with leading dot (e.g. `['.pdf', '.png']`). */
  allowedExtensions?: readonly string[];
  /** Action for non-spoofed archive downloads (`.zip`, `.gz`, `.tar`, `.rar`, `.7z`). Defaults to `'quarantine'`. */
  archiveAction?: DownloadVerdict;
  /** Action for non-MSI, non-spoofed OLE2 compound files (e.g. legacy `.doc`/`.xls`). Defaults to `'quarantine'`. */
  oleAction?: DownloadVerdict;
  /** Maximum cumulative declared uncompressed bytes permitted in ZIP archive headers. Defaults to `100 * 1024 * 1024` (100 MiB). */
  maxArchiveUncompressedBytes?: number;
  /** Maximum compression ratio (uncompressed / compressed) permitted in ZIP archive headers. Defaults to `100`. */
  maxArchiveCompressionRatio?: number;
  /** Maximum number of entries permitted in a ZIP archive. Defaults to `10_000`. */
  maxArchiveEntries?: number;
}

export interface DownloadInspectionResult {
  readonly verdict: DownloadVerdict;
  /** Hard invariant: downloaded artifacts are NEVER auto-executed by mcp-cordon. */
  readonly autoExecute: false;
  readonly reasons: readonly DownloadReason[];
  readonly ruleIds: readonly string[];
  readonly detectedType?: MagicFileType;
  readonly normalizedContentType?: string;
  readonly extension?: string;
  readonly byteLength?: number;
  /** Actionable, zero-echo SteerGen recovery hint populated whenever verdict !== 'allow'. */
  readonly recoveryHint?: string;
}

export interface SanitizedDownloadTarget {
  allowed: boolean;
  safeFilename?: string;
  resolvedPath?: string;
  reason?: DownloadReason | PathDenyReason;
  ruleId?: string;
  recoveryHint?: string;
}

export interface SafeDownloadWriteResult {
  readonly allowed: boolean;
  readonly written: boolean;
  /** Hard invariant: written downloads are created mode 0o600 (non-executable) and NEVER auto-executed. */
  readonly autoExecute: false;
  readonly safeFilename?: string;
  readonly resolvedPath?: string;
  readonly inspection?: DownloadInspectionResult;
  readonly reason?: DownloadReason | PathDenyReason;
  readonly ruleId?: string;
  readonly recoveryHint?: string;
}

export class DownloadSizeLimitError extends Error {
  public readonly maxBytes: number;
  public readonly bytesReceived: number;
  public readonly recoveryHint: string;
  public readonly code = 'MCP_CORDON_DOWNLOAD_SIZE_EXCEEDED';

  constructor(maxBytes: number, bytesReceived: number, message?: string) {
    super(
      message ??
        `Download size limit exceeded: received ${bytesReceived} bytes (max ${maxBytes})`
    );
    this.name = 'DownloadSizeLimitError';
    this.maxBytes = maxBytes;
    this.bytesReceived = bytesReceived;
    this.recoveryHint = resolveRecoveryHint({
      category: 'download',
      reason: 'max_bytes_exceeded',
      ruleId: 'download_max_bytes_exceeded',
    });
  }
}

export interface DownloadSizeLimiter {
  readonly maxBytes: number;
  readonly bytesReceived: number;
  readonly exceeded: boolean;
  /** Records a received chunk and throws `DownloadSizeLimitError` if cumulative bytes exceed `maxBytes`. */
  push(chunk: Uint8Array | string): number;
  /** Returns a Node `Transform` stream enforcing the cumulative byte cap on piped streams. */
  asTransform(): Transform;
}

export const DEFAULT_MAX_DOWNLOAD_BYTES = 10 * 1024 * 1024; // 10 MiB
export const DEFAULT_MAX_ARCHIVE_UNCOMPRESSED_BYTES = 100 * 1024 * 1024; // 100 MiB
export const DEFAULT_MAX_ARCHIVE_COMPRESSION_RATIO = 100;
export const DEFAULT_MAX_ARCHIVE_ENTRIES = 10_000;

const EXECUTABLE_MAGIC_TYPES = new Set<MagicFileType>([
  'elf',
  'pe_mz',
  'macho_32',
  'macho_64',
  'macho_universal',
  'java_class',
  'shebang_script',
  'windows_lnk',
  'wasm',
]);

const ARCHIVE_MAGIC_TYPES = new Set<MagicFileType>([
  'zip',
  'gzip',
  'tar',
  'rar',
  'seven_zip',
  'bzip2',
  'xz',
  'zstd',
]);

const DANGEROUS_EXTENSIONS = new Set<string>([
  '.exe',
  '.dll',
  '.sys',
  '.scr',
  '.com',
  '.bat',
  '.cmd',
  '.ps1',
  '.psm1',
  '.psd1',
  '.vbs',
  '.vbe',
  '.js',
  '.jse',
  '.mjs',
  '.cjs',
  '.wsf',
  '.wsh',
  '.msi',
  '.msp',
  '.mst',
  '.lnk',
  '.hta',
  '.cpl',
  '.pif',
  '.inf',
  '.reg',
  '.sh',
  '.bash',
  '.zsh',
  '.csh',
  '.ksh',
  '.run',
  '.appimage',
  '.deb',
  '.rpm',
  '.dmg',
  '.pkg',
  '.app',
  '.command',
  '.jar',
  '.war',
  '.ear',
  '.class',
  '.wasm',
  '.so',
  '.dylib',
  '.elf',
  '.apk',
  '.ipa',
  '.py',
  '.pyc',
  '.rb',
  '.pl',
  '.php',
  '.docm',
  '.xlsm',
  '.pptm',
  '.dotm',
  '.xltm',
  '.potm',
  '.xlam',
  '.ppam',
]);

const ARCHIVE_EXTENSIONS = new Set<string>([
  '.zip',
  '.gz',
  '.gzip',
  '.tgz',
  '.tar',
  '.rar',
  '.7z',
  '.bz2',
  '.xz',
  '.zst',
]);

const ZIP_CONTAINER_DOCUMENT_EXTENSIONS = new Set<string>([
  '.docx',
  '.xlsx',
  '.pptx',
  '.odt',
  '.ods',
  '.odp',
  '.epub',
]);

const ZIP_CONTAINER_DOCUMENT_MIMES = new Set<string>([
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  'application/vnd.oasis.opendocument.text',
  'application/vnd.oasis.opendocument.spreadsheet',
  'application/vnd.oasis.opendocument.presentation',
  'application/epub+zip',
]);

const DANGEROUS_CONTENT_TYPES = new Set<string>([
  'application/x-msdownload',
  'application/x-msdos-program',
  'application/x-dosexec',
  'application/vnd.microsoft.portable-executable',
  'application/x-executable',
  'application/x-elf',
  'application/x-sharedlib',
  'application/x-mach-binary',
  'application/x-msi',
  'application/x-ms-shortcut',
  'application/x-sh',
  'application/x-shellscript',
  'text/x-shellscript',
  'text/x-sh',
  'application/x-bat',
  'application/x-csh',
  'application/java-archive',
  'application/java-vm',
  'application/x-java-class',
  'application/wasm',
  'application/javascript',
  'text/javascript',
  'application/x-javascript',
  'application/x-python-code',
  'text/x-python',
  'application/x-apple-diskimage',
  'application/vnd.android.package-archive',
  'application/hta',
  'application/vnd.ms-word.document.macroenabled.12',
  'application/vnd.ms-excel.sheet.macroenabled.12',
  'application/vnd.ms-powerpoint.presentation.macroenabled.12',
]);

const ARCHIVE_CONTENT_TYPES = new Set<string>([
  'application/zip',
  'application/gzip',
  'application/x-gzip',
  'application/x-tar',
  'application/vnd.rar',
  'application/x-rar-compressed',
  'application/x-7z-compressed',
  'application/x-bzip2',
  'application/x-xz',
  'application/zstd',
]);

const EXTENSION_EXPECTED_MAGIC: Readonly<Record<string, MagicFileType>> = {
  '.pdf': 'pdf',
  '.png': 'png',
  '.jpg': 'jpeg',
  '.jpeg': 'jpeg',
  '.gif': 'gif',
  '.webp': 'webp',
  '.docx': 'zip',
  '.xlsx': 'zip',
  '.pptx': 'zip',
  '.odt': 'zip',
  '.ods': 'zip',
  '.odp': 'zip',
  '.epub': 'zip',
};

const MIME_EXPECTED_MAGIC: Readonly<Record<string, MagicFileType>> = {
  'application/pdf': 'pdf',
  'image/png': 'png',
  'image/jpeg': 'jpeg',
  'image/gif': 'gif',
  'image/webp': 'webp',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document': 'zip',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': 'zip',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation': 'zip',
  'application/vnd.oasis.opendocument.text': 'zip',
  'application/vnd.oasis.opendocument.spreadsheet': 'zip',
  'application/vnd.oasis.opendocument.presentation': 'zip',
  'application/epub+zip': 'zip',
};

const TEXT_EXTENSIONS = new Set<string>([
  '.txt',
  '.json',
  '.csv',
  '.md',
  '.markdown',
  '.xml',
  '.yaml',
  '.yml',
  '.log',
]);

const TEXT_CONTENT_TYPES = new Set<string>([
  'text/plain',
  'text/csv',
  'text/markdown',
  'application/json',
  'application/xml',
  'text/xml',
  'application/yaml',
  'text/yaml',
]);

function matchesPrefix(bytes: Uint8Array, prefix: readonly number[]): boolean {
  if (bytes.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) {
    if (bytes[i] !== prefix[i]) return false;
  }
  return true;
}

function readUint32BE(bytes: Uint8Array, offset: number): number {
  return (
    ((bytes[offset]! << 24) >>> 0) +
    (bytes[offset + 1]! << 16) +
    (bytes[offset + 2]! << 8) +
    bytes[offset + 3]!
  );
}

/**
 * Sniffs leading magic bytes to identify executables, scripts, archives, OLE2 containers,
 * and common document/image formats.
 */
export function detectMagicFileType(bytes: Uint8Array): MagicFileType | undefined {
  if (!bytes || bytes.length < 2) {
    return undefined;
  }

  // ELF: \x7fELF
  if (matchesPrefix(bytes, [0x7f, 0x45, 0x4c, 0x46])) {
    return 'elf';
  }

  // PE / MZ (Windows EXE/DLL/SYS): MZ
  if (matchesPrefix(bytes, [0x4d, 0x5a])) {
    return 'pe_mz';
  }

  // Script shebang: #!
  if (matchesPrefix(bytes, [0x23, 0x21])) {
    return 'shebang_script';
  }

  // Mach-O 32-bit (BE / LE)
  if (
    matchesPrefix(bytes, [0xfe, 0xed, 0xfa, 0xce]) ||
    matchesPrefix(bytes, [0xce, 0xfa, 0xed, 0xfe])
  ) {
    return 'macho_32';
  }

  // Mach-O 64-bit (BE / LE)
  if (
    matchesPrefix(bytes, [0xfe, 0xed, 0xfa, 0xcf]) ||
    matchesPrefix(bytes, [0xcf, 0xfa, 0xed, 0xfe])
  ) {
    return 'macho_64';
  }

  // Mach-O universal 64-bit / LE universal
  if (
    matchesPrefix(bytes, [0xca, 0xfe, 0xba, 0xbf]) ||
    matchesPrefix(bytes, [0xbf, 0xba, 0xfe, 0xca]) ||
    matchesPrefix(bytes, [0xbe, 0xba, 0xfe, 0xca])
  ) {
    return 'macho_universal';
  }

  // Disambiguate 0xCAFEBABE: Mach-O universal (nfat_arch 1..32) vs Java class (major version >= 45).
  if (matchesPrefix(bytes, [0xca, 0xfe, 0xba, 0xbe])) {
    if (bytes.length >= 8) {
      const nextWord = readUint32BE(bytes, 4);
      const majorVersion = (bytes[6]! << 8) | bytes[7]!;
      if (nextWord >= 1 && nextWord <= 32) {
        return 'macho_universal';
      }
      if (majorVersion >= 45) {
        return 'java_class';
      }
    }
    return 'java_class';
  }

  // Windows Shell Link (.lnk): 4C 00 00 00 01 14 02 00
  if (matchesPrefix(bytes, [0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00])) {
    return 'windows_lnk';
  }

  // OLE2 Compound Binary (MSI / legacy Office)
  if (matchesPrefix(bytes, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) {
    return 'ole_compound';
  }

  // WebAssembly: \x00asm
  if (matchesPrefix(bytes, [0x00, 0x61, 0x73, 0x6d])) {
    return 'wasm';
  }

  // ZIP (PK\x03\x04, empty archive PK\x05\x06, spanned PK\x07\x08)
  if (
    matchesPrefix(bytes, [0x50, 0x4b, 0x03, 0x04]) ||
    matchesPrefix(bytes, [0x50, 0x4b, 0x05, 0x06]) ||
    matchesPrefix(bytes, [0x50, 0x4b, 0x07, 0x08])
  ) {
    return 'zip';
  }

  // GZIP
  if (matchesPrefix(bytes, [0x1f, 0x8b])) {
    return 'gzip';
  }

  // RAR4 / RAR5
  if (
    matchesPrefix(bytes, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00]) ||
    matchesPrefix(bytes, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00])
  ) {
    return 'rar';
  }

  // 7z
  if (matchesPrefix(bytes, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) {
    return 'seven_zip';
  }

  // bzip2 ("BZh")
  if (matchesPrefix(bytes, [0x42, 0x5a, 0x68])) {
    return 'bzip2';
  }

  // xz (\xfd7zXZ\x00)
  if (matchesPrefix(bytes, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])) {
    return 'xz';
  }

  // zstd (28 B5 2F FD)
  if (matchesPrefix(bytes, [0x28, 0xb5, 0x2f, 0xfd])) {
    return 'zstd';
  }

  // POSIX ustar TAR ("ustar" at offset 257)
  if (
    bytes.length >= 262 &&
    bytes[257] === 0x75 &&
    bytes[258] === 0x73 &&
    bytes[259] === 0x74 &&
    bytes[260] === 0x61 &&
    bytes[261] === 0x72
  ) {
    return 'tar';
  }

  // PDF: %PDF-
  if (matchesPrefix(bytes, [0x25, 0x50, 0x44, 0x46, 0x2d])) {
    return 'pdf';
  }

  // PNG
  if (matchesPrefix(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) {
    return 'png';
  }

  // JPEG
  if (matchesPrefix(bytes, [0xff, 0xd8, 0xff])) {
    return 'jpeg';
  }

  // GIF87a / GIF89a
  if (
    matchesPrefix(bytes, [0x47, 0x49, 0x46, 0x38, 0x37, 0x61]) ||
    matchesPrefix(bytes, [0x47, 0x49, 0x46, 0x38, 0x39, 0x61])
  ) {
    return 'gif';
  }

  // WebP: RIFF....WEBP
  if (
    bytes.length >= 12 &&
    matchesPrefix(bytes, [0x52, 0x49, 0x46, 0x46]) &&
    bytes[8] === 0x57 &&
    bytes[9] === 0x45 &&
    bytes[10] === 0x42 &&
    bytes[11] === 0x50
  ) {
    return 'webp';
  }

  return undefined;
}

function normalizeContentType(raw?: string): string | undefined {
  if (!raw || typeof raw !== 'string') return undefined;
  const semi = raw.indexOf(';');
  const mime = (semi === -1 ? raw : raw.slice(0, semi)).trim().toLowerCase();
  return mime || undefined;
}

const URL_SCHEME_AUTHORITY_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;
const CONTROL_OR_CRLF_RE = /[\x00-\x1f\x7f-\x9f\u2028\u2029\u010d\u010a]/;
const WINDOWS_RESERVED_NAME_RE =
  /^(?:con|prn|aux|nul|com[0-9]|lpt[0-9]|conin\$|conout\$)$/i;
const WINDOWS_SHORT_83_RE = /^[A-Za-z0-9!#$%&'()\-@^_{}]{1,6}~[1-9](?:\.[^.]*)?$/;
const MALFORMED_PERCENT_RE = /%(?![0-9a-fA-F]{2})/;
const IIS_UNICODE_ESCAPE_RE = /%(?:25)*u[0-9a-fA-F]{4}/i;
const PERCENT_RUN_RE = /(?:%[0-9a-fA-F]{2})+/g;
const ENCODED_DOT_OR_SEP_RE =
  /%(?:25)*(?:2e|2f|5c|0[0-9a-fA-F]|1[0-9a-fA-F]|7f)/i;
const UNICODE_DANGEROUS_NORMALIZED_RE = /[\/\\.:<>\x00-\x1f\x7f]/;
const UNICODE_EXTRA_LOOKALIKE_RE = /[\u3002\uff61\u2215\u2216\u29f5]/;
const ILLEGAL_FILENAME_CHARS_RE = /["<>|?*;]/;
const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });
const ZIP_DRIVE_LETTER_RE = /^[a-zA-Z]:/;
const ZIP_CONTROL_CHAR_RE = /[\x00-\x1f\x7f-\x9f\u2028\u2029]/;

function hasBidiOrInvisibleChar(value: string): boolean {
  for (let i = 0; i < value.length; ) {
    const cp = value.codePointAt(i)!;
    const step = cp > 0xffff ? 2 : 1;
    if (
      cp === 0x061c ||
      cp === 0x200e ||
      cp === 0x200f ||
      (cp >= 0x202a && cp <= 0x202e) ||
      (cp >= 0x2066 && cp <= 0x2069) ||
      cp === 0x00ad ||
      cp === 0x034f ||
      cp === 0x180e ||
      (cp >= 0x200b && cp <= 0x200d) ||
      (cp >= 0x2060 && cp <= 0x2064) ||
      cp === 0xfeff ||
      (cp >= 0xe0000 && cp <= 0xe007f)
    ) {
      return true;
    }
    i += step;
  }
  return false;
}

function readUint16LE(bytes: Uint8Array, offset: number): number {
  return bytes[offset]! | (bytes[offset + 1]! << 8);
}

function readUint32LE(bytes: Uint8Array, offset: number): number {
  return (
    (bytes[offset]! |
      (bytes[offset + 1]! << 8) |
      (bytes[offset + 2]! << 16) |
      (bytes[offset + 3]! << 24)) >>>
    0
  );
}

function readUint64LEBigInt(bytes: Uint8Array, offset: number): bigint {
  const lo = BigInt(readUint32LE(bytes, offset));
  const hi = BigInt(readUint32LE(bytes, offset + 4));
  return (hi << 32n) | lo;
}

function parseZip64Sizes(
  bytes: Uint8Array,
  extraOffset: number,
  extraLen: number,
  rawUncompressed: number,
  rawCompressed: number
): { uncompressed: bigint; compressed: bigint; found: boolean } {
  let pos = extraOffset;
  const end = Math.min(bytes.length, extraOffset + extraLen);
  while (pos + 4 <= end) {
    const headerId = readUint16LE(bytes, pos);
    const dataSize = readUint16LE(bytes, pos + 2);
    pos += 4;
    if (pos + dataSize > end) break;
    if (headerId === 0x0001) {
      let cur = pos;
      let uncompressed = BigInt(rawUncompressed);
      let compressed = BigInt(rawCompressed);
      if (rawUncompressed === 0xffffffff) {
        if (cur + 8 > pos + dataSize) return { uncompressed: 0n, compressed: 0n, found: false };
        uncompressed = readUint64LEBigInt(bytes, cur);
        cur += 8;
      }
      if (rawCompressed === 0xffffffff) {
        if (cur + 8 > pos + dataSize) return { uncompressed: 0n, compressed: 0n, found: false };
        compressed = readUint64LEBigInt(bytes, cur);
      }
      return { uncompressed, compressed, found: true };
    }
    pos += dataSize;
  }
  return { uncompressed: BigInt(rawUncompressed), compressed: BigInt(rawCompressed), found: false };
}

function isZipSlipEntryName(nameBytes: Uint8Array, utf8Flag: boolean): boolean {
  let name: string;
  try {
    name = UTF8_FATAL_DECODER.decode(nameBytes);
  } catch {
    if (utf8Flag) {
      return true;
    }
    // Fallback Latin-1 decode for legacy non-UTF8 ZIP entries; still check traversal & controls.
    let out = '';
    for (let i = 0; i < nameBytes.length; i++) {
      out += String.fromCharCode(nameBytes[i]!);
    }
    name = out;
  }

  if (
    name.length === 0 ||
    name.includes('\0') ||
    ZIP_CONTROL_CHAR_RE.test(name) ||
    hasBidiOrInvisibleChar(name) ||
    name.startsWith('/') ||
    name.startsWith('\\') ||
    ZIP_DRIVE_LETTER_RE.test(name)
  ) {
    return true;
  }
  const normalized = name.replace(/\\/g, '/');
  for (const seg of normalized.split('/')) {
    if (seg === '..') {
      return true;
    }
  }
  return false;
}

interface ZipHeaderInspectionFinding {
  reason: 'archive_bomb' | 'zip_slip';
  ruleId: string;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/**
 * Strictly linear-time O(N), zero-decompression ZIP header inspector.
 * Detects zip bombs (excessive uncompressed size, high compression ratio, excessive entry count,
 * ZIP64 oversized sentinels), zip-slip entry paths, POSIX symlink entries (S_IFLNK),
 * fake-empty EOCDs, and LFH/CD header desynchronization without ever decompressing payloads.
 */
function inspectZipArchiveHeaders(
  bytes: Uint8Array,
  maxUncompressedBytes: number,
  maxCompressionRatio: number,
  maxEntries: number
): ZipHeaderInspectionFinding[] {
  const findings: ZipHeaderInspectionFinding[] = [];
  const push = (reason: 'archive_bomb' | 'zip_slip', ruleId: string): void => {
    if (!findings.some((f) => f.ruleId === ruleId)) {
      findings.push({ reason, ruleId });
    }
  };

  if (bytes.byteLength < 30) {
    return findings;
  }

  const maxUncompBig = BigInt(Math.max(0, Math.floor(maxUncompressedBytes)));
  const maxRatioBig = BigInt(Math.max(1, Math.floor(maxCompressionRatio)));
  const maxEntriesSafe = Math.max(0, Math.floor(maxEntries));

  const checkSizes = (
    method: number,
    flags: number,
    rawUncompressed: number,
    rawCompressed: number,
    extraOffset: number,
    extraLen: number,
    totalUncompressedRef: { value: bigint }
  ): void => {
    let uncompressed = BigInt(rawUncompressed);
    let compressed = BigInt(rawCompressed);
    if (rawUncompressed === 0xffffffff || rawCompressed === 0xffffffff) {
      const z64 = parseZip64Sizes(
        bytes,
        extraOffset,
        extraLen,
        rawUncompressed,
        rawCompressed
      );
      if (!z64.found) {
        push('archive_bomb', 'download_archive_bomb_zip64_overflow');
        return;
      }
      uncompressed = z64.uncompressed;
      compressed = z64.compressed;
    }

    totalUncompressedRef.value += uncompressed;
    if (uncompressed > maxUncompBig || totalUncompressedRef.value > maxUncompBig) {
      push('archive_bomb', 'download_archive_bomb_uncompressed_size');
    }

    const usesDataDescriptor = (flags & 0x08) !== 0;
    if (!usesDataDescriptor || uncompressed > 0n || compressed > 0n) {
      if (method !== 0 && compressed === 0n && uncompressed > 0n) {
        push('archive_bomb', 'download_archive_bomb_ratio');
      } else if (
        uncompressed > 1024n &&
        compressed > 0n &&
        uncompressed > compressed * maxRatioBig
      ) {
        push('archive_bomb', 'download_archive_bomb_ratio');
      }
    }
  };

  // 1. Search backward (bounded to max 65557 bytes per ZIP spec) for EOCD signature PK\x05\x06.
  const minEocdPos = Math.max(0, bytes.byteLength - 65557);
  let eocdPos = -1;
  for (let i = bytes.byteLength - 22; i >= minEocdPos; i--) {
    if (
      bytes[i] === 0x50 &&
      bytes[i + 1] === 0x4b &&
      bytes[i + 2] === 0x05 &&
      bytes[i + 3] === 0x06
    ) {
      const commentLen = readUint16LE(bytes, i + 20);
      if (i + 22 + commentLen === bytes.byteLength) {
        eocdPos = i;
        break;
      }
    }
  }

  const cdTotalUncompressedRef = { value: 0n };
  let eocdTotalEntries = 0;
  let cdSize = 0;
  let cdEntryCount = 0;

  if (eocdPos !== -1) {
    eocdTotalEntries = readUint16LE(bytes, eocdPos + 10);
    cdSize = readUint32LE(bytes, eocdPos + 12);
    const cdOffset = readUint32LE(bytes, eocdPos + 16);

    if (eocdTotalEntries > maxEntriesSafe && eocdTotalEntries !== 0xffff) {
      push('archive_bomb', 'download_archive_bomb_entry_count');
    }

    if (cdOffset <= bytes.byteLength && cdSize <= bytes.byteLength - cdOffset) {
      const cdEnd = cdOffset + cdSize;
      let pos = cdOffset;
      while (pos + 46 <= cdEnd) {
        if (
          bytes[pos] !== 0x50 ||
          bytes[pos + 1] !== 0x4b ||
          bytes[pos + 2] !== 0x01 ||
          bytes[pos + 3] !== 0x02
        ) {
          break;
        }
        cdEntryCount++;
        if (cdEntryCount > maxEntriesSafe) {
          push('archive_bomb', 'download_archive_bomb_entry_count');
          break;
        }
        // F1: Detect POSIX symlink entries via external_file_attributes (S_IFLNK = 0o120000).
        const _versionMadeBy = readUint16LE(bytes, pos + 4);
        void _versionMadeBy;
        const externalAttr = readUint32LE(bytes, pos + 38);
        const unixMode = (externalAttr >>> 16) & 0o170000;
        if (unixMode === 0o120000) {
          push('zip_slip', 'download_zip_slip_symlink');
        }

        const flags = readUint16LE(bytes, pos + 8);
        const method = readUint16LE(bytes, pos + 10);
        const rawCompressed = readUint32LE(bytes, pos + 20);
        const rawUncompressed = readUint32LE(bytes, pos + 24);
        const nameLen = readUint16LE(bytes, pos + 28);
        const extraLen = readUint16LE(bytes, pos + 30);
        const commentLen = readUint16LE(bytes, pos + 32);
        const localHeaderOffset = readUint32LE(bytes, pos + 42);
        const nextPos = pos + 46 + nameLen + extraLen + commentLen;
        if (nextPos > cdEnd || nextPos <= pos) {
          break;
        }

        const nameBytes = bytes.subarray(pos + 46, pos + 46 + nameLen);
        if (isZipSlipEntryName(nameBytes, (flags & 0x0800) !== 0)) {
          push('zip_slip', 'download_zip_slip_entry');
        }

        checkSizes(
          method,
          flags,
          rawUncompressed,
          rawCompressed,
          pos + 46 + nameLen,
          extraLen,
          cdTotalUncompressedRef
        );

        // F2: Cross-verify CD entry against its referenced Local File Header (LFH).
        if (localHeaderOffset !== 0xffffffff) {
          if (
            localHeaderOffset + 30 > bytes.byteLength ||
            bytes[localHeaderOffset] !== 0x50 ||
            bytes[localHeaderOffset + 1] !== 0x4b ||
            bytes[localHeaderOffset + 2] !== 0x03 ||
            bytes[localHeaderOffset + 3] !== 0x04
          ) {
            push('zip_slip', 'download_zip_slip_header_mismatch');
          } else {
            const lfhFlags = readUint16LE(bytes, localHeaderOffset + 6);
            const lfhRawCompressed = readUint32LE(bytes, localHeaderOffset + 18);
            const lfhRawUncompressed = readUint32LE(bytes, localHeaderOffset + 22);
            const lfhNameLen = readUint16LE(bytes, localHeaderOffset + 26);
            if (localHeaderOffset + 30 + lfhNameLen > bytes.byteLength) {
              push('zip_slip', 'download_zip_slip_header_mismatch');
            } else {
              const lfhNameBytes = bytes.subarray(
                localHeaderOffset + 30,
                localHeaderOffset + 30 + lfhNameLen
              );
              if (!bytesEqual(lfhNameBytes, nameBytes)) {
                push('zip_slip', 'download_zip_slip_header_mismatch');
              }
            }
            const lfhUsesDd = (lfhFlags & 0x08) !== 0;
            const sizesComparable =
              lfhRawCompressed !== 0xffffffff &&
              lfhRawUncompressed !== 0xffffffff &&
              rawCompressed !== 0xffffffff &&
              rawUncompressed !== 0xffffffff;
            if (
              sizesComparable &&
              (!lfhUsesDd || lfhRawCompressed !== 0 || lfhRawUncompressed !== 0) &&
              (lfhRawCompressed !== rawCompressed ||
                lfhRawUncompressed !== rawUncompressed)
            ) {
              push('archive_bomb', 'download_archive_bomb_header_mismatch');
            }
          }
        }

        pos = nextPos;
      }
    }
  }

  // 2. Always perform linear O(N) Local File Header (PK\x03\x04) walk with an independent size counter.
  const lfhTotalUncompressedRef = { value: 0n };
  let offset = 0;
  let lfhCount = 0;
  while (offset + 30 <= bytes.byteLength) {
    if (
      bytes[offset] !== 0x50 ||
      bytes[offset + 1] !== 0x4b ||
      bytes[offset + 2] !== 0x03 ||
      bytes[offset + 3] !== 0x04
    ) {
      break;
    }
    lfhCount++;
    if (lfhCount > maxEntriesSafe) {
      push('archive_bomb', 'download_archive_bomb_entry_count');
      break;
    }
    const flags = readUint16LE(bytes, offset + 6);
    const method = readUint16LE(bytes, offset + 8);
    const rawCompressed = readUint32LE(bytes, offset + 18);
    const rawUncompressed = readUint32LE(bytes, offset + 22);
    const nameLen = readUint16LE(bytes, offset + 26);
    const extraLen = readUint16LE(bytes, offset + 28);
    const dataStart = offset + 30 + nameLen + extraLen;
    if (dataStart > bytes.byteLength) {
      // Truncated local header: still validate sizes if header fields were readable.
      checkSizes(
        method,
        flags,
        rawUncompressed,
        rawCompressed,
        offset + 30 + nameLen,
        Math.max(0, Math.min(extraLen, bytes.byteLength - (offset + 30 + nameLen))),
        lfhTotalUncompressedRef
      );
      break;
    }

    const nameBytes = bytes.subarray(offset + 30, offset + 30 + nameLen);
    if (isZipSlipEntryName(nameBytes, (flags & 0x0800) !== 0)) {
      push('zip_slip', 'download_zip_slip_entry');
    }

    checkSizes(
      method,
      flags,
      rawUncompressed,
      rawCompressed,
      offset + 30 + nameLen,
      extraLen,
      lfhTotalUncompressedRef
    );

    if ((flags & 0x08) !== 0 || rawCompressed === 0xffffffff) {
      // Data descriptor / unknown compressed extent: stop linear LFH walk safely.
      break;
    }
    const nextOffset = dataStart + rawCompressed;
    if (nextOffset <= offset || nextOffset > bytes.byteLength) {
      break;
    }
    offset = nextOffset;
  }

  // F2: Reject fake-empty EOCD or hidden LFH entries omitted from the Central Directory.
  if (eocdPos !== -1 && lfhCount > 0) {
    if (
      cdEntryCount === 0 ||
      cdSize === 0 ||
      (eocdTotalEntries !== 0xffff && lfhCount > cdEntryCount)
    ) {
      push('archive_bomb', 'download_archive_bomb_header_mismatch');
    }
  }

  return findings;
}

function decodePercentRunsStrictUtf8(input: string): string | null {
  let failed = false;
  const decoded = input.replace(PERCENT_RUN_RE, (run) => {
    if (failed) return run;
    const byteLen = run.length / 3;
    const bytes = new Uint8Array(byteLen);
    for (let i = 0; i < byteLen; i++) {
      bytes[i] = parseInt(run.slice(i * 3 + 1, i * 3 + 3), 16);
    }
    try {
      return UTF8_FATAL_DECODER.decode(bytes);
    } catch {
      failed = true;
      return run;
    }
  });
  return failed ? null : decoded;
}

function hasUnicodeFilenameSpoof(value: string): boolean {
  if (UNICODE_EXTRA_LOOKALIKE_RE.test(value)) {
    return true;
  }
  for (let i = 0; i < value.length; ) {
    const cp = value.codePointAt(i)!;
    const ch = String.fromCodePoint(cp);
    i += ch.length;
    if (cp < 0x80) continue;
    const nfkc = ch.normalize('NFKC');
    const nfkd = ch.normalize('NFKD');
    if (nfkc !== ch || nfkd !== ch) {
      if (
        UNICODE_DANGEROUS_NORMALIZED_RE.test(nfkc) ||
        UNICODE_DANGEROUS_NORMALIZED_RE.test(nfkd)
      ) {
        return true;
      }
    }
  }
  return false;
}

function hasPercentEncodedExtension(basename: string): boolean {
  const lastDot = basename.lastIndexOf('.');
  if (lastDot <= 0 || lastDot === basename.length - 1) {
    return false;
  }
  return /%[0-9a-fA-F]{2}/.test(basename.slice(lastDot + 1));
}

interface FilenameInspectionSummary {
  invalidRuleIds: string[];
  extensions: string[];
}

function inspectFilenameCandidate(rawName: string): FilenameInspectionSummary {
  const invalidRuleIds: string[] = [];
  const extensions: string[] = [];

  const pushRule = (ruleId: string): void => {
    if (!invalidRuleIds.includes(ruleId)) invalidRuleIds.push(ruleId);
  };
  const pushExt = (ext?: string): void => {
    if (ext && !extensions.includes(ext)) extensions.push(ext);
  };

  if (typeof rawName !== 'string' || rawName.length === 0) {
    pushRule('download_invalid_filename');
    return { invalidRuleIds, extensions };
  }

  if (hasNullByte(rawName)) {
    pushRule('download_null_byte_filename');
  }

  if (CONTROL_OR_CRLF_RE.test(rawName)) {
    pushRule('download_control_char_filename');
  }

  if (hasBidiOrInvisibleChar(rawName)) {
    pushRule('download_bidi_or_invisible_filename');
  }

  if (
    rawName === '.' ||
    rawName === '..' ||
    rawName.includes('/') ||
    rawName.includes('\\') ||
    /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(rawName)
  ) {
    pushRule('download_path_traversal_filename');
  }

  if (rawName.includes(':') || ILLEGAL_FILENAME_CHARS_RE.test(rawName)) {
    pushRule('download_invalid_filename');
  }

  // Check Windows reserved device names and 8.3 short names (using raw and NFKC forms)
  const checkWindowsNames = (candidate: string): void => {
    const trimmed = candidate.trim().replace(/[. ]+$/, '');
    if (!trimmed) return;
    const stem = trimmed.split('.', 1)[0] ?? trimmed;
    if (WINDOWS_RESERVED_NAME_RE.test(stem)) {
      pushRule('download_windows_reserved_filename');
    }
    if (WINDOWS_SHORT_83_RE.test(trimmed)) {
      pushRule('download_windows_short_filename');
    }
  };
  checkWindowsNames(rawName);
  const nfkcRaw = rawName.normalize('NFKC');
  if (nfkcRaw !== rawName) {
    checkWindowsNames(nfkcRaw);
  }

  // Extract raw extension
  pushExt(extractExtensionFromName(rawName));

  // Catch trailing-quote extension smuggling on raw filenames (e.g. `payload.exe'` or `payload.exe"`),
  // while preserving benign interior apostrophes like `O'Brien_Report.pdf`.
  const trimmedRight = rawName.replace(/[ ]+$/, '');
  if (trimmedRight.endsWith("'") || trimmedRight.endsWith('"')) {
    const quoteStrippedExt = extractExtensionFromName(
      trimmedRight.replace(/['". ]+$/, '')
    );
    if (quoteStrippedExt && DANGEROUS_EXTENSIONS.has(quoteStrippedExt)) {
      pushRule('download_invalid_filename');
      pushExt(quoteStrippedExt);
    }
  }

  // Check Unicode NFKC/NFKD compatibility spoofs (e.g. payload\uff0eexe)
  if (hasUnicodeFilenameSpoof(rawName)) {
    pushRule('download_unicode_spoof_filename');
    pushExt(extractExtensionFromName(nfkcRaw));
  }

  // Check percent-encoded dots, separators, controls, malformed escapes, or percent-encoded extensions
  if (rawName.includes('%')) {
    if (MALFORMED_PERCENT_RE.test(rawName) || IIS_UNICODE_ESCAPE_RE.test(rawName)) {
      pushRule('download_encoded_filename');
    }
    if (ENCODED_DOT_OR_SEP_RE.test(rawName)) {
      pushRule('download_encoded_filename');
    }
    if (hasPercentEncodedExtension(rawName)) {
      pushRule('download_encoded_extension');
    }

    let current = rawName;
    for (let pass = 0; pass < 5; pass++) {
      const decoded = decodePercentRunsStrictUtf8(current);
      if (decoded === null) {
        pushRule('download_encoded_filename');
        break;
      }
      if (decoded === current) {
        break;
      }
      current = decoded;
      if (
        CONTROL_OR_CRLF_RE.test(current) ||
        current.includes('/') ||
        current.includes('\\') ||
        current === '..' ||
        /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(current) ||
        current.includes(':') ||
        ILLEGAL_FILENAME_CHARS_RE.test(current)
      ) {
        pushRule('download_encoded_filename');
      }
      if (hasBidiOrInvisibleChar(current)) {
        pushRule('download_bidi_or_invisible_filename');
      }
      const nfkcCurrent = current.normalize('NFKC');
      if (hasBidiOrInvisibleChar(current)) {
        pushRule('download_bidi_or_invisible_filename');
      }
      if (hasUnicodeFilenameSpoof(current)) {
        pushRule('download_unicode_spoof_filename');
        pushExt(extractExtensionFromName(nfkcCurrent));
      }
      checkWindowsNames(current);
      if (nfkcCurrent !== current) {
        checkWindowsNames(nfkcCurrent);
      }
      pushExt(extractExtensionFromName(current));
    }
  }

  return { invalidRuleIds, extensions };
}

function splitContentDispositionParams(header: string): {
  parts: string[];
  unclosedQuote: boolean;
} {
  const parts: string[] = [];
  let current = '';
  let quoteChar: '"' | "'" | null = null;
  let escaped = false;
  let expectingValue = false;

  for (let i = 0; i < header.length; i++) {
    const ch = header[i]!;
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (quoteChar !== null) {
      if (ch === '\\' && quoteChar === '"') {
        escaped = true;
        current += ch;
        continue;
      }
      if (ch === quoteChar) {
        quoteChar = null;
      }
      current += ch;
      continue;
    }
    if (ch === '=') {
      expectingValue = true;
      current += ch;
      continue;
    }
    if (expectingValue) {
      if (ch === ' ' || ch === '\t') {
        current += ch;
        continue;
      }
      expectingValue = false;
      if (ch === '"' || ch === "'") {
        quoteChar = ch;
        current += ch;
        continue;
      }
    } else if (ch === '"') {
      quoteChar = '"';
      current += ch;
      continue;
    }
    if (ch === ';') {
      parts.push(current);
      current = '';
      expectingValue = false;
      continue;
    }
    current += ch;
  }
  if (current) {
    parts.push(current);
  }
  return { parts, unclosedQuote: quoteChar !== null || escaped };
}

const RFC2231_CONT_KEY_RE = /^filename\*(\d+)(\*)?$/;
const MAX_RFC2231_SECTIONS = 64;

function isClosingQuoteEscaped(val: string): boolean {
  let backslashes = 0;
  for (let i = val.length - 2; i >= 0 && val[i] === '\\'; i--) {
    backslashes++;
  }
  return backslashes % 2 === 1;
}

function unquoteDispositionValue(
  val: string,
  pushRule?: (ruleId: string) => void
): string {
  if (val.startsWith('"')) {
    if (val.length < 2 || !val.endsWith('"') || isClosingQuoteEscaped(val)) {
      pushRule?.('download_invalid_content_disposition');
      return val.slice(1).replace(/\\(.)/g, '$1');
    }
    return val.slice(1, -1).replace(/\\(.)/g, '$1');
  }
  if (val.startsWith("'")) {
    if (val.length < 2 || !val.endsWith("'")) {
      pushRule?.('download_invalid_content_disposition');
      return val.slice(1);
    }
    return val.slice(1, -1);
  }
  // Unquoted token parameter values must not contain stray/unbalanced quotes (RFC 6266 / RFC 9110).
  if (val.includes('"') || val.includes("'")) {
    pushRule?.('download_invalid_content_disposition');
  }
  return val;
}

function decodeRfc5987Value(
  rawVal: string,
  pushRule: (ruleId: string) => void
): string | null {
  let val = rawVal;
  if (val.startsWith('"')) {
    if (val.length < 2 || !val.endsWith('"') || isClosingQuoteEscaped(val)) {
      pushRule('download_invalid_content_disposition');
      return null;
    }
    val = val.slice(1, -1);
  } else if (val.includes('"')) {
    pushRule('download_invalid_content_disposition');
    return null;
  } else if (
    val.length >= 2 &&
    val.startsWith("'") &&
    val.endsWith("'") &&
    val.slice(1, -1).split("'").length >= 3
  ) {
    val = val.slice(1, -1);
  }

  const firstQuote = val.indexOf("'");
  const secondQuote = firstQuote === -1 ? -1 : val.indexOf("'", firstQuote + 1);
  if (firstQuote === -1 || secondQuote === -1) {
    pushRule('download_invalid_content_disposition');
    return null;
  }
  const charset = val.slice(0, firstQuote).trim().toLowerCase();
  const encodedValue = val.slice(secondQuote + 1);
  if (
    charset !== '' &&
    charset !== 'utf-8' &&
    charset !== 'utf8' &&
    charset !== 'iso-8859-1' &&
    charset !== 'us-ascii'
  ) {
    pushRule('download_invalid_content_disposition');
    return null;
  }
  if (
    MALFORMED_PERCENT_RE.test(encodedValue) ||
    IIS_UNICODE_ESCAPE_RE.test(encodedValue) ||
    ENCODED_DOT_OR_SEP_RE.test(encodedValue) ||
    hasPercentEncodedExtension(encodedValue)
  ) {
    pushRule('download_encoded_filename');
  }
  const decoded =
    charset === 'iso-8859-1'
      ? encodedValue.replace(/%([0-9a-fA-F]{2})/g, (_, h: string) =>
          String.fromCharCode(parseInt(h, 16))
        )
      : decodePercentRunsStrictUtf8(encodedValue);
  if (decoded === null) {
    pushRule('download_encoded_filename');
    return null;
  }
  return decoded;
}

function parseContentDisposition(header: string): {
  extendedFilenames: string[];
  plainFilenames: string[];
  invalidRuleIds: string[];
} {
  const extendedFilenames: string[] = [];
  const plainFilenames: string[] = [];
  const invalidRuleIds: string[] = [];
  const pushRule = (ruleId: string): void => {
    if (!invalidRuleIds.includes(ruleId)) invalidRuleIds.push(ruleId);
  };

  if (hasNullByte(header)) {
    pushRule('download_null_byte_filename');
  }
  if (CONTROL_OR_CRLF_RE.test(header)) {
    pushRule('download_control_char_filename');
  }
  if (hasBidiOrInvisibleChar(header)) {
    pushRule('download_bidi_or_invisible_filename');
  }

  const continuations = new Map<number, { encoded: boolean; rawVal: string }>();

  const { parts, unclosedQuote } = splitContentDispositionParams(header);
  if (unclosedQuote) {
    pushRule('download_invalid_content_disposition');
  }
  for (let i = 0; i < parts.length; i++) {
    const param = parts[i]!.trim();
    if (!param) continue;
    const eqIdx = param.indexOf('=');
    if (eqIdx === -1) continue;
    const key = param.slice(0, eqIdx).trim().toLowerCase();
    const val = param.slice(eqIdx + 1).trim();

    if (key === 'filename') {
      plainFilenames.push(unquoteDispositionValue(val, pushRule));
    } else if (key === 'filename*') {
      const decoded = decodeRfc5987Value(val, pushRule);
      if (decoded !== null) {
        extendedFilenames.push(decoded);
      }
    } else {
      const contMatch = RFC2231_CONT_KEY_RE.exec(key);
      if (contMatch) {
        const idxStr = contMatch[1]!;
        const isEncoded = contMatch[2] === '*';
        if (idxStr.length > 1 && idxStr.startsWith('0')) {
          pushRule('download_invalid_content_disposition');
          continue;
        }
        const secIdx = Number(idxStr);
        if (
          !Number.isSafeInteger(secIdx) ||
          secIdx < 0 ||
          secIdx >= MAX_RFC2231_SECTIONS ||
          continuations.has(secIdx)
        ) {
          pushRule('download_invalid_content_disposition');
          continue;
        }
        continuations.set(secIdx, { encoded: isEncoded, rawVal: val });
      }
    }
  }

  if (continuations.size > 0) {
    let contiguous = true;
    for (let idx = 0; idx < continuations.size; idx++) {
      if (!continuations.has(idx)) {
        contiguous = false;
        break;
      }
    }
    if (!contiguous) {
      pushRule('download_invalid_content_disposition');
    }

    const orderedKeys = [...continuations.keys()].sort((a, b) => a - b);
    const firstSection = continuations.get(0);
    if (firstSection && firstSection.encoded) {
      let combinedRaw = firstSection.rawVal;
      if (
        combinedRaw.length >= 2 &&
        combinedRaw.startsWith('"') &&
        combinedRaw.endsWith('"')
      ) {
        combinedRaw = combinedRaw.slice(1, -1);
      }
      for (const secIdx of orderedKeys) {
        if (secIdx === 0) continue;
        const sec = continuations.get(secIdx)!;
        const segVal = sec.encoded
          ? sec.rawVal.length >= 2 &&
            sec.rawVal.startsWith('"') &&
            sec.rawVal.endsWith('"')
            ? sec.rawVal.slice(1, -1)
            : sec.rawVal
          : unquoteDispositionValue(sec.rawVal, pushRule);
        combinedRaw += segVal;
      }
      const decoded = decodeRfc5987Value(combinedRaw, pushRule);
      if (decoded !== null) {
        extendedFilenames.push(decoded);
      }
    } else {
      let combinedPlain = '';
      for (const secIdx of orderedKeys) {
        const sec = continuations.get(secIdx)!;
        if (sec.encoded) {
          pushRule('download_invalid_content_disposition');
        }
        combinedPlain += unquoteDispositionValue(sec.rawVal, pushRule);
      }
      if (combinedPlain.length > 0) {
        extendedFilenames.push(combinedPlain);
      }
    }
  }

  return { extendedFilenames, plainFilenames, invalidRuleIds };
}

function inspectUrlFilenameSegment(rawUrl: string): FilenameInspectionSummary {
  const invalidRuleIds: string[] = [];
  const extensions: string[] = [];
  const pushRule = (ruleId: string): void => {
    if (!invalidRuleIds.includes(ruleId)) invalidRuleIds.push(ruleId);
  };
  const pushExt = (ext?: string): void => {
    if (ext && !extensions.includes(ext)) extensions.push(ext);
  };

  if (hasNullByte(rawUrl)) {
    pushRule('download_null_byte_filename');
  }
  if (CONTROL_OR_CRLF_RE.test(rawUrl)) {
    pushRule('download_control_char_filename');
  }
  if (hasBidiOrInvisibleChar(rawUrl)) {
    pushRule('download_bidi_or_invisible_filename');
  }

  let clean = rawUrl.trim();
  const qIdx = clean.indexOf('?');
  if (qIdx !== -1) clean = clean.slice(0, qIdx);
  const hIdx = clean.indexOf('#');
  if (hIdx !== -1) clean = clean.slice(0, hIdx);

  if (clean.includes('\\')) {
    pushRule('download_path_traversal_filename');
  }

  let pathname: string;
  const schemeMatch = URL_SCHEME_AUTHORITY_RE.exec(clean);
  if (schemeMatch) {
    const afterSlashes = clean.slice(schemeMatch[0].length);
    const firstSlash = afterSlashes.indexOf('/');
    if (firstSlash === -1) {
      return { invalidRuleIds, extensions };
    }
    pathname = afterSlashes.slice(firstSlash);
  } else {
    pathname = clean;
  }

  if (/(?:^|\/)\.\.(?:\/|$)/.test(pathname)) {
    pushRule('download_path_traversal_filename');
  }

  if (!pathname || pathname.endsWith('/')) {
    return { invalidRuleIds, extensions };
  }

  const lastSlash = pathname.lastIndexOf('/');
  const segment = lastSlash === -1 ? pathname : pathname.slice(lastSlash + 1);
  if (!segment) {
    return { invalidRuleIds, extensions };
  }

  pushExt(extractExtensionFromName(segment));

  if (hasUnicodeFilenameSpoof(segment)) {
    pushRule('download_unicode_spoof_filename');
    pushExt(extractExtensionFromName(segment.normalize('NFKC')));
  }

  if (segment.includes('%')) {
    if (
      MALFORMED_PERCENT_RE.test(segment) ||
      IIS_UNICODE_ESCAPE_RE.test(segment) ||
      ENCODED_DOT_OR_SEP_RE.test(segment)
    ) {
      pushRule('download_encoded_filename');
    }
    if (hasPercentEncodedExtension(segment)) {
      pushRule('download_encoded_extension');
    }
    let current = segment;
    for (let pass = 0; pass < 5; pass++) {
      const decoded = decodePercentRunsStrictUtf8(current);
      if (decoded === null) {
        pushRule('download_encoded_filename');
        break;
      }
      if (decoded === current) {
        break;
      }
      current = decoded;
      if (
        CONTROL_OR_CRLF_RE.test(current) ||
        current.includes('/') ||
        current.includes('\\') ||
        current === '..' ||
        /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(current)
      ) {
        pushRule('download_encoded_filename');
      }
      if (hasBidiOrInvisibleChar(current)) {
        pushRule('download_bidi_or_invisible_filename');
      }
      if (hasUnicodeFilenameSpoof(current)) {
        pushRule('download_unicode_spoof_filename');
        pushExt(extractExtensionFromName(current.normalize('NFKC')));
      }
      pushExt(extractExtensionFromName(current));
    }
  }

  return { invalidRuleIds, extensions };
}

function extractExtensionFromName(name: string): string | undefined {
  let clean = name.trim();
  // Strip query string / fragment if present
  const qIdx = clean.indexOf('?');
  if (qIdx !== -1) clean = clean.slice(0, qIdx);
  const hIdx = clean.indexOf('#');
  if (hIdx !== -1) clean = clean.slice(0, hIdx);

  // Extract last path segment
  clean = clean.replace(/\\/g, '/');
  if (clean.endsWith('/')) return undefined;
  const lastSlash = clean.lastIndexOf('/');
  const base = lastSlash === -1 ? clean : clean.slice(lastSlash + 1);
  // Strip trailing dots/spaces (Windows trailing-dot evasion like `payload.exe.`)
  const trimmedBase = base.replace(/[. ]+$/, '');
  if (!trimmedBase) return undefined;

  const lastDot = trimmedBase.lastIndexOf('.');
  if (lastDot <= 0 || lastDot === trimmedBase.length - 1) {
    return undefined;
  }
  return trimmedBase.slice(lastDot).toLowerCase();
}

function extractExtensionFromUrl(url: string): string | undefined {
  let clean = url.trim();
  const qIdx = clean.indexOf('?');
  if (qIdx !== -1) clean = clean.slice(0, qIdx);
  const hIdx = clean.indexOf('#');
  if (hIdx !== -1) clean = clean.slice(0, hIdx);

  const schemeMatch = URL_SCHEME_AUTHORITY_RE.exec(clean);
  if (schemeMatch) {
    const afterSlashes = clean.slice(schemeMatch[0].length);
    const firstSlash = afterSlashes.indexOf('/');
    if (firstSlash === -1) {
      // Pathless URL (e.g. `https://api.example.com` or `https://host.pdf`): never treat host TLD as file extension.
      return undefined;
    }
    const pathname = afterSlashes.slice(firstSlash);
    if (!pathname || pathname.endsWith('/')) {
      return undefined;
    }
    return extractExtensionFromName(pathname);
  }

  return extractExtensionFromName(clean);
}

function hasNullByte(value?: string): boolean {
  return typeof value === 'string' && (value.includes('\0') || /%00/i.test(value));
}

function escalateVerdict(current: DownloadVerdict, next: DownloadVerdict): DownloadVerdict {
  if (current === 'block' || next === 'block') return 'block';
  if (current === 'quarantine' || next === 'quarantine') return 'quarantine';
  return 'allow';
}

/**
 * Inspects a download's URL/filename extension, declared Content-Type, byte size, and leading magic bytes.
 * Returns a structured verdict (`allow` / `quarantine` / `block`) with an explicit `autoExecute: false` invariant.
 */
export function inspectDownload(
  input: DownloadInspectionInput,
  policy: DownloadPolicyOptions = {}
): DownloadInspectionResult {
  const rawMaxBytes = policy.maxBytes ?? DEFAULT_MAX_DOWNLOAD_BYTES;
  const archiveAction: DownloadVerdict = policy.archiveAction ?? 'quarantine';
  const oleAction: DownloadVerdict = policy.oleAction ?? 'quarantine';

  const reasons: DownloadReason[] = [];
  const ruleIds: string[] = [];
  let verdict: DownloadVerdict = 'allow';

  const addFinding = (
    reason: DownloadReason,
    ruleId: string,
    severity: DownloadVerdict
  ): void => {
    if (!reasons.includes(reason)) {
      reasons.push(reason);
    }
    if (!ruleIds.includes(ruleId)) {
      ruleIds.push(ruleId);
    }
    verdict = escalateVerdict(verdict, severity);
  };

  // Fail closed on non-finite or negative maxBytes policy limits.
  const maxBytesValid =
    typeof rawMaxBytes === 'number' &&
    Number.isFinite(rawMaxBytes) &&
    rawMaxBytes >= 0;
  if (!maxBytesValid) {
    addFinding('invalid_size', 'download_invalid_max_bytes', 'block');
  }

  // Reject NUL bytes, traversal, control/CRLF chars, Windows reserved/short names,
  // percent-encoded extensions, and NFKC spoofs across filename, Content-Disposition, and URL.
  const candidateExtensions: string[] = [];
  const pushCandidateExt = (ext?: string): void => {
    if (ext && !candidateExtensions.includes(ext)) {
      candidateExtensions.push(ext);
    }
  };

  let primaryFilenameExt: string | undefined;
  let hasExplicitFilename = false;
  let dispositionFilenameExt: string | undefined;
  let hasDispositionFilename = false;
  let primaryUrlExt: string | undefined;
  let hasExtensionlessFilenameCandidate = false;

  if (input.filename !== undefined) {
    hasExplicitFilename = true;
    const fnSummary = inspectFilenameCandidate(input.filename);
    for (const ruleId of fnSummary.invalidRuleIds) {
      addFinding('invalid_filename', ruleId, 'block');
    }
    if (fnSummary.extensions.length === 0) {
      hasExtensionlessFilenameCandidate = true;
    } else {
      primaryFilenameExt = fnSummary.extensions[0];
    }
    for (const ext of fnSummary.extensions) {
      pushCandidateExt(ext);
    }
  }

  if (input.contentDisposition !== undefined) {
    const cdParsed = parseContentDisposition(input.contentDisposition);
    for (const ruleId of cdParsed.invalidRuleIds) {
      addFinding('invalid_filename', ruleId, 'block');
    }
    const hasExtendedCd = cdParsed.extendedFilenames.length > 0;
    const hasPlainCd = cdParsed.plainFilenames.length > 0;
    if (hasExtendedCd || hasPlainCd) {
      hasDispositionFilename = true;
    }

    // Prefer RFC 6266 §4.3 filename* / RFC 2231 extended candidates as canonical primary extension
    // without falling back to plain `filename=` when `filename*` is extensionless (e.g. `.bashrc`).
    for (const cdName of cdParsed.extendedFilenames) {
      const cdSummary = inspectFilenameCandidate(cdName);
      for (const ruleId of cdSummary.invalidRuleIds) {
        addFinding('invalid_filename', ruleId, 'block');
      }
      if (cdSummary.extensions.length === 0) {
        hasExtensionlessFilenameCandidate = true;
      } else if (!dispositionFilenameExt) {
        dispositionFilenameExt = cdSummary.extensions[0];
      }
      for (const ext of cdSummary.extensions) {
        pushCandidateExt(ext);
      }
    }

    for (const cdName of cdParsed.plainFilenames) {
      const cdSummary = inspectFilenameCandidate(cdName);
      for (const ruleId of cdSummary.invalidRuleIds) {
        addFinding('invalid_filename', ruleId, 'block');
      }
      if (cdSummary.extensions.length === 0) {
        hasExtensionlessFilenameCandidate = true;
      } else if (!hasExtendedCd && !dispositionFilenameExt) {
        dispositionFilenameExt = cdSummary.extensions[0];
      }
      for (const ext of cdSummary.extensions) {
        pushCandidateExt(ext);
      }
    }
  }

  if (input.url !== undefined) {
    const urlSummary = inspectUrlFilenameSegment(input.url);
    for (const ruleId of urlSummary.invalidRuleIds) {
      addFinding('invalid_filename', ruleId, 'block');
    }
    primaryUrlExt = urlSummary.extensions[0];
    for (const ext of urlSummary.extensions) {
      pushCandidateExt(ext);
    }
  }

  const normalizedContentType = normalizeContentType(input.contentType);
  const extension = hasExplicitFilename
    ? primaryFilenameExt
    : hasDispositionFilename
      ? dispositionFilenameExt
      : primaryUrlExt;
  const detectedType = input.bytes ? detectMagicFileType(input.bytes) : undefined;

  // 1. Byte size validation
  const effectiveByteLength =
    input.byteLength !== undefined
      ? input.byteLength
      : input.bytes !== undefined
        ? input.bytes.byteLength
        : undefined;

  if (effectiveByteLength !== undefined) {
    if (!Number.isFinite(effectiveByteLength) || effectiveByteLength < 0) {
      addFinding('invalid_size', 'download_invalid_size', 'block');
    } else if (maxBytesValid && effectiveByteLength > rawMaxBytes) {
      addFinding('max_bytes_exceeded', `download_max_bytes_exceeded:${rawMaxBytes}`, 'block');
    }
  }
  if (
    maxBytesValid &&
    input.bytes !== undefined &&
    input.bytes.byteLength > rawMaxBytes
  ) {
    addFinding('max_bytes_exceeded', `download_max_bytes_exceeded:${rawMaxBytes}`, 'block');
  }

  // 2. Dangerous extension check (check all raw, decoded, NFKC, and Content-Disposition extensions)
  for (const candidateExt of candidateExtensions) {
    if (DANGEROUS_EXTENSIONS.has(candidateExt)) {
      addFinding(
        'dangerous_extension',
        `download_dangerous_extension:${candidateExt}`,
        'block'
      );
    }
  }

  // 3. Dangerous Content-Type check
  if (normalizedContentType && DANGEROUS_CONTENT_TYPES.has(normalizedContentType)) {
    addFinding(
      'dangerous_content_type',
      `download_dangerous_content_type:${normalizedContentType}`,
      'block'
    );
  }

  // 4. Executable magic bytes check (always blocked, zero auto-execution)
  if (detectedType && EXECUTABLE_MAGIC_TYPES.has(detectedType)) {
    addFinding(
      'executable_magic',
      `download_executable_magic:${detectedType}`,
      'block'
    );
  }

  // 5. Extension / Content-Type / Magic-Byte mismatch detection
  const expectedFromExt = extension ? EXTENSION_EXPECTED_MAGIC[extension] : undefined;
  const expectedFromMime = normalizedContentType
    ? MIME_EXPECTED_MAGIC[normalizedContentType]
    : undefined;

  const isZipDocumentExt =
    extension !== undefined && ZIP_CONTAINER_DOCUMENT_EXTENSIONS.has(extension);
  const anyZipDocumentExt = candidateExtensions.some((e) =>
    ZIP_CONTAINER_DOCUMENT_EXTENSIONS.has(e)
  );
  const isZipDocumentMime =
    normalizedContentType !== undefined &&
    ZIP_CONTAINER_DOCUMENT_MIMES.has(normalizedContentType);
  const isArchiveExt = candidateExtensions.some((e) => ARCHIVE_EXTENSIONS.has(e));
  const isArchiveMime =
    normalizedContentType !== undefined &&
    ARCHIVE_CONTENT_TYPES.has(normalizedContentType);

  if (expectedFromExt && expectedFromMime && expectedFromExt !== expectedFromMime) {
    addFinding(
      'content_mismatch',
      `download_mismatch:${expectedFromExt}_vs_${expectedFromMime}`,
      'block'
    );
  }
  for (const candExt of candidateExtensions) {
    const candExpected = EXTENSION_EXPECTED_MAGIC[candExt];
    if (candExpected && expectedFromMime && candExpected !== expectedFromMime) {
      addFinding(
        'content_mismatch',
        `download_mismatch:${candExpected}_vs_${expectedFromMime}`,
        'block'
      );
    }
  }

  // Flag archive extension + ZIP-document MIME (e.g. `.zip` or `.7z` with DOCX/EPUB Content-Type) or vice-versa.
  if (
    (isArchiveExt && isZipDocumentMime) ||
    (isArchiveExt && anyZipDocumentExt) ||
    (isZipDocumentExt && isArchiveMime)
  ) {
    addFinding(
      'content_mismatch',
      'download_archive_document_mismatch',
      'block'
    );
  }

  const expected = expectedFromExt ?? expectedFromMime;
  const hasNonEmptyBytes = input.bytes !== undefined && input.bytes.byteLength > 0;

  if (expected && hasNonEmptyBytes && detectedType !== expected) {
    addFinding(
      'content_mismatch',
      `download_magic_mismatch:${expected}_got_${detectedType ?? 'unknown'}`,
      'block'
    );
  } else if (
    detectedType &&
    ((extension !== undefined && TEXT_EXTENSIONS.has(extension)) ||
      (normalizedContentType !== undefined &&
        TEXT_CONTENT_TYPES.has(normalizedContentType))) &&
    (EXECUTABLE_MAGIC_TYPES.has(detectedType) ||
      ARCHIVE_MAGIC_TYPES.has(detectedType) ||
      detectedType === 'ole_compound')
  ) {
    addFinding(
      'content_mismatch',
      `download_text_binary_mismatch:${detectedType}`,
      'block'
    );
  }

  // 5b. Validate archive inspection limits (F5: fail closed on NaN/Infinity/negative/invalid)
  // and run zero-decompression O(N) ZIP archive bomb, symlink & zip-slip header inspection.
  const rawMaxUncompressed =
    policy.maxArchiveUncompressedBytes ?? DEFAULT_MAX_ARCHIVE_UNCOMPRESSED_BYTES;
  const rawMaxRatio =
    policy.maxArchiveCompressionRatio ?? DEFAULT_MAX_ARCHIVE_COMPRESSION_RATIO;
  const rawMaxEntries =
    policy.maxArchiveEntries ?? DEFAULT_MAX_ARCHIVE_ENTRIES;
  const archiveLimitsValid =
    typeof rawMaxUncompressed === 'number' &&
    Number.isFinite(rawMaxUncompressed) &&
    rawMaxUncompressed >= 0 &&
    typeof rawMaxRatio === 'number' &&
    Number.isFinite(rawMaxRatio) &&
    rawMaxRatio >= 1 &&
    typeof rawMaxEntries === 'number' &&
    Number.isFinite(rawMaxEntries) &&
    rawMaxEntries >= 0;

  if (!archiveLimitsValid) {
    addFinding('invalid_size', 'download_invalid_archive_limits', 'block');
  } else if (
    detectedType === 'zip' &&
    input.bytes !== undefined &&
    input.bytes.byteLength >= 30
  ) {
    const zipFindings = inspectZipArchiveHeaders(
      input.bytes,
      rawMaxUncompressed,
      rawMaxRatio,
      rawMaxEntries
    );
    for (const zf of zipFindings) {
      addFinding(zf.reason, zf.ruleId, 'block');
    }
  }

  // 6. Archive & OLE2 handling (non-spoofed)
  const isArchiveDetected =
    (detectedType !== undefined && ARCHIVE_MAGIC_TYPES.has(detectedType)) ||
    isArchiveExt ||
    isArchiveMime;

  const canSuppressArchiveForZipDocument =
    (isZipDocumentExt || isZipDocumentMime) &&
    (detectedType === undefined || detectedType === 'zip') &&
    !isArchiveExt &&
    !isArchiveMime &&
    !reasons.includes('content_mismatch');

  if (isArchiveDetected && !canSuppressArchiveForZipDocument) {
    if (archiveAction !== 'allow') {
      addFinding(
        'archive_content',
        detectedType ? `download_archive:${detectedType}` : 'download_archive',
        archiveAction
      );
    }
  }

  if (detectedType === 'ole_compound' && !reasons.includes('dangerous_extension') && !reasons.includes('content_mismatch')) {
    if (oleAction !== 'allow') {
      addFinding('ole_compound_content', 'download_ole_compound', oleAction);
    }
  }

  // 7. Optional explicit allowlists for Content-Type and extensions (F6: strictly zero-echo static ruleIds)
  if (policy.allowedContentTypes && policy.allowedContentTypes.length > 0) {
    const allowedMimes = new Set(
      policy.allowedContentTypes.map((m) => normalizeContentType(m)).filter(Boolean)
    );
    if (!normalizedContentType || !allowedMimes.has(normalizedContentType)) {
      addFinding(
        'content_type_not_allowed',
        'download_content_type_not_allowed',
        'block'
      );
    }
  }

  if (policy.allowedExtensions && policy.allowedExtensions.length > 0) {
    const allowedExts = new Set(
      policy.allowedExtensions.map((e) => {
        const clean = e.trim().toLowerCase();
        return clean.startsWith('.') ? clean : `.${clean}`;
      })
    );
    if (hasExtensionlessFilenameCandidate || candidateExtensions.length === 0) {
      addFinding(
        'extension_not_allowed',
        'download_extension_not_allowed',
        'block'
      );
    }
    for (const candExt of candidateExtensions) {
      if (!allowedExts.has(candExt)) {
        addFinding(
          'extension_not_allowed',
          'download_extension_not_allowed',
          'block'
        );
      }
    }
  }

  const recoveryHint =
    verdict === 'allow'
      ? undefined
      : resolveRecoveryHint({
          category: 'download',
          reason: reasons[0],
          ruleId: ruleIds[0],
        });

  return {
    verdict,
    autoExecute: false,
    reasons,
    ruleIds,
    ...(detectedType !== undefined ? { detectedType } : {}),
    ...(normalizedContentType !== undefined ? { normalizedContentType } : {}),
    ...(extension !== undefined ? { extension } : {}),
    ...(effectiveByteLength !== undefined ? { byteLength: effectiveByteLength } : {}),
    ...(recoveryHint !== undefined ? { recoveryHint } : {}),
  };
}

function denySanitizedTarget(
  reason: DownloadReason | PathDenyReason,
  ruleId: string
): SanitizedDownloadTarget {
  return {
    allowed: false,
    reason,
    ruleId,
    recoveryHint: resolveRecoveryHint({
      category: 'download',
      reason,
      ruleId,
    }),
  };
}

/**
 * Validates and confines a download filename strictly inside `targetRoot` using symlink-safe
 * realpath resolution from `paths`. Fails closed on traversal, control/CRLF/bidi chars, Windows reserved
 * or 8.3 short names, percent-encoded extensions, Unicode NFKC spoofs, deny-glob matches,
 * symlink escapes, or existing symlink targets.
 */
export function sanitizeDownloadTarget(
  filename: string,
  targetRoot: string
): SanitizedDownloadTarget {
  if (
    typeof targetRoot !== 'string' ||
    targetRoot.trim().length === 0 ||
    hasNullByte(targetRoot)
  ) {
    return denySanitizedTarget('outside_allow_roots', 'download_invalid_target_root');
  }

  if (typeof filename !== 'string' || filename.length === 0) {
    return denySanitizedTarget('invalid_filename', 'download_invalid_filename');
  }

  if (filename !== filename.trim() || /[. ]+$/.test(filename)) {
    return denySanitizedTarget('invalid_filename', 'download_invalid_filename');
  }

  const fnSummary = inspectFilenameCandidate(filename);
  if (fnSummary.invalidRuleIds.length > 0) {
    return denySanitizedTarget('invalid_filename', fnSummary.invalidRuleIds[0]!);
  }

  // F3: Strip trailing slashes and `/.` segments (preserving `/` and Windows drive roots like `C:\`)
  // before calling lstat so `symlink_root/` cannot dereference and bypass symlink confinement on POSIX.
  let lstatRoot = targetRoot;
  while (true) {
    if (/^[/\\]+$/.test(lstatRoot)) {
      lstatRoot = lstatRoot[0]!;
      break;
    }
    if (/^[a-zA-Z]:[/\\]+$/.test(lstatRoot)) {
      lstatRoot = lstatRoot.slice(0, 3);
      break;
    }
    const strippedSlash = lstatRoot.replace(/[/\\]+$/, '');
    if (strippedSlash !== lstatRoot) {
      lstatRoot = strippedSlash;
      continue;
    }
    if (
      (lstatRoot.endsWith('/.') || lstatRoot.endsWith('\\.')) &&
      lstatRoot.length > 2
    ) {
      lstatRoot = lstatRoot.slice(0, -2);
      continue;
    }
    break;
  }

  // Reject a symlinked targetRoot leaf directly.
  try {
    const rootStat = lstatSync(lstatRoot);
    if (rootStat.isSymbolicLink()) {
      return denySanitizedTarget('outside_allow_roots', 'download_symlink_target');
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ELOOP') {
      return denySanitizedTarget('symlink_loop', 'path_symlink_loop');
    }
  }

  let resolvedRoot: string;
  try {
    resolvedRoot = resolvePathSymlinkSafe(targetRoot);
  } catch (err) {
    if (
      err instanceof SymlinkLoopError ||
      (err as NodeJS.ErrnoException)?.code === 'ELOOP'
    ) {
      return denySanitizedTarget('symlink_loop', 'path_symlink_loop');
    }
    return denySanitizedTarget('outside_allow_roots', 'download_invalid_target_root');
  }

  const candidatePath = join(resolvedRoot, filename);

  // Reject any pre-existing symlink at the exact destination path inside targetRoot.
  try {
    const st = lstatSync(candidatePath);
    if (st.isSymbolicLink()) {
      return denySanitizedTarget('outside_allow_roots', 'download_symlink_target');
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ELOOP') {
      return denySanitizedTarget('symlink_loop', 'path_symlink_loop');
    }
    // ENOENT / ENOTDIR is expected for a new download target.
  }

  const pathCheck = checkPath(candidatePath, {
    allowRoots: [resolvedRoot],
    useDefaultDenyGlobs: true,
    baseDir: resolvedRoot,
  });

  if (!pathCheck.allowed || !pathCheck.resolvedPath) {
    return denySanitizedTarget(
      pathCheck.reason ?? 'outside_allow_roots',
      pathCheck.ruleId ?? 'path_outside_allow_roots'
    );
  }

  return {
    allowed: true,
    safeFilename: filename,
    resolvedPath: pathCheck.resolvedPath,
  };
}

/**
 * Inspects a download payload and writes it atomically inside `targetRoot` using
 * `O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW` with non-executable permissions (`0o600`),
 * guaranteeing zero auto-execution and immunity to symlink-overwrite TOCTOU attacks.
 */
export function writeDownloadSafe(
  targetRoot: string,
  input: DownloadInspectionInput & { filename: string; bytes: Uint8Array },
  policy: DownloadPolicyOptions = {}
): SafeDownloadWriteResult {
  const inspection = inspectDownload(input, policy);
  if (inspection.verdict !== 'allow') {
    const reason = inspection.reasons[0] ?? 'executable_magic';
    const ruleId = inspection.ruleIds[0] ?? 'download_blocked';
    return {
      allowed: false,
      written: false,
      autoExecute: false,
      inspection,
      reason,
      ruleId,
      recoveryHint:
        inspection.recoveryHint ??
        resolveRecoveryHint({ category: 'download', reason, ruleId }),
    };
  }

  const target = sanitizeDownloadTarget(input.filename, targetRoot);
  if (!target.allowed || !target.resolvedPath || !target.safeFilename) {
    const reason = target.reason ?? 'invalid_filename';
    const ruleId = target.ruleId ?? 'download_invalid_filename';
    return {
      allowed: false,
      written: false,
      autoExecute: false,
      inspection,
      reason,
      ruleId,
      recoveryHint:
        target.recoveryHint ??
        resolveRecoveryHint({ category: 'download', reason, ruleId }),
    };
  }

  const flags =
    fsConstants.O_WRONLY |
    fsConstants.O_CREAT |
    fsConstants.O_EXCL |
    (typeof fsConstants.O_NOFOLLOW === 'number' ? fsConstants.O_NOFOLLOW : 0);

  let fd: number | undefined;
  try {
    fd = openSync(target.resolvedPath, flags, 0o600);
    let offset = 0;
    while (offset < input.bytes.byteLength) {
      const written = writeSync(
        fd,
        input.bytes,
        offset,
        input.bytes.byteLength - offset
      );
      if (written <= 0) {
        throw new Error('short write');
      }
      offset += written;
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    const isSymlinkErr = code === 'ELOOP' || code === 'EEXIST';
    const reason: PathDenyReason = code === 'ELOOP' ? 'symlink_loop' : 'outside_allow_roots';
    const ruleId = isSymlinkErr ? 'download_symlink_target' : 'download_write_failed';
    return {
      allowed: false,
      written: false,
      autoExecute: false,
      inspection,
      reason,
      ruleId,
      recoveryHint: resolveRecoveryHint({ category: 'download', reason, ruleId }),
    };
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close errors on cleanup
      }
    }
  }

  return {
    allowed: true,
    written: true,
    autoExecute: false,
    safeFilename: target.safeFilename,
    resolvedPath: target.resolvedPath,
    inspection,
  };
}

/**
 * Creates a strict streaming cumulative byte limiter independent of any spoofed `Content-Length`.
 * Throws `DownloadSizeLimitError` immediately once cumulative received bytes exceed `maxBytes`.
 */
export function createDownloadSizeLimiter(maxBytes: number): DownloadSizeLimiter {
  if (typeof maxBytes !== 'number' || !Number.isFinite(maxBytes) || maxBytes < 0) {
    throw new DownloadSizeLimitError(
      0,
      0,
      `mcp-cordon: invalid maxBytes limit (${String(maxBytes)})`
    );
  }

  let received = 0;
  let exceeded = false;

  const push = (chunk: Uint8Array | string): number => {
    const chunkLen =
      typeof chunk === 'string'
        ? Buffer.byteLength(chunk, 'utf8')
        : chunk.byteLength;
    received += chunkLen;
    if (received > maxBytes) {
      exceeded = true;
      throw new DownloadSizeLimitError(maxBytes, received);
    }
    return received;
  };

  return {
    get maxBytes(): number {
      return maxBytes;
    },
    get bytesReceived(): number {
      return received;
    },
    get exceeded(): boolean {
      return exceeded;
    },
    push,
    asTransform(): Transform {
      return new Transform({
        transform(
          chunk: Buffer | Uint8Array | string,
          _encoding: BufferEncoding,
          callback: TransformCallback
        ): void {
          try {
            push(chunk);
            callback(null, chunk);
          } catch (err) {
            callback(err as Error);
          }
        },
      });
    },
  };
}
