/**
 * Download content-type, extension, byte-size, and leading magic-byte inspection
 * with spoof/mismatch detection and a strict `autoExecute: false` invariant.
 *
 * Strictly zero runtime dependencies and zero filesystem/network I/O.
 */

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
  | 'ole_compound_content'
  | 'content_type_not_allowed'
  | 'extension_not_allowed';

export interface DownloadInspectionInput {
  /** Source URL of the download (used to extract filename/extension if `filename` is omitted). */
  url?: string;
  /** Suggested filename (e.g. from `Content-Disposition` or URL path). */
  filename?: string;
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
}

export const DEFAULT_MAX_DOWNLOAD_BYTES = 10 * 1024 * 1024; // 10 MiB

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

  // Reject NUL bytes (raw or percent-encoded) in filename or URL.
  if (hasNullByte(input.filename) || hasNullByte(input.url)) {
    addFinding('invalid_filename', 'download_null_byte_filename', 'block');
  }

  const normalizedContentType = normalizeContentType(input.contentType);
  const filenameExt = input.filename ? extractExtensionFromName(input.filename) : undefined;
  const urlExt = input.url ? extractExtensionFromUrl(input.url) : undefined;
  const extension = filenameExt ?? urlExt;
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

  // 2. Dangerous extension check (check both filename and URL extensions if both provided)
  for (const candidateExt of [filenameExt, urlExt]) {
    if (candidateExt && DANGEROUS_EXTENSIONS.has(candidateExt)) {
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
  const isZipDocumentMime =
    normalizedContentType !== undefined &&
    ZIP_CONTAINER_DOCUMENT_MIMES.has(normalizedContentType);
  const isArchiveExt =
    extension !== undefined && ARCHIVE_EXTENSIONS.has(extension);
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

  // Flag archive extension + ZIP-document MIME (e.g. `.zip` or `.7z` with DOCX/EPUB Content-Type) or vice-versa.
  if ((isArchiveExt && isZipDocumentMime) || (isZipDocumentExt && isArchiveMime)) {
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
        `download_archive:${detectedType ?? extension ?? normalizedContentType ?? 'archive'}`,
        archiveAction
      );
    }
  }

  if (detectedType === 'ole_compound' && !reasons.includes('dangerous_extension') && !reasons.includes('content_mismatch')) {
    if (oleAction !== 'allow') {
      addFinding('ole_compound_content', 'download_ole_compound', oleAction);
    }
  }

  // 7. Optional explicit allowlists for Content-Type and extensions
  if (policy.allowedContentTypes && policy.allowedContentTypes.length > 0) {
    const allowedMimes = new Set(
      policy.allowedContentTypes.map((m) => normalizeContentType(m)).filter(Boolean)
    );
    if (!normalizedContentType || !allowedMimes.has(normalizedContentType)) {
      addFinding(
        'content_type_not_allowed',
        `download_content_type_not_allowed:${normalizedContentType ?? 'missing'}`,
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
    if (!extension || !allowedExts.has(extension)) {
      addFinding(
        'extension_not_allowed',
        `download_extension_not_allowed:${extension ?? 'missing'}`,
        'block'
      );
    }
  }

  return {
    verdict,
    autoExecute: false,
    reasons,
    ruleIds,
    ...(detectedType !== undefined ? { detectedType } : {}),
    ...(normalizedContentType !== undefined ? { normalizedContentType } : {}),
    ...(extension !== undefined ? { extension } : {}),
    ...(effectiveByteLength !== undefined ? { byteLength: effectiveByteLength } : {}),
  };
}
