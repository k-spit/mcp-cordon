import {
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { checkPath, globToRegExp, inspectValuePaths } from '../src/index.js';

describe('paths: confinement, symlinks, deny globs, and excludeProjects', () => {
  let sandboxDir: string;
  let allowRoot: string;
  let siblingSecretRoot: string;
  let outsideDir: string;

  beforeAll(() => {
    sandboxDir = mkdtempSync(join(tmpdir(), 'mcp-cordon-paths-'));
    allowRoot = join(sandboxDir, 'workspace');
    siblingSecretRoot = join(sandboxDir, 'workspace-secret');
    outsideDir = join(sandboxDir, 'outside');

    mkdirSync(join(allowRoot, 'src'), { recursive: true });
    mkdirSync(join(allowRoot, 'memory'), { recursive: true });
    mkdirSync(join(allowRoot, 'work', 'corp'), { recursive: true });
    mkdirSync(siblingSecretRoot, { recursive: true });
    mkdirSync(outsideDir, { recursive: true });

    writeFileSync(join(allowRoot, 'src', 'app.ts'), 'export const ok = true;\n');
    writeFileSync(join(allowRoot, 'memory', 'incorporate.md'), '# Notes\n');
    writeFileSync(join(allowRoot, 'work', 'corp', 'notes.md'), '# Private\n');
    writeFileSync(join(allowRoot, '.env'), 'SECRET=1\n');
    writeFileSync(join(siblingSecretRoot, 'data.txt'), 'sibling secret\n');
    writeFileSync(join(outsideDir, 'passwd.txt'), 'outside file\n');

    // Symlink inside allowRoot pointing outside allowRoot
    symlinkSync(
      join(outsideDir, 'passwd.txt'),
      join(allowRoot, 'src', 'escape-link.txt')
    );

    // Symlink directory inside allowRoot pointing outside allowRoot
    symlinkSync(outsideDir, join(allowRoot, 'escape-dir'));

    // Dangling symlink pointing to non-existent file outside allowRoot
    symlinkSync(
      join(outsideDir, 'future-secret.txt'),
      join(allowRoot, 'dangling-escape.txt')
    );

    // Symlink inside allowRoot pointing to .env inside allowRoot
    symlinkSync(join(allowRoot, '.env'), join(allowRoot, 'src', 'innocent.txt'));
  });

  afterAll(() => {
    rmSync(sandboxDir, { recursive: true, force: true });
  });

  it('rejects null bytes immediately (raw and percent-encoded)', () => {
    const rawNull = checkPath(`${allowRoot}/src/app.ts\0.txt`, { allowRoots: [allowRoot] });
    expect(rawNull).toMatchObject({
      allowed: false,
      reason: 'null_byte',
      ruleId: 'path_null_byte',
    });
    expect(typeof rawNull.recoveryHint).toBe('string');
    expect(rawNull.recoveryHint!.length).toBeGreaterThan(10);

    const encNull = checkPath(`file://${allowRoot}/src/app.ts%00.txt`, {
      allowRoots: [allowRoot],
    });
    expect(encNull).toMatchObject({
      allowed: false,
      reason: 'null_byte',
      ruleId: 'path_null_byte',
    });
    expect(typeof encNull.recoveryHint).toBe('string');
  });

  it('allows valid files and non-existent write targets inside allowRoots', () => {
    const existing = checkPath(join(allowRoot, 'src', 'app.ts'), {
      allowRoots: [allowRoot],
    });
    expect(existing.allowed).toBe(true);

    const newWriteTarget = checkPath(
      join(allowRoot, 'src', 'new-subdir', 'output.txt'),
      { allowRoots: [allowRoot] }
    );
    expect(newWriteTarget.allowed).toBe(true);

    const fileUri = checkPath(
      pathToFileURL(join(allowRoot, 'src', 'app.ts')).href,
      { allowRoots: [allowRoot] }
    );
    expect(fileUri.allowed).toBe(true);
  });

  it('blocks ../ traversal, sibling prefix tricks, and symlink escapes', () => {
    // ../ traversal out of allowRoot
    const traversal = checkPath(join(allowRoot, '..', 'outside', 'passwd.txt'), {
      allowRoots: [allowRoot],
    });
    expect(traversal.allowed).toBe(false);
    expect(traversal.reason).toBe('outside_allow_roots');

    // Sibling prefix trick: /tmp/.../workspace-secret vs /tmp/.../workspace
    const sibling = checkPath(join(siblingSecretRoot, 'data.txt'), {
      allowRoots: [allowRoot],
    });
    expect(sibling.allowed).toBe(false);
    expect(sibling.reason).toBe('outside_allow_roots');

    // Symlink to existing outside file
    const symFile = checkPath(join(allowRoot, 'src', 'escape-link.txt'), {
      allowRoots: [allowRoot],
    });
    expect(symFile.allowed).toBe(false);
    expect(symFile.reason).toBe('outside_allow_roots');

    // Non-existent write target under symlinked directory pointing outside allowRoot
    const symDirWrite = checkPath(join(allowRoot, 'escape-dir', 'new-file.txt'), {
      allowRoots: [allowRoot],
    });
    expect(symDirWrite.allowed).toBe(false);
    expect(symDirWrite.reason).toBe('outside_allow_roots');

    // Dangling symlink pointing outside allowRoot
    const dangling = checkPath(join(allowRoot, 'dangling-escape.txt'), {
      allowRoots: [allowRoot],
    });
    expect(dangling.allowed).toBe(false);
    expect(dangling.reason).toBe('outside_allow_roots');

    // Symlink inside allowRoot pointing to .env
    const symToEnv = checkPath(join(allowRoot, 'src', 'innocent.txt'), {
      allowRoots: [allowRoot],
    });
    expect(symToEnv.allowed).toBe(false);
    expect(symToEnv.reason).toBe('denied_glob');
  });

  it('enforces default sensitive deny globs and custom denyGlobs', () => {
    const sensitivePaths = [
      join(allowRoot, '.env'),
      join(allowRoot, '.env.production'),
      join(allowRoot, '.ssh', 'id_rsa'),
      join(allowRoot, '.ssh', 'id_ed25519'),
      join(allowRoot, '.aws', 'credentials'),
      join(allowRoot, '.gnupg', 'secring.gpg'),
      join(allowRoot, '.git', 'config'),
      join(allowRoot, 'certs', 'server.pem'),
      join(allowRoot, 'certs', 'private.key'),
      '../../.ssh/id_rsa',
    ];

    for (const p of sensitivePaths) {
      const res = checkPath(p, { baseDir: allowRoot });
      expect(res.allowed, `Expected ${p} to be blocked`).toBe(false);
      expect(res.reason).toBe('denied_glob');
    }

    const customDenied = checkPath(join(allowRoot, 'secrets', 'vault.yaml'), {
      allowRoots: [allowRoot],
      denyGlobs: ['**/vault.*'],
    });
    expect(customDenied.allowed).toBe(false);
    expect(customDenied.reason).toBe('denied_glob');

    // Disabling default deny globs explicitly allows .env when inside allowRoot
    const optOut = checkPath(join(allowRoot, '.env'), {
      allowRoots: [allowRoot],
      useDefaultDenyGlobs: false,
    });
    expect(optOut.allowed).toBe(true);
  });

  it('matches excludeProjects by exact case-insensitive path segment or basename stem only', () => {
    const opts = {
      allowRoots: [allowRoot],
      excludeProjects: ['corp'],
      baseDir: allowRoot,
    };

    // Blocked: exact segment or basename without extension
    expect(checkPath(join(allowRoot, 'work', 'corp', 'notes.md'), opts).allowed).toBe(false);
    expect(checkPath(join(allowRoot, 'work', 'corp', 'notes.md'), opts).reason).toBe(
      'excluded_project'
    );
    expect(checkPath(join(allowRoot, 'WORK', 'CORP', 'notes.md'), opts).allowed).toBe(false);
    expect(checkPath(join(allowRoot, 'corp.md'), opts).allowed).toBe(false);
    expect(checkPath(join(allowRoot, 'CORP.json'), opts).allowed).toBe(false);

    // Allowed: substring lookalikes must NEVER be blocked
    expect(checkPath(join(allowRoot, 'memory', 'incorporate.md'), opts).allowed).toBe(true);
    expect(checkPath(join(allowRoot, 'src', 'my-corps.ts'), opts).allowed).toBe(true);
    expect(checkPath(join(allowRoot, 'corporate', 'readme.md'), opts).allowed).toBe(true);
  });

  it('recursively inspects tool arguments for path-like keys, file:// URIs, and traversals', () => {
    const opts = {
      allowRoots: [allowRoot],
      excludeProjects: ['corp'],
      baseDir: allowRoot,
    };

    const findings = inspectValuePaths(
      {
        nested: {
          filePath: join(allowRoot, 'work', 'corp', 'notes.md'),
          files: [join(allowRoot, 'src', 'app.ts'), join(allowRoot, '.env')],
        },
        note: 'Normal prose... with ellipsis is safe',
        uriRef: pathToFileURL(join(outsideDir, 'passwd.txt')).href,
        rawArg: '../../.ssh/id_rsa',
      },
      opts
    );

    expect(findings.length).toBe(4);
    expect(findings.map((f) => f.fieldPath)).toEqual(
      expect.arrayContaining([
        'nested.filePath',
        'nested.files[1]',
        'uriRef',
        'rawArg',
      ])
    );
  });

  it('B6 & N2: blocks relative dangling symlinks under symlinked dirs and fails closed on symlink loops', () => {
    const outsideSub = join(outsideDir, 'sub');
    mkdirSync(outsideSub, { recursive: true });
    symlinkSync(outsideSub, join(allowRoot, 'linkdir'));
    // Relative dangling symlink inside outside/sub pointing to outside/pwned.txt
    symlinkSync('../pwned.txt', join(outsideSub, 'dangling'));

    const escapeRes = checkPath(join(allowRoot, 'linkdir', 'dangling'), {
      allowRoots: [allowRoot],
    });
    expect(escapeRes.allowed).toBe(false);
    expect(escapeRes.reason).toBe('outside_allow_roots');

    // Circular symlink loop -> fails closed with symlink_loop
    symlinkSync(join(allowRoot, 'loop-b'), join(allowRoot, 'loop-a'));
    symlinkSync(join(allowRoot, 'loop-a'), join(allowRoot, 'loop-b'));
    const loopRes = checkPath(join(allowRoot, 'loop-a'), {
      allowRoots: [allowRoot],
    });
    expect(loopRes.allowed).toBe(false);
    expect(loopRes.reason).toBe('symlink_loop');

    // Dangling symlink chain > MAX_SYMLINK_DEPTH (40) -> fails closed with symlink_loop
    const chainDir = join(allowRoot, 'symchain');
    mkdirSync(chainDir, { recursive: true });
    for (let i = 0; i < 45; i++) {
      symlinkSync(join(chainDir, `link-${i + 1}`), join(chainDir, `link-${i}`));
    }
    const chainRes = checkPath(join(chainDir, 'link-0'), {
      allowRoots: [allowRoot],
    });
    expect(chainRes.allowed).toBe(false);
    expect(chainRes.reason).toBe('symlink_loop');
  });

  it('B7: blocks all file: URI bypass variants (single-slash, whitespace, %2f, remote host, query, %ZZ)', () => {
    const opts = { allowRoots: [allowRoot], baseDir: allowRoot };

    const singleSlash = checkPath('file:/etc/passwd', opts);
    expect(singleSlash.allowed).toBe(false);
    expect(singleSlash.reason).toBe('outside_allow_roots');

    const leadingSpace = checkPath(' file:///etc/passwd', opts);
    expect(leadingSpace.allowed).toBe(false);
    expect(leadingSpace.reason).toBe('outside_allow_roots');

    const encodedSlash = checkPath('file://localhost/..%2foutside/x', opts);
    expect(encodedSlash.allowed).toBe(false);
    expect(encodedSlash.reason).toBe('invalid_uri');

    const remoteHost = checkPath('file://evil.example/share/x', opts);
    expect(remoteHost.allowed).toBe(false);
    expect(remoteHost.reason).toBe('invalid_uri');

    const queryBypass = checkPath(`file://${allowRoot}/.env%2f..%2f.env?x=1`, opts);
    expect(queryBypass.allowed).toBe(false);
    expect(queryBypass.reason).toBe('invalid_uri');

    const plainQuery = checkPath(`file://${allowRoot}/.env?x=1`, opts);
    expect(plainQuery.allowed).toBe(false);
    expect(plainQuery.reason).toBe('invalid_uri');

    const badPercent = checkPath(`file://${allowRoot}/%ZZ`, opts);
    expect(badPercent.allowed).toBe(false);
    expect(badPercent.reason).toBe('invalid_uri');
  });

  it('B8: fails closed on malformed non-file URIs and normalizes encoded/traversal URI paths', () => {
    const opts = { excludeProjects: ['corp'] };

    const malformedEnv = checkPath('notes://app/.env%ZZ', opts);
    expect(malformedEnv.allowed).toBe(false);
    expect(malformedEnv.reason).toBe('invalid_uri');

    const malformedProj = checkPath('notes://app/x%ZZ/%63orp/a.md', opts);
    expect(malformedProj.allowed).toBe(false);
    expect(malformedProj.reason).toBe('invalid_uri');

    const encodedProj = checkPath('notes://app/%63orp/a.md', opts);
    expect(encodedProj.allowed).toBe(false);
    expect(encodedProj.reason).toBe('excluded_project');

    const doubleEncodedProj = checkPath('notes://app/%2563orp/a.md', opts);
    expect(doubleEncodedProj.allowed).toBe(false);
    expect(doubleEncodedProj.reason).toBe('excluded_project');

    const normalizedEnv = checkPath('notes://app/sub/../.env', opts);
    expect(normalizedEnv.allowed).toBe(false);
    expect(normalizedEnv.reason).toBe('denied_glob');

    const queryTargetEnv = checkPath('notes://app/view?file=../../.env', opts);
    expect(queryTargetEnv.allowed).toBe(false);
    expect(queryTargetEnv.reason).toBe('denied_glob');

    // Normal safe URI still allowed
    expect(checkPath('https://docs.example.com/v1/guides/mcp-security?ref=readme', opts).allowed).toBe(
      true
    );
  });

  it('B9, N8 & NIT: enforces case-insensitive deny globs by default, fixes globToRegExp("/**"), and collapses repeated wildcards', () => {
    const opts = { allowRoots: [allowRoot], baseDir: allowRoot };

    expect(checkPath(join(allowRoot, '.ENV'), opts).allowed).toBe(false);
    expect(checkPath(join(allowRoot, '.SSH', 'ID_RSA'), opts).allowed).toBe(false);
    expect(checkPath(join(allowRoot, 'certs', 'server.PEM'), opts).allowed).toBe(false);
    expect(checkPath(join(allowRoot, '.AWS', 'CREDENTIALS'), opts).allowed).toBe(false);
    expect(checkPath(join(allowRoot, '.GIT', 'CONFIG'), opts).allowed).toBe(false);

    // Optional case-sensitive opt-in
    expect(
      checkPath(join(allowRoot, '.ENV'), { ...opts, caseSensitiveGlobs: true }).allowed
    ).toBe(true);

    // NIT: globToRegExp('/**') must not match empty string
    const rootGlob = globToRegExp('/**');
    expect(rootGlob.test('')).toBe(false);
    expect(rootGlob.test('/')).toBe(true);
    expect(rootGlob.test('/foo/bar')).toBe(true);

    // N8: repeated wildcards stay linear / ReDoS-safe
    const evilGlob = globToRegExp('**/**/**/**/**/**/**/**/**/**/secret.txt');
    const start = performance.now();
    expect(evilGlob.test(`${'a/'.repeat(5000)}other.txt`)).toBe(false);
    expect(performance.now() - start).toBeLessThan(25);
  });

  it('N3: preserves underPathKey across nested objects, matches path-like suffixes, detects encoded traversals, and enforces maxDepth', () => {
    const opts = {
      allowRoots: [allowRoot],
      excludeProjects: ['corp'],
      baseDir: allowRoot,
    };

    const nestedFindings = inspectValuePaths(
      {
        files: [{ location: join(allowRoot, '.env') }],
        sourcePath: '/etc/passwd',
        dest_path: join(allowRoot, 'work', 'corp', 'out.md'),
        working_directory: outsideDir,
        resourceUri: 'notes://corp/a.md',
        folderPath: join(allowRoot, '.ssh', 'id_rsa'),
        opaque1: '%2e%2e%2f.env',
        opaque2: 'file:/etc/passwd',
        opaque3: 'safe.txt%00.png',
      },
      opts
    );

    const fieldPaths = nestedFindings.map((f) => f.fieldPath);
    expect(fieldPaths).toEqual(
      expect.arrayContaining([
        'files[0].location',
        'sourcePath',
        'dest_path',
        'working_directory',
        'resourceUri',
        'folderPath',
        'opaque1',
        'opaque2',
        'opaque3',
      ])
    );

    // Deeply nested object fails closed with max_depth_exceeded
    let deep: Record<string, unknown> = { path: '/etc/passwd' };
    for (let i = 0; i < 80; i++) {
      deep = { child: deep };
    }
    const deepFindings = inspectValuePaths(deep, { ...opts, maxDepth: 32 });
    expect(deepFindings.some((f) => f.reason === 'max_depth_exceeded')).toBe(true);
  });

  it('R1, NIT 3 & NIT 4: blocks WHATWG URL embedded control chars, single-slash non-file URIs, and double-encoded plain traversals', () => {
    const opts = {
      allowRoots: [allowRoot],
      excludeProjects: ['corp'],
      baseDir: allowRoot,
    };

    // R1: embedded \t / \n / \r and ASCII control chars inside URI schemes & bodies fail closed with invalid_uri
    for (const bypass of [
      'fi\tle:///etc/passwd',
      'f\nile:///etc/passwd',
      'file\r:///etc/passwd',
      'n\totes://app/.env?x=1',
      `file://${allowRoot}/\x07src/app.ts`,
      'notes://app/\x07safe.md',
    ]) {
      const res = checkPath(bypass, opts);
      expect(res.allowed, `Expected ${JSON.stringify(bypass)} to be blocked`).toBe(false);
      expect(res.reason).toBe('invalid_uri');
    }

    // R1: inspectValuePaths detects embedded-tab/newline file: URIs even under non-path keys
    const noteFindings = inspectValuePaths(
      {
        note: 'fi\tle:///etc/passwd',
        alt1: 'f\nile:///etc/passwd',
        alt2: 'file\r:///etc/passwd',
      },
      opts
    );
    expect(noteFindings.map((f) => f.fieldPath)).toEqual(
      expect.arrayContaining(['note', 'alt1', 'alt2'])
    );
    expect(noteFindings.every((f) => f.reason === 'invalid_uri')).toBe(true);

    // NIT 3: single-slash non-file URIs are recognized while Windows drive paths are not misclassified
    const singleSlashEnv = checkPath('notes:/app/.env?x=1', opts);
    expect(singleSlashEnv.allowed).toBe(false);
    expect(singleSlashEnv.reason).toBe('denied_glob');

    const singleSlashProj = checkPath('notes:/corp/a.md', opts);
    expect(singleSlashProj.allowed).toBe(false);
    expect(singleSlashProj.reason).toBe('excluded_project');

    expect(checkPath('notes:/app/readme.md?v=1', opts).allowed).toBe(true);

    // Windows drive paths stay treated as filesystem paths (not non-file URIs)
    const winDriveEnv = checkPath('C:\\Users\\alice\\.env', { baseDir: allowRoot });
    expect(winDriveEnv.allowed).toBe(false);
    expect(winDriveEnv.reason).toBe('denied_glob');

    // NIT 4: double- and multi-encoded plain traversal / separators fail closed
    for (const encoded of [
      '%252e%252e%252f.env',
      '%252e%252e/.env',
      '%252e%252e%255c.env',
      'sub%252f..%252f.env',
      '%2525252525252e%2525252525252e%2525252525252f.env',
    ]) {
      const res = checkPath(encoded, opts);
      expect(res.allowed, `Expected ${encoded} to be blocked`).toBe(false);
    }

    const encodedNoteFindings = inspectValuePaths(
      { note: '%252e%252e%252f.env' },
      opts
    );
    expect(encodedNoteFindings).toHaveLength(1);
    expect(encodedNoteFindings[0]?.fieldPath).toBe('note');
  });

  it('P0-3 & P2-7: blocks file: double-encoding, 6x URI encoding, keyless query traversal, overlong UTF-8, %uXXXX, %%2727, POSIX backslash traversal, NFKC spoofs, and post-NFKC length bounds', () => {
    const opts = {
      allowRoots: [allowRoot],
      excludeProjects: ['corp'],
      baseDir: allowRoot,
    };

    // file: URI NEVER skips Step 3b encoded-traversal / stability checks
    const fileDoubleEnc = checkPath(`file://${allowRoot}/%252e%252e%252f.env`, opts);
    expect(fileDoubleEnc.allowed).toBe(false);

    // 6x-encoded non-file URI fails closed via requireStable
    const overNested = checkPath('notes://app/%25252525252563orp/a.md', opts);
    expect(overNested.allowed).toBe(false);
    expect(overNested.reason).toBe('invalid_uri');

    // Keyless query traversal blocked
    const keylessQuery = checkPath('notes://app/view?../../.env', opts);
    expect(keylessQuery.allowed).toBe(false);
    expect(keylessQuery.reason).toBe('denied_glob');

    // Overlong UTF-8, 16-bit %uXXXX escapes, and malformed %%2727
    for (const badEnc of [
      `${allowRoot}/%c0%af.env`,
      `${allowRoot}/%e0%80%af.env`,
      `${allowRoot}/%u002e%u002e%u2215.env`,
      `${allowRoot}/%u002e%u002e%u2216secret.txt`,
      `${allowRoot}/%%2727`,
    ]) {
      const res = checkPath(badEnc, opts);
      expect(res.allowed, `Expected ${badEnc} blocked`).toBe(false);
      expect(res.reason).toBe('invalid_uri');
    }

    // Encoded traversal fails closed even when decoded target would remain inside allowRoot
    const encInside = checkPath('src/%2e%2e%2fsrc/app.ts', opts);
    expect(encInside.allowed).toBe(false);
    expect(encInside.reason).toBe('invalid_uri');

    // POSIX backslash traversal (raw and double-encoded)
    const encBackslashEscape = checkPath('%252e%252e%255coutside%255csecret.txt', opts);
    expect(encBackslashEscape.allowed).toBe(false);
    const rawBackslashEscape = checkPath('..\\outside\\passwd.txt', opts);
    expect(rawBackslashEscape.allowed).toBe(false);

    // Unicode NFKC/NFKD compatibility equivalents blocked, benign Unicode allowed
    for (const spoof of [
      `${allowRoot}/\uff0e\uff0e\uff0foutside/passwd.txt`,
      `${allowRoot}/\uff3c\uff3coutside\uff3cpasswd.txt`,
      `${allowRoot}/\u2025/outside/passwd.txt`,
      `${allowRoot}/file\uff1cscript\uff1e.txt`,
      `${allowRoot}/\uff0eenv`,
    ]) {
      expect(checkPath(spoof, opts).allowed, `Expected ${spoof} blocked`).toBe(false);
    }
    expect(checkPath(`${allowRoot}/caf\u00e9.txt`, opts).allowed).toBe(true);

    // F-05: Benign plain filesystem path containing literal `%` + hex-starting word stays allowed
    expect(checkPath(`${allowRoot}/cpu_90%capacity.txt`, opts).allowed).toBe(true);

    // P2-7: Path length bounds (raw and post-NFKC U+FDFA x18 expansion)
    const nfkcExpand = `${allowRoot}/${'\ufdfa'.repeat(20)}`;
    expect(nfkcExpand.length).toBeLessThan(256);
    expect(
      checkPath(nfkcExpand, { ...opts, maxPathLength: 256 })
    ).toMatchObject({ allowed: false, reason: 'path_too_long' });

    const defaultLimitExpand = `${allowRoot}/${'\ufdfa'.repeat(250)}`;
    expect(defaultLimitExpand.length).toBeLessThan(4096);
    expect(checkPath(defaultLimitExpand, opts)).toMatchObject({
      allowed: false,
      reason: 'path_too_long',
    });
  });
});
