/**
 * Minimal, strict, fail-closed, zero-dependency YAML subset parser for
 * lane policy and `stack.yaml`-style configuration files.
 *
 * Supports:
 * - Comments (`# ...`) and optional `---` / `...` document markers
 * - Block mappings (`key: value`, nested mappings)
 * - Block sequences (`- value`, `- key: value` nested objects, same-indent sequences)
 * - Flow sequences (`[a, b]`) and flow mappings (`{ a: 1, b: "x" }`)
 * - Single- and double-quoted strings, booleans, null, numbers, and plain scalars
 *
 * Fails closed (`YamlParseError`) on:
 * - Tab indentation, inconsistent indentation, duplicate mapping keys
 * - Unterminated quotes, unbalanced flow brackets/braces, trailing tokens
 * - Malformed mapping lines (missing `:`, empty keys, unquoted `: ` in plain values)
 * - Unsupported anchors/aliases (`&`, `*`), merge keys (`<<`), or custom tags (`!`)
 */

export class YamlParseError extends Error {
  public readonly line: number;

  constructor(message: string, line: number) {
    super(`YAML parse error at line ${line}: ${message}`);
    this.name = 'YamlParseError';
    this.line = line;
  }
}

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function createSafeRecord(): Record<string, unknown> {
  return Object.create(null) as Record<string, unknown>;
}

interface ParsedLine {
  lineNum: number;
  indent: number;
  content: string;
}

function stripInlineComment(raw: string, lineNum: number): string {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;

  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;

    if (inDouble) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }

    if (inSingle) {
      if (ch === "'") {
        if (raw[i + 1] === "'") {
          i++;
        } else {
          inSingle = false;
        }
      }
      continue;
    }

    if (ch === '"') {
      inDouble = true;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '#') {
      if (i === 0 || raw[i - 1] === ' ' || raw[i - 1] === '\t') {
        return raw.slice(0, i).trimEnd();
      }
    }
  }

  if (inSingle || inDouble) {
    throw new YamlParseError('Unterminated quoted string', lineNum);
  }

  return raw.trimEnd();
}

function preprocessLines(source: string): ParsedLine[] {
  if (source.includes('\0')) {
    throw new YamlParseError('Null byte in YAML input', 1);
  }

  const rawLines = source.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  const lines: ParsedLine[] = [];
  let sawDocEnd = false;

  for (let i = 0; i < rawLines.length; i++) {
    const lineNum = i + 1;
    const raw = rawLines[i]!;

    // Reject tabs anywhere in leading indentation
    let indent = 0;
    while (indent < raw.length) {
      const ch = raw[indent]!;
      if (ch === ' ') {
        indent++;
      } else if (ch === '\t') {
        throw new YamlParseError('Tab indentation is not permitted in YAML', lineNum);
      } else {
        break;
      }
    }

    const stripped = stripInlineComment(raw.slice(indent), lineNum);
    if (stripped.length === 0) {
      continue;
    }

    if (indent === 0 && stripped === '---') {
      if (lines.length > 0) {
        throw new YamlParseError('Multi-document YAML streams are not supported', lineNum);
      }
      continue;
    }

    if (indent === 0 && stripped === '...') {
      sawDocEnd = true;
      continue;
    }

    if (sawDocEnd) {
      throw new YamlParseError('Unexpected content after document end marker', lineNum);
    }

    lines.push({ lineNum, indent, content: stripped });
  }

  return lines;
}

function parseDoubleQuoted(str: string, lineNum: number): string {
  if (!str.startsWith('"') || !str.endsWith('"') || str.length < 2) {
    throw new YamlParseError('Invalid double-quoted string', lineNum);
  }
  let out = '';
  for (let i = 1; i < str.length - 1; i++) {
    const ch = str[i]!;
    if (ch === '\\') {
      const next = str[i + 1];
      if (next === undefined || i + 1 >= str.length - 1) {
        throw new YamlParseError('Unterminated escape sequence in double-quoted string', lineNum);
      }
      i++;
      switch (next) {
        case '"':
          out += '"';
          break;
        case '\\':
          out += '\\';
          break;
        case '/':
          out += '/';
          break;
        case 'n':
          out += '\n';
          break;
        case 'r':
          out += '\r';
          break;
        case 't':
          out += '\t';
          break;
        case 'b':
          out += '\b';
          break;
        case 'f':
          out += '\f';
          break;
        default:
          throw new YamlParseError(`Unsupported escape sequence \\${next}`, lineNum);
      }
    } else if (ch === '"') {
      throw new YamlParseError('Unexpected trailing content after closing double quote', lineNum);
    } else {
      out += ch;
    }
  }
  return out;
}

function parseSingleQuoted(str: string, lineNum: number): string {
  if (!str.startsWith("'") || !str.endsWith("'") || str.length < 2) {
    throw new YamlParseError('Invalid single-quoted string', lineNum);
  }
  let out = '';
  for (let i = 1; i < str.length - 1; i++) {
    const ch = str[i]!;
    if (ch === "'") {
      if (str[i + 1] === "'" && i + 1 < str.length - 1) {
        out += "'";
        i++;
      } else {
        throw new YamlParseError('Unexpected trailing content after closing single quote', lineNum);
      }
    } else {
      out += ch;
    }
  }
  return out;
}

function splitFlowElements(inner: string, lineNum: number): string[] {
  const trimmed = inner.trim();
  if (trimmed.length === 0) {
    return [];
  }

  const elements: string[] = [];
  let start = 0;
  let depthBracket = 0;
  let depthBrace = 0;
  let inSingle = false;
  let inDouble = false;
  let escaped = false;

  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i]!;

    if (inDouble) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }

    if (inSingle) {
      if (ch === "'") {
        if (trimmed[i + 1] === "'") {
          i++;
        } else {
          inSingle = false;
        }
      }
      continue;
    }

    if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === '[') {
      depthBracket++;
    } else if (ch === ']') {
      depthBracket--;
      if (depthBracket < 0) {
        throw new YamlParseError('Unmatched closing bracket "]"', lineNum);
      }
    } else if (ch === '{') {
      depthBrace++;
    } else if (ch === '}') {
      depthBrace--;
      if (depthBrace < 0) {
        throw new YamlParseError('Unmatched closing brace "}"', lineNum);
      }
    } else if (ch === ',' && depthBracket === 0 && depthBrace === 0) {
      const part = trimmed.slice(start, i).trim();
      if (part.length === 0) {
        throw new YamlParseError('Empty element in flow collection', lineNum);
      }
      elements.push(part);
      start = i + 1;
    }
  }

  if (inSingle || inDouble) {
    throw new YamlParseError('Unterminated quoted string in flow collection', lineNum);
  }
  if (depthBracket !== 0 || depthBrace !== 0) {
    throw new YamlParseError('Unclosed bracket or brace in flow collection', lineNum);
  }

  const last = trimmed.slice(start).trim();
  if (last.length === 0) {
    throw new YamlParseError('Trailing comma or empty element in flow collection', lineNum);
  }
  elements.push(last);
  return elements;
}

/**
 * Finds the index of the mapping key-value separator `:` (followed by space, end-of-string,
 * or flow context) outside of quotes and nested flow brackets/braces.
 */
function findMappingColon(text: string, lineNum: number, allowFlowColon = false): number {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  let depthBracket = 0;
  let depthBrace = 0;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;

    if (inDouble) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }

    if (inSingle) {
      if (ch === "'") {
        if (text[i + 1] === "'") {
          i++;
        } else {
          inSingle = false;
        }
      }
      continue;
    }

    if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === '[') {
      depthBracket++;
    } else if (ch === ']') {
      depthBracket--;
      if (depthBracket < 0) {
        throw new YamlParseError('Unmatched closing bracket "]"', lineNum);
      }
    } else if (ch === '{') {
      depthBrace++;
    } else if (ch === '}') {
      depthBrace--;
      if (depthBrace < 0) {
        throw new YamlParseError('Unmatched closing brace "}"', lineNum);
      }
    } else if (ch === ':' && depthBracket === 0 && depthBrace === 0) {
      const next = text[i + 1];
      if (
        next === undefined ||
        next === ' ' ||
        next === '\t' ||
        (allowFlowColon && (next === ',' || next === '}'))
      ) {
        return i;
      }
    }
  }

  return -1;
}

function parseKey(rawKey: string, lineNum: number): string {
  const trimmed = rawKey.trim();
  if (trimmed.length === 0) {
    throw new YamlParseError('Empty mapping key', lineNum);
  }
  if (trimmed === '<<') {
    throw new YamlParseError('YAML merge keys ("<<") are not supported', lineNum);
  }
  if (trimmed.startsWith('&') || trimmed.startsWith('*') || trimmed.startsWith('!')) {
    throw new YamlParseError('YAML anchors, aliases, and custom tags are not supported', lineNum);
  }
  let parsedKey: string;
  if (trimmed.startsWith('"')) {
    parsedKey = parseDoubleQuoted(trimmed, lineNum);
  } else if (trimmed.startsWith("'")) {
    parsedKey = parseSingleQuoted(trimmed, lineNum);
  } else {
    if (/[\[\]{}]/.test(trimmed)) {
      throw new YamlParseError(`Invalid mapping key "${trimmed}"`, lineNum);
    }
    parsedKey = trimmed;
  }
  if (FORBIDDEN_KEYS.has(parsedKey)) {
    throw new YamlParseError(`Forbidden mapping key "${parsedKey}"`, lineNum);
  }
  return parsedKey;
}

function parseScalarOrFlow(rawValue: string, lineNum: number): unknown {
  const trimmed = rawValue.trim();

  if (trimmed.startsWith('&') || trimmed.startsWith('*') || trimmed.startsWith('!')) {
    throw new YamlParseError('YAML anchors, aliases, and custom tags are not supported', lineNum);
  }
  if (trimmed === '|' || trimmed === '>' || trimmed === '|-' || trimmed === '>-') {
    throw new YamlParseError('Multiline block scalars are not supported in lane config', lineNum);
  }

  if (trimmed.startsWith('"')) {
    return parseDoubleQuoted(trimmed, lineNum);
  }
  if (trimmed.startsWith("'")) {
    return parseSingleQuoted(trimmed, lineNum);
  }

  if (trimmed.startsWith('[')) {
    if (!trimmed.endsWith(']')) {
      throw new YamlParseError('Unclosed flow sequence "["', lineNum);
    }
    const items = splitFlowElements(trimmed.slice(1, -1), lineNum);
    return items.map((item) => parseScalarOrFlow(item, lineNum));
  }

  if (trimmed.startsWith('{')) {
    if (!trimmed.endsWith('}')) {
      throw new YamlParseError('Unclosed flow mapping "{"', lineNum);
    }
    const entries = splitFlowElements(trimmed.slice(1, -1), lineNum);
    const obj = createSafeRecord();
    for (const entry of entries) {
      const colonIdx = findMappingColon(entry, lineNum, true);
      if (colonIdx === -1) {
        throw new YamlParseError(`Invalid flow mapping entry "${entry}"`, lineNum);
      }
      const key = parseKey(entry.slice(0, colonIdx), lineNum);
      if (Object.prototype.hasOwnProperty.call(obj, key)) {
        throw new YamlParseError(`Duplicate key "${key}"`, lineNum);
      }
      const valRaw = entry.slice(colonIdx + 1).trim();
      obj[key] = valRaw.length === 0 ? null : parseScalarOrFlow(valRaw, lineNum);
    }
    return obj;
  }

  if (/[\[\]{}]/.test(trimmed)) {
    throw new YamlParseError(`Unexpected bracket or brace in scalar "${trimmed}"`, lineNum);
  }

  // Reject ambiguous unquoted `: ` inside a plain scalar (e.g. `work: : invalid` or `a: b: c`).
  if (findMappingColon(trimmed, lineNum) !== -1) {
    throw new YamlParseError(`Unexpected ":" in plain scalar "${trimmed}"`, lineNum);
  }

  // YAML 1.2 Core Schema booleans and null
  if (trimmed === 'true' || trimmed === 'True' || trimmed === 'TRUE') return true;
  if (trimmed === 'false' || trimmed === 'False' || trimmed === 'FALSE') return false;
  if (trimmed === 'null' || trimmed === 'Null' || trimmed === 'NULL' || trimmed === '~') {
    return null;
  }

  if (/^-?(?:0|[1-9]\d*)(?:\.\d+)?$/.test(trimmed)) {
    const num = Number(trimmed);
    if (Number.isFinite(num)) {
      return num;
    }
  }

  return trimmed;
}

function isSequenceLine(content: string): boolean {
  return content === '-' || content.startsWith('- ');
}

/**
 * Parses a YAML document strictly. Throws `YamlParseError` on any syntax error or
 * unsupported construct.
 */
export function parseYamlStrict(source: string): unknown {
  const lines = preprocessLines(source);
  if (lines.length === 0) {
    throw new YamlParseError('Empty YAML document', 1);
  }

  let index = 0;

  function parseBlock(minIndent: number): unknown {
    const line = lines[index];
    if (!line) {
      return null;
    }
    if (line.indent < minIndent) {
      return null;
    }

    const blockIndent = line.indent;
    if (isSequenceLine(line.content)) {
      return parseSequence(blockIndent);
    }

    const colonIdx = findMappingColon(line.content, line.lineNum);
    if (colonIdx !== -1) {
      return parseMapping(blockIndent);
    }

    // Single scalar or flow value at this block level
    index++;
    const val = parseScalarOrFlow(line.content, line.lineNum);
    const nextLine = lines[index];
    if (nextLine && nextLine.indent >= blockIndent) {
      throw new YamlParseError(`Unexpected line "${nextLine.content}"`, nextLine.lineNum);
    }
    return val;
  }

  function parseSequence(seqIndent: number): unknown[] {
    const result: unknown[] = [];

    while (index < lines.length) {
      const line = lines[index]!;
      if (line.indent < seqIndent) {
        break;
      }
      if (line.indent > seqIndent) {
        throw new YamlParseError(
          `Unexpected indentation (expected ${seqIndent}, got ${line.indent})`,
          line.lineNum
        );
      }
      if (!isSequenceLine(line.content)) {
        break;
      }

      const afterDash = line.content.slice(1);
      const rest = afterDash.trim();
      const leadingSpaces = afterDash.length - afterDash.trimStart().length;
      const itemStartIndent = line.indent + 1 + leadingSpaces;
      index++;

      if (rest.length === 0) {
        const nextLine = lines[index];
        if (!nextLine || nextLine.indent <= seqIndent) {
          result.push(null);
        } else {
          result.push(parseBlock(nextLine.indent));
        }
        continue;
      }

      // Inline sequence item starting with a mapping entry: `- name: app-a`
      const colonIdx = findMappingColon(rest, line.lineNum);
      if (colonIdx !== -1 && !rest.startsWith('{') && !rest.startsWith('[')) {
        const obj = createSafeRecord();
        const key = parseKey(rest.slice(0, colonIdx), line.lineNum);
        const valRaw = rest.slice(colonIdx + 1).trim();

        if (valRaw.length > 0) {
          obj[key] = parseScalarOrFlow(valRaw, line.lineNum);
        } else {
          const nextLine = lines[index];
          if (nextLine && nextLine.indent > itemStartIndent) {
            obj[key] = parseBlock(nextLine.indent);
          } else if (
            nextLine &&
            nextLine.indent === itemStartIndent &&
            isSequenceLine(nextLine.content)
          ) {
            obj[key] = parseSequence(nextLine.indent);
          } else {
            obj[key] = null;
          }
        }

        // Consume any subsequent sibling keys of this inline mapping item
        while (index < lines.length) {
          const nextLine = lines[index]!;
          if (nextLine.indent < itemStartIndent) {
            break;
          }
          if (nextLine.indent > itemStartIndent) {
            throw new YamlParseError(
              `Unexpected indentation in sequence mapping item (expected ${itemStartIndent}, got ${nextLine.indent})`,
              nextLine.lineNum
            );
          }
          if (isSequenceLine(nextLine.content)) {
            throw new YamlParseError(
              `Unexpected sequence item inside mapping at indent ${nextLine.indent}`,
              nextLine.lineNum
            );
          }
          const subColon = findMappingColon(nextLine.content, nextLine.lineNum);
          if (subColon === -1) {
            throw new YamlParseError(
              `Expected mapping entry "key: value", got "${nextLine.content}"`,
              nextLine.lineNum
            );
          }
          const subKey = parseKey(nextLine.content.slice(0, subColon), nextLine.lineNum);
          if (Object.prototype.hasOwnProperty.call(obj, subKey)) {
            throw new YamlParseError(`Duplicate key "${subKey}"`, nextLine.lineNum);
          }
          const subValRaw = nextLine.content.slice(subColon + 1).trim();
          index++;

          if (subValRaw.length > 0) {
            obj[subKey] = parseScalarOrFlow(subValRaw, nextLine.lineNum);
          } else {
            const childLine = lines[index];
            if (childLine && childLine.indent > itemStartIndent) {
              obj[subKey] = parseBlock(childLine.indent);
            } else if (
              childLine &&
              childLine.indent === itemStartIndent &&
              isSequenceLine(childLine.content)
            ) {
              obj[subKey] = parseSequence(childLine.indent);
            } else {
              obj[subKey] = null;
            }
          }
        }

        result.push(obj);
        continue;
      }

      // Nested inline sequence `- - foo` is not needed; treat rest as scalar/flow
      result.push(parseScalarOrFlow(rest, line.lineNum));
    }

    return result;
  }

  function parseMapping(mapIndent: number): Record<string, unknown> {
    const obj = createSafeRecord();

    while (index < lines.length) {
      const line = lines[index]!;
      if (line.indent < mapIndent) {
        break;
      }
      if (line.indent > mapIndent) {
        throw new YamlParseError(
          `Unexpected indentation (expected ${mapIndent}, got ${line.indent})`,
          line.lineNum
        );
      }
      if (isSequenceLine(line.content)) {
        break;
      }

      const colonIdx = findMappingColon(line.content, line.lineNum);
      if (colonIdx === -1) {
        throw new YamlParseError(
          `Expected mapping entry "key: value", got "${line.content}"`,
          line.lineNum
        );
      }

      const key = parseKey(line.content.slice(0, colonIdx), line.lineNum);
      if (Object.prototype.hasOwnProperty.call(obj, key)) {
        throw new YamlParseError(`Duplicate key "${key}"`, line.lineNum);
      }

      const valRaw = line.content.slice(colonIdx + 1).trim();
      index++;

      if (valRaw.length > 0) {
        obj[key] = parseScalarOrFlow(valRaw, line.lineNum);
        const nextLine = lines[index];
        if (nextLine && nextLine.indent > mapIndent) {
          throw new YamlParseError(
            `Unexpected indented content under scalar key "${key}"`,
            nextLine.lineNum
          );
        }
      } else {
        const nextLine = lines[index];
        if (nextLine && nextLine.indent > mapIndent) {
          obj[key] = parseBlock(nextLine.indent);
        } else if (
          nextLine &&
          nextLine.indent === mapIndent &&
          isSequenceLine(nextLine.content)
        ) {
          obj[key] = parseSequence(nextLine.indent);
        } else {
          obj[key] = null;
        }
      }
    }

    return obj;
  }

  const root = parseBlock(lines[0]!.indent);
  if (index < lines.length) {
    const stray = lines[index]!;
    throw new YamlParseError(
      `Unexpected trailing content "${stray.content}"`,
      stray.lineNum
    );
  }
  return root;
}

/**
 * Strictly parses a JSON document while rejecting duplicate object keys and
 * prototype-polluting keys (`__proto__`, `constructor`, `prototype`).
 */
export function parseJsonStrict(source: string): unknown {
  if (source.includes('\0')) {
    throw new Error('Null byte in JSON input');
  }

  let pos = 0;
  const len = source.length;

  function skipWs(): void {
    while (pos < len) {
      const ch = source[pos]!;
      if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') {
        pos++;
      } else {
        break;
      }
    }
  }

  function parseString(): string {
    if (source[pos] !== '"') {
      throw new Error(`Expected '"' at offset ${pos}`);
    }
    const start = pos;
    pos++;
    while (pos < len) {
      const ch = source[pos]!;
      if (ch === '\\') {
        pos += 2;
        if (pos > len) {
          throw new Error('Unterminated escape sequence in JSON string');
        }
        continue;
      }
      if (ch === '"') {
        pos++;
        return JSON.parse(source.slice(start, pos)) as string;
      }
      if (ch.charCodeAt(0) < 0x20) {
        throw new Error(`Unescaped control character in JSON string at offset ${pos}`);
      }
      pos++;
    }
    throw new Error('Unterminated JSON string');
  }

  function parseValue(): unknown {
    skipWs();
    if (pos >= len) {
      throw new Error('Unexpected end of JSON input');
    }
    const ch = source[pos]!;
    if (ch === '{') {
      return parseObject();
    }
    if (ch === '[') {
      return parseArray();
    }
    if (ch === '"') {
      return parseString();
    }
    if (source.startsWith('true', pos)) {
      pos += 4;
      return true;
    }
    if (source.startsWith('false', pos)) {
      pos += 5;
      return false;
    }
    if (source.startsWith('null', pos)) {
      pos += 4;
      return null;
    }
    if (ch === '-' || (ch >= '0' && ch <= '9')) {
      const match = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(source.slice(pos));
      if (!match) {
        throw new Error(`Invalid JSON number at offset ${pos}`);
      }
      pos += match[0].length;
      const num = Number(match[0]);
      if (!Number.isFinite(num)) {
        throw new Error(`Non-finite JSON number at offset ${pos}`);
      }
      return num;
    }
    throw new Error(`Unexpected token "${ch}" in JSON at offset ${pos}`);
  }

  function parseArray(): unknown[] {
    pos++; // consume '['
    skipWs();
    const arr: unknown[] = [];
    if (pos < len && source[pos] === ']') {
      pos++;
      return arr;
    }
    while (true) {
      arr.push(parseValue());
      skipWs();
      if (pos >= len) {
        throw new Error('Unterminated JSON array');
      }
      if (source[pos] === ']') {
        pos++;
        return arr;
      }
      if (source[pos] !== ',') {
        throw new Error(`Expected ',' or ']' in JSON array at offset ${pos}`);
      }
      pos++;
    }
  }

  function parseObject(): Record<string, unknown> {
    pos++; // consume '{'
    skipWs();
    const obj = createSafeRecord();
    if (pos < len && source[pos] === '}') {
      pos++;
      return obj;
    }
    while (true) {
      skipWs();
      if (pos >= len || source[pos] !== '"') {
        throw new Error(`Expected JSON property name at offset ${pos}`);
      }
      const key = parseString();
      if (FORBIDDEN_KEYS.has(key)) {
        throw new Error(`Forbidden JSON key "${key}"`);
      }
      if (Object.prototype.hasOwnProperty.call(obj, key)) {
        throw new Error(`Duplicate JSON key "${key}"`);
      }
      skipWs();
      if (pos >= len || source[pos] !== ':') {
        throw new Error(`Expected ':' after JSON key "${key}" at offset ${pos}`);
      }
      pos++;
      obj[key] = parseValue();
      skipWs();
      if (pos >= len) {
        throw new Error('Unterminated JSON object');
      }
      if (source[pos] === '}') {
        pos++;
        return obj;
      }
      if (source[pos] !== ',') {
        throw new Error(`Expected ',' or '}' in JSON object at offset ${pos}`);
      }
      pos++;
    }
  }

  const result = parseValue();
  skipWs();
  if (pos !== len) {
    throw new Error(`Unexpected trailing JSON content at offset ${pos}`);
  }
  return result;
}
