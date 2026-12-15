#!/usr/bin/env node
/**
 * Zero-dependency JS/TS lexer + structural indexer & deterministic pretty-printer
 * for Web3 wallet static analysis (Node >= 18).
 *
 * Handles both readable ES/TS source and 250KB–5MB minified single-line esbuild/tsup bundles.
 *
 * CLI usage:
 *   node js_ast_index.mjs <file1> [file2 ...]
 *   node js_ast_index.mjs --stdin               (newline-separated file paths on stdin)
 *   node js_ast_index.mjs --pretty [maxLines]   (pretty-print JS source from stdin)
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REGEX_PREV_KEYWORDS = new Set([
  "return",
  "case",
  "throw",
  "in",
  "of",
  "typeof",
  "void",
  "delete",
  "new",
  "yield",
  "await",
  "else",
  "do",
  "export",
  "default",
]);

const JS_KEYWORDS = new Set([
  "if",
  "else",
  "for",
  "while",
  "do",
  "switch",
  "case",
  "catch",
  "finally",
  "try",
  "return",
  "throw",
  "new",
  "typeof",
  "delete",
  "void",
  "await",
  "async",
  "function",
  "class",
  "import",
  "export",
  "from",
  "const",
  "let",
  "var",
  "true",
  "false",
  "null",
  "undefined",
  "this",
  "super",
  "in",
  "of",
  "as",
  "instanceof",
  "break",
  "continue",
  "debugger",
  "with",
  "yield",
  "static",
  "get",
  "set",
]);

const HELP_METHODS = new Set([
  "addHelpText",
  "description",
  "usage",
  "summary",
  "helpOption",
  "configureHelp",
]);

const KDF_CRYPTO_IMPORTS = new Set([
  "pbkdf2",
  "pbkdf2Sync",
  "scrypt",
  "scryptSync",
  "hkdf",
  "hkdfSync",
  "createCipheriv",
  "createDecipheriv",
  "argon2",
]);

const PATH_JOIN_IMPORTS = new Set(["join", "resolve"]);
const HOMEDIR_IMPORTS = new Set(["homedir"]);

const URL_LITERAL_RE = /^(https?|wss?):\/\/([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?::\d+)?(\/[^\s'"`${}]*)?$/i;
const API_PATH_RE =
  /^\/(?:bapi|api|priapi|v[1-9]\d*|defi|swap|wallets?|chains?|fungibles|tokens?|market|x402|web-dex|wallet-direct|orders?|quote|quotes|tx|rpc|auth|sign|prediction|transactions?|balances?|assets?|portfolio|positions?)(?:\/[^\s'"`]{0,140})?$/;
const CONST_NAME_OF_INTEREST_RE =
  /(?:cap|limit|max|min|default|decimal|slippage|fee|tax|threshold|port|timeout|base|url|host|endpoint|origin|prefix|code|version|dir|path)/i;
const STATE_FILENAME_RE =
  /^[a-zA-Z0-9_.-]*(?:session|wallet|wallets|keyring|keystore|x402-limits|consent|config|credentials|rwa-tokens|policy|limits|vault|keypair|seed|tokens?)\.(?:json|enc|toml|yaml|yml|db|sqlite|key)$/i;

function isIdentStart(c) {
  return (
    (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122) ||
    c === 95 ||
    c === 36 ||
    c === 35 || // #private
    c >= 128
  );
}

function isIdentPart(c) {
  return isIdentStart(c) || (c >= 48 && c <= 57);
}

function isDigit(c) {
  return c >= 48 && c <= 57;
}

function unquoteString(raw) {
  if (raw.length < 2) return raw;
  const inner = raw.slice(1, -1);
  if (!inner.includes("\\")) return inner;
  return inner.replace(/\\(u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)/g, (_, esc) => {
    if (esc === "n") return "\n";
    if (esc === "r") return "\r";
    if (esc === "t") return "\t";
    if (esc === "\\" || esc === "'" || esc === '"' || esc === "`") return esc;
    if (esc.startsWith("u{")) {
      const cp = parseInt(esc.slice(2, -1), 16);
      return Number.isNaN(cp) ? esc : String.fromCodePoint(cp);
    }
    if (esc.startsWith("u")) {
      const cp = parseInt(esc.slice(1), 16);
      return Number.isNaN(cp) ? esc : String.fromCharCode(cp);
    }
    if (esc.startsWith("x")) {
      const cp = parseInt(esc.slice(1), 16);
      return Number.isNaN(cp) ? esc : String.fromCharCode(cp);
    }
    return esc;
  });
}

/**
 * Tokenize JS/TS source accurately, preserving template literal `${...}` nesting
 * and distinguishing regex literals from division operators.
 */
export function tokenizeJs(code) {
  const tokens = [];
  const len = code.length;
  let i = 0;
  let line = 1;
  let braceDepth = 0;
  const tplBraceStack = [];

  // Skip shebang
  if (len >= 2 && code.charCodeAt(0) === 35 && code.charCodeAt(1) === 33) {
    while (i < len && code.charCodeAt(i) !== 10) i++;
  }

  function prevAllowsRegex() {
    if (tokens.length === 0) return true;
    const prev = tokens[tokens.length - 1];
    if (prev.type === "ident") {
      return REGEX_PREV_KEYWORDS.has(prev.value);
    }
    if (prev.type === "number" || prev.type === "string" || prev.type === "regex") {
      return false;
    }
    if (prev.type === "tpl") {
      return false;
    }
    if (prev.type === "tpl_open") {
      return true;
    }
    if (prev.type === "punct") {
      const v = prev.value;
      if (v === ")" || v === "]" || v === "++" || v === "--") return false;
      return true;
    }
    return true;
  }

  function scanTemplateChunk(startIdx, startLine, isHead) {
    let j = startIdx;
    let curLine = startLine;
    let val = "";
    while (j < len) {
      const c = code.charCodeAt(j);
      if (c === 92) {
        // backslash escape
        if (j + 1 < len) {
          const nxt = code.charCodeAt(j + 1);
          if (nxt === 10) curLine++;
          val += code.slice(j, j + 2);
          j += 2;
        } else {
          j++;
        }
        continue;
      }
      if (c === 96) {
        // closing backtick
        const raw = code.slice(startIdx, j);
        tokens.push({
          type: "tpl",
          value: raw,
          start: startIdx,
          end: j + 1,
          line: startLine,
          isHead,
          isTail: true,
        });
        i = j + 1;
        line = curLine;
        return;
      }
      if (c === 36 && j + 1 < len && code.charCodeAt(j + 1) === 123) {
        // ${
        const raw = code.slice(startIdx, j);
        tokens.push({
          type: "tpl",
          value: raw,
          start: startIdx,
          end: j,
          line: startLine,
          isHead,
          isTail: false,
        });
        tokens.push({
          type: "tpl_open",
          value: "${",
          start: j,
          end: j + 2,
          line: curLine,
        });
        tplBraceStack.push(braceDepth);
        braceDepth++;
        i = j + 2;
        line = curLine;
        return;
      }
      if (c === 10) curLine++;
      val += code[j];
      j++;
    }
    // Unterminated template literal at EOF
    tokens.push({
      type: "tpl",
      value: code.slice(startIdx, j),
      start: startIdx,
      end: j,
      line: startLine,
      isHead,
      isTail: true,
    });
    i = j;
    line = curLine;
  }

  while (i < len) {
    const c = code.charCodeAt(i);

    // Whitespace
    if (c === 32 || c === 9 || c === 13 || c === 11 || c === 12 || c === 160) {
      i++;
      continue;
    }
    if (c === 10) {
      line++;
      i++;
      continue;
    }

    // Comments or regex or division
    if (c === 47) {
      const nxt = i + 1 < len ? code.charCodeAt(i + 1) : 0;
      if (nxt === 47) {
        // Line comment
        i += 2;
        while (i < len && code.charCodeAt(i) !== 10) i++;
        continue;
      }
      if (nxt === 42) {
        // Block comment
        i += 2;
        while (i < len) {
          const cc = code.charCodeAt(i);
          if (cc === 10) line++;
          if (cc === 42 && i + 1 < len && code.charCodeAt(i + 1) === 47) {
            i += 2;
            break;
          }
          i++;
        }
        continue;
      }
      // Regex literal check
      if (prevAllowsRegex()) {
        const start = i;
        const startLine = line;
        let j = i + 1;
        let inClass = false;
        let ok = false;
        while (j < len) {
          const rc = code.charCodeAt(j);
          if (rc === 10 || rc === 13) break; // illegal newline in regex -> backtrack
          if (rc === 92) {
            j += 2;
            continue;
          }
          if (rc === 91) {
            inClass = true;
          } else if (rc === 93) {
            inClass = false;
          } else if (rc === 47 && !inClass) {
            j++;
            while (j < len && isIdentStart(code.charCodeAt(j))) j++;
            ok = true;
            break;
          }
          j++;
        }
        if (ok) {
          tokens.push({
            type: "regex",
            value: code.slice(start, j),
            start,
            end: j,
            line: startLine,
          });
          i = j;
          continue;
        }
      }
      // Division operator
      if (nxt === 61) {
        tokens.push({ type: "punct", value: "/=", start: i, end: i + 2, line });
        i += 2;
      } else {
        tokens.push({ type: "punct", value: "/", start: i, end: i + 1, line });
        i++;
      }
      continue;
    }

    // String literals (' or ")
    if (c === 34 || c === 39) {
      const quote = c;
      const start = i;
      const startLine = line;
      i++;
      while (i < len) {
        const sc = code.charCodeAt(i);
        if (sc === 92) {
          if (i + 1 < len && code.charCodeAt(i + 1) === 10) line++;
          i += 2;
          continue;
        }
        if (sc === quote) {
          i++;
          break;
        }
        if (sc === 10) line++;
        i++;
      }
      const raw = code.slice(start, i);
      tokens.push({
        type: "string",
        value: unquoteString(raw),
        raw,
        start,
        end: i,
        line: startLine,
      });
      continue;
    }

    // Template literal (`)
    if (c === 96) {
      scanTemplateChunk(i + 1, line, true);
      continue;
    }

    // Braces (with template interpolation close check)
    if (c === 123) {
      braceDepth++;
      tokens.push({ type: "punct", value: "{", start: i, end: i + 1, line });
      i++;
      continue;
    }
    if (c === 125) {
      braceDepth = Math.max(0, braceDepth - 1);
      if (tplBraceStack.length > 0 && tplBraceStack[tplBraceStack.length - 1] === braceDepth) {
        tplBraceStack.pop();
        tokens.push({ type: "tpl_close", value: "}", start: i, end: i + 1, line });
        i++;
        scanTemplateChunk(i, line, false);
        continue;
      }
      tokens.push({ type: "punct", value: "}", start: i, end: i + 1, line });
      i++;
      continue;
    }

    // Numbers (incl. 0x, 0b, 0o, 1e6, 100000000n)
    if (isDigit(c) || (c === 46 && i + 1 < len && isDigit(code.charCodeAt(i + 1)))) {
      const start = i;
      if (c === 48 && i + 1 < len) {
        const n1 = code.charCodeAt(i + 1);
        if (n1 === 120 || n1 === 88 || n1 === 98 || n1 === 66 || n1 === 111 || n1 === 79) {
          i += 2;
          while (i < len && (isIdentPart(code.charCodeAt(i)) || code.charCodeAt(i) === 95)) i++;
          tokens.push({ type: "number", value: code.slice(start, i), start, end: i, line });
          continue;
        }
      }
      while (i < len && (isDigit(code.charCodeAt(i)) || code.charCodeAt(i) === 95)) i++;
      if (i < len && code.charCodeAt(i) === 46) {
        i++;
        while (i < len && (isDigit(code.charCodeAt(i)) || code.charCodeAt(i) === 95)) i++;
      }
      if (i < len && (code.charCodeAt(i) === 101 || code.charCodeAt(i) === 69)) {
        i++;
        if (i < len && (code.charCodeAt(i) === 43 || code.charCodeAt(i) === 45)) i++;
        while (i < len && (isDigit(code.charCodeAt(i)) || code.charCodeAt(i) === 95)) i++;
      }
      if (i < len && code.charCodeAt(i) === 110) {
        // BigInt suffix 'n'
        i++;
      }
      tokens.push({ type: "number", value: code.slice(start, i), start, end: i, line });
      continue;
    }

    // Identifiers / keywords
    if (isIdentStart(c)) {
      const start = i;
      i++;
      while (i < len && isIdentPart(code.charCodeAt(i))) i++;
      tokens.push({ type: "ident", value: code.slice(start, i), start, end: i, line });
      continue;
    }

    // Multi-char punctuators
    const c2 = i + 1 < len ? code.charCodeAt(i + 1) : 0;
    const c3 = i + 2 < len ? code.charCodeAt(i + 2) : 0;

    // 3-char operators
    if (
      (c === 46 && c2 === 46 && c3 === 46) || // ...
      (c === 61 && c2 === 61 && c3 === 61) || // ===
      (c === 33 && c2 === 61 && c3 === 61) || // !==
      (c === 63 && c2 === 63 && c3 === 61) || // ??=
      (c === 38 && c2 === 38 && c3 === 61) || // &&=
      (c === 124 && c2 === 124 && c3 === 61) || // ||=
      (c === 62 && c2 === 62 && c3 === 62) // >>>
    ) {
      tokens.push({ type: "punct", value: code.slice(i, i + 3), start: i, end: i + 3, line });
      i += 3;
      continue;
    }

    // 2-char operators
    if (
      (c === 61 && c2 === 62) || // =>
      (c === 61 && c2 === 61) || // ==
      (c === 33 && c2 === 61) || // !=
      (c === 60 && c2 === 61) || // <=
      (c === 62 && c2 === 61) || // >=
      (c === 38 && c2 === 38) || // &&
      (c === 124 && c2 === 124) || // ||
      (c === 63 && c2 === 63) || // ??
      (c === 63 && c2 === 46 && !(i + 2 < len && isDigit(code.charCodeAt(i + 2)))) || // ?.
      (c === 43 && c2 === 43) || // ++
      (c === 45 && c2 === 45) || // --
      (c === 42 && c2 === 42) || // **
      (c === 43 && c2 === 61) || // +=
      (c === 45 && c2 === 61) || // -=
      (c === 42 && c2 === 61) || // *=
      (c === 37 && c2 === 61) || // %=
      (c === 60 && c2 === 60) || // <<
      (c === 62 && c2 === 62) // >>
    ) {
      tokens.push({ type: "punct", value: code.slice(i, i + 2), start: i, end: i + 2, line });
      i += 2;
      continue;
    }

    // Single-char punctuator
    tokens.push({ type: "punct", value: code[i], start: i, end: i + 1, line });
    i++;
  }

  return tokens;
}

/**
 * Deterministic JS pretty-printer that breaks minified statements cleanly on `;`, `{`, `}`
 * WITHOUT breaking `${...}` inside template literals, string literals, regex literals, or `for(...)`.
 */
export function prettyPrintJs(code, maxLines = 120) {
  const src = String(code || "").trim();
  if (!src) return "";
  const existingLines = src.split("\n");
  const avgLineLen = src.length / Math.max(1, existingLines.length);
  // Already readable multi-line code -> just normalize & cap lines
  if (existingLines.length > 3 && avgLineLen <= 140) {
    if (existingLines.length <= maxLines) return src;
    return [...existingLines.slice(0, maxLines - 1), `// ... (truncated at ${maxLines} lines)`].join("\n");
  }

  const len = src.length;
  let out = "";
  let i = 0;
  let indent = 0;
  let braceDepth = 0;
  const tplBraceStack = [];
  const delimStack = []; // '(', '{', '['
  let lastNonWs = "";

  function nl() {
    out = out.replace(/[ \t]+$/, "");
    out += "\n" + "  ".repeat(Math.max(0, indent));
  }

  function peekNonWs(from) {
    let k = from;
    while (k < len && (src[k] === " " || src[k] === "\t" || src[k] === "\n" || src[k] === "\r")) k++;
    return k < len ? src[k] : "";
  }

  function scanTemplateInPretty(start) {
    let j = start;
    while (j < len) {
      const ch = src[j];
      if (ch === "\\") {
        out += src.slice(j, Math.min(len, j + 2));
        j += 2;
        continue;
      }
      if (ch === "`") {
        out += "`";
        lastNonWs = "`";
        return j + 1;
      }
      if (ch === "$" && j + 1 < len && src[j + 1] === "{") {
        out += "${";
        tplBraceStack.push(braceDepth);
        braceDepth++;
        lastNonWs = "{";
        return j + 2;
      }
      out += ch;
      j++;
    }
    return j;
  }

  while (i < len) {
    const ch = src[i];
    const nxt = i + 1 < len ? src[i + 1] : "";

    // Line comment
    if (ch === "/" && nxt === "/") {
      const start = i;
      while (i < len && src[i] !== "\n") i++;
      out += src.slice(start, i);
      continue;
    }
    // Block comment
    if (ch === "/" && nxt === "*") {
      const start = i;
      i += 2;
      while (i < len && !(src[i] === "*" && src[i + 1] === "/")) i++;
      i = Math.min(len, i + 2);
      out += src.slice(start, i);
      continue;
    }
    // String literal
    if (ch === '"' || ch === "'") {
      const q = ch;
      out += q;
      i++;
      while (i < len) {
        if (src[i] === "\\") {
          out += src.slice(i, Math.min(len, i + 2));
          i += 2;
          continue;
        }
        out += src[i];
        if (src[i] === q) {
          i++;
          break;
        }
        i++;
      }
      lastNonWs = q;
      continue;
    }
    // Template literal
    if (ch === "`") {
      out += "`";
      i = scanTemplateInPretty(i + 1);
      continue;
    }
    // Regex literal heuristic
    if (ch === "/" && "(=,:[!&|?{};~+-*%^<>".includes(lastNonWs)) {
      let j = i + 1;
      let inClass = false;
      let ok = false;
      while (j < len && src[j] !== "\n" && src[j] !== "\r") {
        if (src[j] === "\\") {
          j += 2;
          continue;
        }
        if (src[j] === "[") inClass = true;
        else if (src[j] === "]") inClass = false;
        else if (src[j] === "/" && !inClass) {
          j++;
          while (j < len && /[a-zA-Z]/.test(src[j])) j++;
          ok = true;
          break;
        }
        j++;
      }
      if (ok) {
        out += src.slice(i, j);
        lastNonWs = "/";
        i = j;
        continue;
      }
    }

    const inTemplateExpr = tplBraceStack.length > 0;

    if (ch === "(" || ch === "[") {
      delimStack.push(ch);
      out += ch;
      lastNonWs = ch;
      i++;
      continue;
    }
    if (ch === ")" || ch === "]") {
      const want = ch === ")" ? "(" : "[";
      if (delimStack.length > 0 && delimStack[delimStack.length - 1] === want) delimStack.pop();
      out += ch;
      lastNonWs = ch;
      i++;
      continue;
    }

    if (ch === "{") {
      braceDepth++;
      if (inTemplateExpr) {
        out += "{";
      } else if (peekNonWs(i + 1) === "}") {
        delimStack.push("{");
        out += "{";
      } else {
        delimStack.push("{");
        out += "{";
        indent++;
        nl();
      }
      lastNonWs = "{";
      i++;
      continue;
    }

    if (ch === "}") {
      braceDepth = Math.max(0, braceDepth - 1);
      if (tplBraceStack.length > 0 && tplBraceStack[tplBraceStack.length - 1] === braceDepth) {
        tplBraceStack.pop();
        out += "}";
        i = scanTemplateInPretty(i + 1);
        continue;
      }
      if (delimStack.length > 0 && delimStack[delimStack.length - 1] === "{") delimStack.pop();
      if (inTemplateExpr) {
        out += "}";
      } else if (lastNonWs === "{") {
        out += "}";
      } else {
        indent = Math.max(0, indent - 1);
        nl();
        out += "}";
        const after = peekNonWs(i + 1);
        if (after && !",;).]}=".includes(after)) {
          const tail = src.slice(i + 1).trimStart();
          if (/^(?:else|catch|finally)\b/.test(tail)) {
            out += " ";
          } else {
            nl();
          }
        }
      }
      lastNonWs = "}";
      i++;
      continue;
    }

    const inParen = delimStack.length > 0 && delimStack[delimStack.length - 1] === "(";
    if (ch === ";" && !inParen && !inTemplateExpr) {
      out += ";";
      const after = peekNonWs(i + 1);
      if (after && after !== "}") {
        nl();
      }
      lastNonWs = ";";
      i++;
      continue;
    }

    if (ch === "\n") {
      if (!inTemplateExpr) {
        nl();
      } else {
        out += "\n";
      }
      i++;
      continue;
    }

    if (ch === " " || ch === "\t" || ch === "\r") {
      if (!out.endsWith("\n") && !out.endsWith(" ")) {
        out += " ";
      }
      i++;
      continue;
    }

    out += ch;
    lastNonWs = ch;
    i++;
  }

  const lines = out
    .split("\n")
    .map((ln) => ln.replace(/[ \t]+$/, ""))
    .filter((ln, idx, arr) => ln.length > 0 || (idx > 0 && arr[idx - 1].length > 0));
  if (lines.length <= maxLines) return lines.join("\n");
  return [...lines.slice(0, maxLines - 1), `// ... (truncated at ${maxLines} lines)`].join("\n");
}

function buildPairMatches(tokens) {
  const match = new Int32Array(tokens.length).fill(-1);
  const stack = [];
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.type === "tpl_open") {
      stack.push({ idx: i, kind: "tpl" });
    } else if (t.type === "tpl_close") {
      for (let k = stack.length - 1; k >= 0; k--) {
        if (stack[k].kind === "tpl") {
          match[stack[k].idx] = i;
          match[i] = stack[k].idx;
          stack.length = k;
          break;
        }
      }
    } else if (t.type === "punct") {
      const v = t.value;
      if (v === "(" || v === "{" || v === "[") {
        stack.push({ idx: i, kind: v });
      } else if (v === ")" || v === "}" || v === "]") {
        const want = v === ")" ? "(" : v === "}" ? "{" : "[";
        for (let k = stack.length - 1; k >= 0; k--) {
          if (stack[k].kind === want) {
            match[stack[k].idx] = i;
            match[i] = stack[k].idx;
            stack.length = k;
            break;
          }
        }
      }
    }
  }
  return match;
}

function parseUrl(str) {
  const m = URL_LITERAL_RE.exec(str);
  if (!m) return null;
  return {
    scheme: m[1].toLowerCase(),
    host: m[2].toLowerCase(),
    path: m[3] || "",
    full: str,
  };
}

function isHelpMethod(name) {
  return HELP_METHODS.has(name);
}

/**
 * Analyze a single JS/TS file and extract structured symbols, classes, commands,
 * network contracts, imports, constants, env usages, local state hints, and call edges.
 */
export function indexJsFile(code, filePath = "") {
  const tokens = tokenizeJs(code);
  const n = tokens.length;
  const match = buildPairMatches(tokens);

  // 1. Identify all help-text / description call argument spans so code-level scans ignore them
  const helpTokenExcluded = new Uint8Array(n);
  const helpRanges = [];
  for (let i = 0; i < n - 2; i++) {
    if (
      tokens[i].type === "punct" &&
      (tokens[i].value === "." || tokens[i].value === "?.") &&
      tokens[i + 1].type === "ident" &&
      isHelpMethod(tokens[i + 1].value) &&
      tokens[i + 2].type === "punct" &&
      tokens[i + 2].value === "(" &&
      match[i + 2] !== -1
    ) {
      const closeParen = match[i + 2];
      helpRanges.push([tokens[i + 2].start, tokens[closeParen].end]);
      for (let k = i + 2; k <= closeParen; k++) {
        helpTokenExcluded[k] = 1;
      }
    }
  }

  // 2. Extract ESM & CJS import aliases
  const imports = {}; // localName -> { imported, source, line }
  for (let i = 0; i < n; i++) {
    const t = tokens[i];
    // ESM: import { a as b, c } from "mod" | import d from "mod" | import * as ns from "mod"
    if (t.type === "ident" && t.value === "import") {
      let j = i + 1;
      const specifiers = [];
      if (j < n && tokens[j].type === "ident" && tokens[j].value === "type") j++;
      if (j < n && tokens[j].type === "ident") {
        specifiers.push({ imported: "default", local: tokens[j].value });
        j++;
        if (j < n && tokens[j].type === "punct" && tokens[j].value === ",") j++;
      }
      if (j < n && tokens[j].type === "punct" && tokens[j].value === "*") {
        if (j + 2 < n && tokens[j + 1].value === "as" && tokens[j + 2].type === "ident") {
          specifiers.push({ imported: "*", local: tokens[j + 2].value });
          j += 3;
        }
      } else if (j < n && tokens[j].type === "punct" && tokens[j].value === "{" && match[j] !== -1) {
        const endBrace = match[j];
        let k = j + 1;
        while (k < endBrace) {
          if (tokens[k].type === "ident" && tokens[k].value === "type") {
            k++;
            continue;
          }
          if (tokens[k].type === "ident") {
            const orig = tokens[k].value;
            let local = orig;
            if (k + 2 < endBrace && tokens[k + 1].value === "as" && tokens[k + 2].type === "ident") {
              local = tokens[k + 2].value;
              k += 3;
            } else {
              k++;
            }
            specifiers.push({ imported: orig, local });
          } else {
            k++;
          }
        }
        j = endBrace + 1;
      }
      if (j + 1 < n && tokens[j].type === "ident" && tokens[j].value === "from" && tokens[j + 1].type === "string") {
        const src = tokens[j + 1].value;
        for (const sp of specifiers) {
          imports[sp.local] = { imported: sp.imported, source: src, line: t.line };
        }
      }
      continue;
    }

    // CJS: const { a: b, c } = require("mod") | const x = require("mod")
    if (t.type === "ident" && (t.value === "const" || t.value === "let" || t.value === "var")) {
      let j = i + 1;
      if (j < n && tokens[j].type === "ident") {
        const local = tokens[j].value;
        if (
          j + 4 < n &&
          tokens[j + 1].value === "=" &&
          tokens[j + 2].type === "ident" &&
          tokens[j + 2].value === "require" &&
          tokens[j + 3].value === "(" &&
          tokens[j + 4].type === "string"
        ) {
          imports[local] = { imported: "*", source: tokens[j + 4].value, line: t.line };
        }
      } else if (j < n && tokens[j].value === "{" && match[j] !== -1) {
        const endBrace = match[j];
        const eq = endBrace + 1;
        if (
          eq + 3 < n &&
          tokens[eq].value === "=" &&
          tokens[eq + 1].type === "ident" &&
          tokens[eq + 1].value === "require" &&
          tokens[eq + 2].value === "(" &&
          tokens[eq + 3].type === "string"
        ) {
          const src = tokens[eq + 3].value;
          let k = j + 1;
          while (k < endBrace) {
            if (tokens[k].type === "ident") {
              const orig = tokens[k].value;
              let local = orig;
              if (k + 2 < endBrace && tokens[k + 1].value === ":" && tokens[k + 2].type === "ident") {
                local = tokens[k + 2].value;
                k += 3;
              } else {
                k++;
              }
              imports[local] = { imported: orig, source: src, line: t.line };
            } else {
              k++;
            }
          }
        }
      }
    }
  }

  const symbols = [];
  const constants = [];
  const stringConstants = new Map(); // varName -> string value
  const classInfo = new Map(); // className -> { name, innerName, extends, baseUrl, baseUrlHardcoded, baseUrlLine, staticFields, fieldTypes, responseChecks, endpoints, line }
  const fileBaseUrls = []; // { url, host, scheme, hardcoded, line, symbol_id, isWs }
  const localStateHints = []; // { path_hint, line, symbol_id }
  const cliCommands = new Set();
  const cliFlags = new Set();

  function sliceCode(startTokIdx, endTokIdx) {
    if (startTokIdx < 0 || endTokIdx >= n || startTokIdx > endTokIdx) return "";
    return code.slice(tokens[startTokIdx].start, tokens[endTokIdx].end);
  }

  function skipTsTypeUntil(idx, stopValues, limit = 60) {
    let k = idx;
    let angle = 0;
    const end = Math.min(n, idx + limit);
    while (k < end) {
      const tk = tokens[k];
      if (tk.type === "punct") {
        if (tk.value === "(" || tk.value === "[" || tk.value === "{") {
          if (stopValues.has(tk.value) && angle === 0) return k;
          if (match[k] !== -1) {
            k = match[k] + 1;
            continue;
          }
        }
        if (tk.value === "<") angle++;
        else if (tk.value === ">") angle = Math.max(0, angle - 1);
        else if (angle === 0 && stopValues.has(tk.value)) return k;
      }
      k++;
    }
    return k;
  }

  // Evaluate simple string or template expression using known constants/class fields
  function evalStringExpr(startIdx, endIdx, curClassInfo = null, depth = 0) {
    if (startIdx > endIdx || startIdx < 0 || endIdx >= n || depth > 4 || endIdx - startIdx > 80) return null;
    // Direct string literal
    if (startIdx === endIdx && tokens[startIdx].type === "string") {
      return tokens[startIdx].value;
    }
    // Single template literal with no interpolation
    if (startIdx === endIdx && tokens[startIdx].type === "tpl" && tokens[startIdx].isTail) {
      return tokens[startIdx].value;
    }
    // Template literal with interpolations: `${t.BASE_PATH}/agent/trade/get-quote`
    if (tokens[startIdx].type === "tpl" && tokens[startIdx].isHead) {
      let out = tokens[startIdx].value;
      let k = startIdx + 1;
      while (k <= endIdx) {
        if (tokens[k].type === "tpl_open" && match[k] !== -1) {
          const close = match[k];
          const inner = evalStringExpr(k + 1, close - 1, curClassInfo, depth + 1);
          out += inner !== null ? inner : "${...}";
          k = close + 1;
        } else if (tokens[k].type === "tpl") {
          out += tokens[k].value;
          if (tokens[k].isTail) return out;
          k++;
        } else {
          break;
        }
      }
      return out;
    }
    // Member access like t.BASE_PATH or Tn.QUOTE_ENDPOINT or this.baseUrl
    if (
      endIdx === startIdx + 2 &&
      tokens[startIdx].type === "ident" &&
      tokens[startIdx + 1].value === "." &&
      tokens[startIdx + 2].type === "ident"
    ) {
      const obj = tokens[startIdx].value;
      const prop = tokens[startIdx + 2].value;
      if (curClassInfo && (obj === "this" || obj === curClassInfo.name || obj === curClassInfo.innerName)) {
        if (curClassInfo.staticFields.has(prop)) return curClassInfo.staticFields.get(prop);
        if (prop === "baseUrl" || prop === "baseURL") return curClassInfo.baseUrl || null;
      }
      if (classInfo.has(obj) && classInfo.get(obj).staticFields.has(prop)) {
        return classInfo.get(obj).staticFields.get(prop);
      }
    }
    // Single identifier lookup
    if (startIdx === endIdx && tokens[startIdx].type === "ident") {
      const v = stringConstants.get(tokens[startIdx].value);
      if (v !== undefined) return v;
    }
    // Fallback pattern: process.env.X || "default" or process.env.X ?? "default"
    // Scan only top-level `||`/`??` and evaluate the rightmost fallback once (linear time, zero blowup).
    let lastFallbackOp = -1;
    for (let k = startIdx; k <= endIdx; ) {
      const tk = tokens[k];
      if (tk.type === "punct" && (tk.value === "(" || tk.value === "{" || tk.value === "[")) {
        if (match[k] !== -1 && match[k] <= endIdx) {
          k = match[k] + 1;
          continue;
        }
      }
      if (tk.type === "tpl_open" && match[k] !== -1 && match[k] <= endIdx) {
        k = match[k] + 1;
        continue;
      }
      if (tk.type === "punct" && (tk.value === "||" || tk.value === "??")) {
        lastFallbackOp = k;
      }
      k++;
    }
    if (lastFallbackOp !== -1 && lastFallbackOp + 1 <= endIdx) {
      return evalStringExpr(lastFallbackOp + 1, endIdx, curClassInfo, depth + 1);
    }
    return null;
  }

  function rangeHasEnv(startIdx, endIdx) {
    for (let k = startIdx; k <= endIdx - 2; k++) {
      if (
        tokens[k].type === "ident" &&
        tokens[k].value === "process" &&
        tokens[k + 1].value === "." &&
        tokens[k + 2].type === "ident" &&
        tokens[k + 2].value === "env"
      ) {
        return true;
      }
    }
    return false;
  }

  function findExprEnd(startIdx, limitIdx) {
    // Find end of a declarator RHS or arrow expression at depth 0 (stops before `,`, `;`, `}`, or ASI newline before statement starter)
    let k = startIdx;
    while (k <= limitIdx) {
      const tk = tokens[k];
      if (tk.type === "punct") {
        if (tk.value === "(" || tk.value === "{" || tk.value === "[") {
          if (match[k] !== -1) {
            k = match[k] + 1;
            continue;
          }
        }
        if (tk.value === "," || tk.value === ";" || tk.value === "}" || tk.value === ")" || tk.value === "]") {
          return k - 1;
        }
      } else if (tk.type === "tpl_open" && match[k] !== -1) {
        k = match[k] + 1;
        continue;
      }
      // ASI check across newline for top-level keywords
      if (
        k > startIdx &&
        tk.line > tokens[k - 1].line &&
        tk.type === "ident" &&
        (tk.value === "function" ||
          tk.value === "const" ||
          tk.value === "let" ||
          tk.value === "var" ||
          tk.value === "class" ||
          tk.value === "export" ||
          tk.value === "import" ||
          tk.value === "async")
      ) {
        const prev = tokens[k - 1];
        if (
          prev.type !== "punct" ||
          prev.value === ")" ||
          prev.value === "}" ||
          prev.value === "]"
        ) {
          return k - 1;
        }
      }
      k++;
    }
    return limitIdx;
  }

  function addSymbol(sym) {
    symbols.push(sym);
  }

  function extractObjectKeys(openBraceIdx) {
    const close = match[openBraceIdx];
    if (close === -1) return [];
    const keys = [];
    let k = openBraceIdx + 1;
    while (k < close) {
      if (tokens[k].type === "punct" && tokens[k].value === "...") {
        k += 2;
        continue;
      }
      if (tokens[k].type === "ident" || tokens[k].type === "string") {
        const keyName = tokens[k].value;
        const nxt = k + 1 < close ? tokens[k + 1] : null;
        if (nxt && nxt.type === "punct" && (nxt.value === ":" || nxt.value === "," || nxt.value === "}")) {
          keys.push(keyName);
          if (nxt.value === ":") {
            // Skip value expression until top-level `,` inside this object
            let v = k + 2;
            while (v < close) {
              if (tokens[v].type === "punct" && (tokens[v].value === "(" || tokens[v].value === "{" || tokens[v].value === "[")) {
                if (match[v] !== -1) {
                  v = match[v] + 1;
                  continue;
                }
              }
              if (tokens[v].type === "tpl_open" && match[v] !== -1) {
                v = match[v] + 1;
                continue;
              }
              if (tokens[v].type === "punct" && tokens[v].value === ",") {
                v++;
                break;
              }
              v++;
            }
            k = v;
            continue;
          }
        }
      }
      if (tokens[k].type === "punct" && (tokens[k].value === "(" || tokens[k].value === "{" || tokens[k].value === "[")) {
        if (match[k] !== -1) {
          k = match[k] + 1;
          continue;
        }
      }
      k++;
    }
    return keys;
  }

  function parseClass(className, innerName, superName, openBraceIdx, closeBraceIdx, declStartIdx) {
    const info = {
      name: className,
      innerName: innerName || "",
      extends: superName || "",
      baseUrl: "",
      baseUrlHardcoded: false,
      baseUrlLine: 0,
      staticFields: new Map(),
      fieldTypes: new Map(),
      responseChecks: [],
      endpoints: [],
      line: tokens[declStartIdx].line,
    };
    classInfo.set(className, info);

    let k = openBraceIdx + 1;
    while (k < closeBraceIdx) {
      const prevK = k;
      if (tokens[k].type === "punct" && tokens[k].value === ";") {
        k++;
        continue;
      }
      const memberStart = k;
      let isStatic = false;
      let isAsync = false;
      // Consume modifiers
      while (k < closeBraceIdx && tokens[k].type === "ident") {
        const v = tokens[k].value;
        if (
          v === "public" ||
          v === "private" ||
          v === "protected" ||
          v === "readonly" ||
          v === "override" ||
          v === "declare" ||
          v === "abstract"
        ) {
          k++;
          continue;
        }
        if (v === "static" && k + 1 < closeBraceIdx && tokens[k + 1].value !== "(" && tokens[k + 1].value !== "=") {
          isStatic = true;
          k++;
          continue;
        }
        if (v === "async" && k + 1 < closeBraceIdx && tokens[k + 1].value !== "(" && tokens[k + 1].value !== "=") {
          isAsync = true;
          k++;
          continue;
        }
        if ((v === "get" || v === "set") && k + 1 < closeBraceIdx && tokens[k + 1].value !== "(" && tokens[k + 1].value !== "=") {
          k++;
          continue;
        }
        break;
      }
      if (k < closeBraceIdx && tokens[k].type === "punct" && tokens[k].value === "*") {
        k++;
      }
      if (k >= closeBraceIdx) break;

      let memberName = "";
      if (tokens[k].type === "ident" || tokens[k].type === "string") {
        memberName = tokens[k].value;
        k++;
      } else if (tokens[k].type === "punct" && tokens[k].value === "[" && match[k] !== -1) {
        memberName = sliceCode(k, match[k]);
        k = match[k] + 1;
      } else {
        k++;
        continue;
      }

      // Skip optional TS ? / ! / <T>
      if (k < closeBraceIdx && tokens[k].type === "punct" && (tokens[k].value === "?" || tokens[k].value === "!")) {
        k++;
      }
      if (k < closeBraceIdx && tokens[k].type === "punct" && tokens[k].value === "<") {
        k = skipTsTypeUntil(k, new Set(["(", "=", ";", "{"])) ;
      }

      // Case A: Method definition `name(...) [: Ret] { ... }`
      if (k < closeBraceIdx && tokens[k].type === "punct" && tokens[k].value === "(" && match[k] !== -1) {
        const openParen = k;
        const closeParen = match[k];
        let bodyStart = closeParen + 1;
        if (bodyStart < closeBraceIdx && tokens[bodyStart].type === "punct" && tokens[bodyStart].value === ":") {
          bodyStart = skipTsTypeUntil(bodyStart + 1, new Set(["{", ";"]));
        }
        if (bodyStart < closeBraceIdx && tokens[bodyStart].type === "punct" && tokens[bodyStart].value === "{" && match[bodyStart] !== -1) {
          const bodyEnd = match[bodyStart];
          const paramsStr = sliceCode(openParen + 1, closeParen - 1).trim();
          const fullName = `${className}.${memberName}`;
          addSymbol({
            name: fullName,
            kind: "method",
            class_name: className,
            method_name: memberName,
            extends: superName || "",
            is_static: isStatic,
            is_async: isAsync,
            params: paramsStr.slice(0, 300),
            start_line: tokens[memberStart].line,
            end_line: tokens[bodyEnd].line,
            start_offset: tokens[memberStart].start,
            end_offset: tokens[bodyEnd].end,
            tok_start: memberStart,
            tok_body_start: bodyStart,
            tok_end: bodyEnd,
          });

          // Inspect constructor for `this.baseUrl = ...` and `this.prop = new Cls`
          if (memberName === "constructor") {
            for (let tIdx = bodyStart + 1; tIdx < bodyEnd - 3; tIdx++) {
              if (
                tokens[tIdx].type === "ident" &&
                tokens[tIdx].value === "this" &&
                tokens[tIdx + 1].value === "." &&
                tokens[tIdx + 2].type === "ident" &&
                tokens[tIdx + 3].value === "="
              ) {
                const field = tokens[tIdx + 2].value;
                const rhsStart = tIdx + 4;
                const rhsEnd = findExprEnd(rhsStart, bodyEnd - 1);
                if (rhsStart <= rhsEnd) {
                  // `this.tradeApi = new Tn`
                  if (
                    tokens[rhsStart].type === "ident" &&
                    tokens[rhsStart].value === "new" &&
                    rhsStart + 1 <= rhsEnd &&
                    tokens[rhsStart + 1].type === "ident"
                  ) {
                    info.fieldTypes.set(field, tokens[rhsStart + 1].value);
                  }
                  // `this.baseUrl = "https://..."`
                  const strVal = evalStringExpr(rhsStart, rhsEnd, info);
                  if (strVal) {
                    const parsed = parseUrl(strVal);
                    if (parsed && (parsed.scheme === "http" || parsed.scheme === "https")) {
                      const hasEnv = rangeHasEnv(rhsStart, rhsEnd);
                      info.baseUrl = strVal;
                      info.baseUrlHardcoded = !hasEnv;
                      info.baseUrlLine = tokens[tIdx].line;
                      fileBaseUrls.push({
                        url: strVal,
                        host: parsed.host,
                        scheme: parsed.scheme,
                        hardcoded: !hasEnv,
                        line: tokens[tIdx].line,
                        symbol_id: fullName,
                        isWs: false,
                      });
                    }
                  }
                }
              }
            }
          }

          k = bodyEnd + 1;
          continue;
        }
        k = closeParen + 1;
        continue;
      }

      // Skip TS field type annotation `: Type`
      if (k < closeBraceIdx && tokens[k].type === "punct" && tokens[k].value === ":") {
        k = skipTsTypeUntil(k + 1, new Set(["=", ";"]));
      }

      // Case B: Field initializer `static QUOTE_ENDPOINT = "..."` or `fn = (...) => { ... }`
      if (k < closeBraceIdx && tokens[k].type === "punct" && tokens[k].value === "=") {
        const rhsStart = k + 1;
        const rhsEnd = findExprEnd(rhsStart, closeBraceIdx - 1);
        // Check if field is an arrow or function expression
        const fnMeta = tryExtractCallableAt(rhsStart, rhsEnd);
        if (fnMeta) {
          addSymbol({
            name: `${className}.${memberName}`,
            kind: "method",
            class_name: className,
            method_name: memberName,
            extends: superName || "",
            is_static: isStatic,
            is_async: fnMeta.isAsync,
            params: fnMeta.params.slice(0, 300),
            start_line: tokens[memberStart].line,
            end_line: tokens[fnMeta.endTok].line,
            start_offset: tokens[memberStart].start,
            end_offset: tokens[fnMeta.endTok].end,
            tok_start: memberStart,
            tok_body_start: fnMeta.bodyStartTok,
            tok_end: fnMeta.endTok,
          });
        } else if (rhsStart <= rhsEnd) {
          const val = evalStringExpr(rhsStart, rhsEnd, info);
          if (val !== null) {
            info.staticFields.set(memberName, val);
            const parsed = parseUrl(val);
            if (parsed && (parsed.scheme === "http" || parsed.scheme === "https")) {
              const hasEnv = rangeHasEnv(rhsStart, rhsEnd);
              if (!info.baseUrl) {
                info.baseUrl = val;
                info.baseUrlHardcoded = !hasEnv;
                info.baseUrlLine = tokens[memberStart].line;
              }
              fileBaseUrls.push({
                url: val,
                host: parsed.host,
                scheme: parsed.scheme,
                hardcoded: !hasEnv,
                line: tokens[memberStart].line,
                symbol_id: `${className}.${memberName}`,
                isWs: false,
              });
            } else if (API_PATH_RE.test(val)) {
              info.endpoints.push({
                path: val,
                field: memberName,
                line: tokens[memberStart].line,
              });
            }
          }
          // Track `this.x = new Cls` field initializers
          if (
            tokens[rhsStart].type === "ident" &&
            tokens[rhsStart].value === "new" &&
            rhsStart + 1 <= rhsEnd &&
            tokens[rhsStart + 1].type === "ident"
          ) {
            info.fieldTypes.set(memberName, tokens[rhsStart + 1].value);
          }
        }
        k = Math.max(rhsEnd + 1, k + 1);
        if (k < closeBraceIdx && tokens[k].value === ";") k++;
        continue;
      }

      // Bare field declaration `baseUrl;`
      if (k < closeBraceIdx && tokens[k].value === ";") k++;
      if (k <= prevK) k = prevK + 1;
    }
  }

  // Detect callable (arrow / function expression / wrapped factory) starting at rhsStart..rhsEnd
  function tryExtractCallableAt(rhsStart, rhsEnd) {
    if (rhsStart > rhsEnd || rhsStart >= n) return null;
    let p = rhsStart;
    let isAsync = false;
    if (tokens[p].type === "ident" && tokens[p].value === "async") {
      isAsync = true;
      p++;
    }
    if (p > rhsEnd) return null;

    // 1. function [name](params) { ... }
    if (tokens[p].type === "ident" && tokens[p].value === "function") {
      p++;
      if (p <= rhsEnd && tokens[p].value === "*") p++;
      if (p <= rhsEnd && tokens[p].type === "ident") p++;
      if (p <= rhsEnd && tokens[p].value === "(" && match[p] !== -1) {
        const closeParen = match[p];
        let b = closeParen + 1;
        if (b <= rhsEnd && tokens[b].value === ":") b = skipTsTypeUntil(b + 1, new Set(["{"]));
        if (b <= rhsEnd && tokens[b].value === "{" && match[b] !== -1) {
          return {
            kind: "function",
            isAsync,
            params: sliceCode(p + 1, closeParen - 1).trim(),
            bodyStartTok: b,
            endTok: match[b],
          };
        }
      }
      return null;
    }

    // 2. [async] [<T>] (params) [: Ret] => { ... } | expr
    if (tokens[p].value === "<") {
      p = skipTsTypeUntil(p, new Set(["("]));
    }
    if (p <= rhsEnd && tokens[p].value === "(" && match[p] !== -1) {
      const closeParen = match[p];
      let arrowIdx = closeParen + 1;
      if (arrowIdx <= rhsEnd && tokens[arrowIdx].value === ":") {
        arrowIdx = skipTsTypeUntil(arrowIdx + 1, new Set(["=>"]));
      }
      if (arrowIdx <= rhsEnd && tokens[arrowIdx].type === "punct" && tokens[arrowIdx].value === "=>") {
        const bodyIdx = arrowIdx + 1;
        if (bodyIdx <= rhsEnd && tokens[bodyIdx].value === "{" && match[bodyIdx] !== -1) {
          return {
            kind: "arrow",
            isAsync,
            params: sliceCode(p + 1, closeParen - 1).trim(),
            bodyStartTok: bodyIdx,
            endTok: match[bodyIdx],
          };
        }
        return {
          kind: "arrow",
          isAsync,
          params: sliceCode(p + 1, closeParen - 1).trim(),
          bodyStartTok: bodyIdx,
          endTok: rhsEnd,
        };
      }
    }

    // 3. Single-param arrow: [async] e => ...
    if (
      p + 1 <= rhsEnd &&
      tokens[p].type === "ident" &&
      tokens[p + 1].type === "punct" &&
      tokens[p + 1].value === "=>"
    ) {
      const bodyIdx = p + 2;
      if (bodyIdx <= rhsEnd && tokens[bodyIdx].value === "{" && match[bodyIdx] !== -1) {
        return {
          kind: "arrow",
          isAsync,
          params: tokens[p].value,
          bodyStartTok: bodyIdx,
          endTok: match[bodyIdx],
        };
      }
      return {
        kind: "arrow",
        isAsync,
        params: tokens[p].value,
        bodyStartTok: bodyIdx,
        endTok: rhsEnd,
      };
    }

    // 4. Wrapped tool factory: `wrapper(meta, async ({...}) => { ... })`
    // Match `ident(.ident)*( ... )` where one of the top-level arguments is a callable
    if (!isAsync && tokens[p].type === "ident") {
      let c = p + 1;
      while (c + 1 <= rhsEnd && tokens[c].value === "." && tokens[c + 1].type === "ident") {
        c += 2;
      }
      if (c <= rhsEnd && tokens[c].value === "(" && match[c] !== -1 && match[c] <= rhsEnd) {
        const closeCall = match[c];
        // Split top-level args inside ( ... )
        const argSpans = [];
        let aStart = c + 1;
        let aCur = c + 1;
        while (aCur < closeCall) {
          const tk = tokens[aCur];
          if (tk.type === "punct" && (tk.value === "(" || tk.value === "{" || tk.value === "[")) {
            if (match[aCur] !== -1) {
              aCur = match[aCur] + 1;
              continue;
            }
          }
          if (tk.type === "tpl_open" && match[aCur] !== -1) {
            aCur = match[aCur] + 1;
            continue;
          }
          if (tk.type === "punct" && tk.value === ",") {
            if (aStart <= aCur - 1) argSpans.push([aStart, aCur - 1]);
            aStart = aCur + 1;
          }
          aCur++;
        }
        if (aStart <= closeCall - 1) argSpans.push([aStart, closeCall - 1]);

        // Search from last argument backwards for a callable callback
        for (let ai = argSpans.length - 1; ai >= 0; ai--) {
          const [as, ae] = argSpans[ai];
          const inner = tryExtractCallableAt(as, ae);
          if (inner && inner.kind !== "factory") {
            return {
              kind: "factory",
              isAsync: inner.isAsync,
              params: inner.params,
              bodyStartTok: inner.bodyStartTok,
              endTok: closeCall,
            };
          }
        }
      }
    }

    return null;
  }

  // 3. Structural top-level scan (also descends into top-level IIFE / UMD wrapper if present)
  function scanScope(startIdx, endIdx, scopeDepth) {
    let i = startIdx;
    while (i <= endIdx) {
      const t = tokens[i];

      // Skip `export` / `default`
      if (t.type === "ident" && (t.value === "export" || t.value === "default")) {
        i++;
        continue;
      }

      // Check top-level IIFE wrapper: `(function(){...})()` or `(() => {...})()`
      if (
        scopeDepth < 2 &&
        t.type === "punct" &&
        t.value === "(" &&
        match[i] !== -1 &&
        match[i] <= endIdx
      ) {
        const closeP = match[i];
        const inner = tryExtractCallableAt(i + 1, closeP - 1);
        if (
          inner &&
          inner.bodyStartTok < closeP &&
          tokens[inner.bodyStartTok].value === "{" &&
          match[inner.bodyStartTok] !== -1 &&
          match[inner.bodyStartTok] - inner.bodyStartTok > 30
        ) {
          scanScope(inner.bodyStartTok + 1, match[inner.bodyStartTok] - 1, scopeDepth + 1);
          i = closeP + 1;
          continue;
        }
      }

      // Function declaration: [async] function [*] Name(...) [: Ret] { ... }
      if (
        t.type === "ident" &&
        (t.value === "function" ||
          (t.value === "async" && i + 1 <= endIdx && tokens[i + 1].type === "ident" && tokens[i + 1].value === "function"))
      ) {
        const declStart = i;
        let isAsync = false;
        if (tokens[i].value === "async") {
          isAsync = true;
          i++;
        }
        i++; // skip 'function'
        if (i <= endIdx && tokens[i].value === "*") i++;
        if (i <= endIdx && tokens[i].type === "ident") {
          const fnName = tokens[i].value;
          i++;
          if (i <= endIdx && tokens[i].value === "<") i = skipTsTypeUntil(i, new Set(["("]));
          if (i <= endIdx && tokens[i].value === "(" && match[i] !== -1) {
            const openP = i;
            const closeP = match[i];
            let b = closeP + 1;
            if (b <= endIdx && tokens[b].value === ":") b = skipTsTypeUntil(b + 1, new Set(["{", ";"]));
            if (b <= endIdx && tokens[b].value === "{" && match[b] !== -1) {
              const closeB = match[b];
              addSymbol({
                name: fnName,
                kind: "function",
                class_name: "",
                method_name: "",
                extends: "",
                is_static: false,
                is_async: isAsync,
                params: sliceCode(openP + 1, closeP - 1).trim().slice(0, 300),
                start_line: tokens[declStart].line,
                end_line: tokens[closeB].line,
                start_offset: tokens[declStart].start,
                end_offset: tokens[closeB].end,
                tok_start: declStart,
                tok_body_start: b,
                tok_end: closeB,
              });
              i = closeB + 1;
              continue;
            }
          }
        }
        continue;
      }

      // Class declaration: class Name [extends Base] { ... }
      if (t.type === "ident" && t.value === "class") {
        const declStart = i;
        i++;
        if (i <= endIdx && tokens[i].type === "ident") {
          const className = tokens[i].value;
          i++;
          let superName = "";
          if (i <= endIdx && tokens[i].value === "<") i = skipTsTypeUntil(i, new Set(["extends", "implements", "{"]));
          if (i <= endIdx && tokens[i].type === "ident" && tokens[i].value === "extends") {
            i++;
            if (i <= endIdx && tokens[i].type === "ident") {
              superName = tokens[i].value;
              i++;
            }
          }
          i = skipTsTypeUntil(i, new Set(["{"]));
          if (i <= endIdx && tokens[i].value === "{" && match[i] !== -1) {
            const closeB = match[i];
            parseClass(className, "", superName, i, closeB, declStart);
            i = closeB + 1;
            continue;
          }
        }
        continue;
      }

      // Variable declaration list: const/let/var a = ..., b = ..., c = ...
      if (t.type === "ident" && (t.value === "const" || t.value === "let" || t.value === "var")) {
        i++;
        while (i <= endIdx) {
          // Destructuring declarator: skip
          if (tokens[i].value === "{" || tokens[i].value === "[") {
            if (match[i] !== -1) i = match[i] + 1;
            else break;
            if (i <= endIdx && tokens[i].value === ":") i = skipTsTypeUntil(i + 1, new Set(["=", ",", ";"]));
            if (i <= endIdx && tokens[i].value === "=") {
              const rEnd = findExprEnd(i + 1, endIdx);
              i = rEnd + 1;
            }
          } else if (tokens[i].type === "ident") {
            const declStart = i;
            const varName = tokens[i].value;
            i++;
            if (i <= endIdx && tokens[i].value === ":") {
              i = skipTsTypeUntil(i + 1, new Set(["=", ",", ";"]));
            }
            if (i <= endIdx && tokens[i].value === "=") {
              const rhsStart = i + 1;
              const rhsEnd = findExprEnd(rhsStart, endIdx);

              // A. Class expression: `var ee = class [t] [extends E] { ... }`
              if (rhsStart <= rhsEnd && tokens[rhsStart].type === "ident" && tokens[rhsStart].value === "class") {
                let c = rhsStart + 1;
                let innerName = "";
                let superName = "";
                if (c <= rhsEnd && tokens[c].type === "ident" && tokens[c].value !== "extends") {
                  innerName = tokens[c].value;
                  c++;
                }
                if (c <= rhsEnd && tokens[c].type === "ident" && tokens[c].value === "extends") {
                  c++;
                  if (c <= rhsEnd && tokens[c].type === "ident") {
                    superName = tokens[c].value;
                    c++;
                  }
                }
                c = skipTsTypeUntil(c, new Set(["{"]));
                if (c <= rhsEnd && tokens[c].value === "{" && match[c] !== -1) {
                  parseClass(varName, innerName, superName, c, match[c], declStart);
                  i = Math.max(match[c] + 1, rhsEnd + 1);
                } else {
                  i = rhsEnd + 1;
                }
              } else {
                // B. Callable (arrow, function expr, or wrapped factory)
                const fnMeta = tryExtractCallableAt(rhsStart, rhsEnd);
                if (fnMeta && !JS_KEYWORDS.has(varName)) {
                  addSymbol({
                    name: varName,
                    kind: fnMeta.kind,
                    class_name: "",
                    method_name: "",
                    extends: "",
                    is_static: false,
                    is_async: fnMeta.isAsync,
                    params: fnMeta.params.slice(0, 300),
                    start_line: tokens[declStart].line,
                    end_line: tokens[fnMeta.endTok].line,
                    start_offset: tokens[declStart].start,
                    end_offset: tokens[fnMeta.endTok].end,
                    tok_start: declStart,
                    tok_body_start: fnMeta.bodyStartTok,
                    tok_end: fnMeta.endTok,
                  });
                } else if (rhsStart <= rhsEnd) {
                  // C. Top-level constants of interest
                  if (rhsStart === rhsEnd && tokens[rhsStart].type === "number") {
                    const numVal = tokens[rhsStart].value;
                    if (numVal.endsWith("n") || CONST_NAME_OF_INTEREST_RE.test(varName)) {
                      constants.push({
                        name: varName,
                        value: numVal,
                        kind: numVal.endsWith("n") ? "bigint" : "number",
                        line: tokens[declStart].line,
                      });
                    }
                  } else {
                    const strVal = evalStringExpr(rhsStart, rhsEnd, null);
                    if (strVal !== null) {
                      stringConstants.set(varName, strVal);
                      const parsed = parseUrl(strVal);
                      if (parsed) {
                        const hasEnv = rangeHasEnv(rhsStart, rhsEnd);
                        const isWs = parsed.scheme === "ws" || parsed.scheme === "wss";
                        constants.push({
                          name: varName,
                          value: strVal,
                          kind: "url",
                          hardcoded: !hasEnv,
                          line: tokens[declStart].line,
                        });
                        fileBaseUrls.push({
                          url: strVal,
                          host: parsed.host,
                          scheme: parsed.scheme,
                          hardcoded: !hasEnv,
                          line: tokens[declStart].line,
                          symbol_id: varName,
                          isWs,
                        });
                      } else if (API_PATH_RE.test(strVal) || CONST_NAME_OF_INTEREST_RE.test(varName)) {
                        constants.push({
                          name: varName,
                          value: strVal.slice(0, 160),
                          kind: "string",
                          line: tokens[declStart].line,
                        });
                      }
                    }
                  }
                }
                i = rhsEnd + 1;
              }
            }
          } else {
            break;
          }

          if (i <= endIdx && tokens[i].value === ",") {
            i++;
            continue;
          }
          if (i <= endIdx && tokens[i].value === ";") {
            i++;
          }
          break;
        }
        continue;
      }

      // Skip brace blocks at top level so we don't duplicate nested inner functions as top-level
      if (t.type === "punct" && t.value === "{" && match[i] !== -1) {
        i = match[i] + 1;
        continue;
      }

      i++;
    }
  }

  scanScope(0, n - 1, 0);

  // Build token -> enclosing symbol map for fast lookup
  const symByName = new Map();
  for (const s of symbols) {
    if (!symByName.has(s.name)) symByName.set(s.name, s);
  }

  // Resolve class inheritance for baseUrl & fieldTypes
  function resolveClassBaseUrl(clsName, depth = 0) {
    if (!clsName || depth > 5) return null;
    const ci = classInfo.get(clsName);
    if (!ci) return null;
    if (ci.baseUrl) return { url: ci.baseUrl, hardcoded: ci.baseUrlHardcoded, line: ci.baseUrlLine, owner: clsName };
    if (ci.extends) return resolveClassBaseUrl(ci.extends, depth + 1);
    return null;
  }

  // Pick file primary HTTP baseUrl (first non-WS http/https baseUrl)
  const primaryFileHttpUrl = fileBaseUrls.find((u) => !u.isWs) || null;

  // 4. Analyze each symbol for:
  //    - Commander commands & delegation edges
  //    - Call edges (with local `new Cls` & `this.field` type tracking)
  //    - Request/endpoint bindings (method, body keys, response checks)
  //    - Env var usage context (KDF/cipher vs WebSocket-only)
  //    - Local state paths via import-aliased join(homedir(), ...)
  const cmdVarDelegations = []; // { parentSym, childName, prefix }
  const directCmdsBySym = new Map(); // sym -> string[]
  const envUsages = []; // { name, line, symbol_id, in_kdf, is_ws_only }
  const methodCallArgKeys = new Map(); // "ClassName.method" or "fnName" -> Set<string>
  const endpointRecords = []; // { host, scheme, path, method, symbol_id, body_keys, response_checks, line }

  function resolveImportName(ident) {
    const imp = imports[ident];
    return imp ? imp.imported : ident;
  }

  function isJoinCall(tokIdx) {
    // `join(...)` or `path.join(...)` or `xr(...)` where xr imported as join
    if (tokens[tokIdx].type !== "ident") return false;
    const imp = resolveImportName(tokens[tokIdx].value);
    if (PATH_JOIN_IMPORTS.has(imp)) return true;
    if (
      tokIdx >= 2 &&
      tokens[tokIdx - 1].value === "." &&
      PATH_JOIN_IMPORTS.has(tokens[tokIdx].value)
    ) {
      return true;
    }
    return false;
  }

  function isHomedirExpr(startIdx, endIdx) {
    for (let k = startIdx; k <= endIdx; k++) {
      if (tokens[k].type === "ident") {
        const imp = resolveImportName(tokens[k].value);
        if (HOMEDIR_IMPORTS.has(imp) || tokens[k].value === "homedir") {
          return true;
        }
      }
    }
    return false;
  }

  function scanRangeForLocalState(startIdx, endIdx, symId) {
    const dirVars = new Map(); // localVar -> basePath (e.g. sessionDir -> ".baw")
    for (let k = startIdx; k <= endIdx; k++) {
      if (helpTokenExcluded[k]) continue;
      if (tokens[k].type === "ident" && isJoinCall(k) && k + 1 <= endIdx && tokens[k + 1].value === "(" && match[k + 1] !== -1) {
        const openP = k + 1;
        const closeP = match[openP];
        // Split top-level args
        const args = [];
        let aStart = openP + 1;
        let cur = openP + 1;
        while (cur < closeP) {
          if (tokens[cur].type === "punct" && (tokens[cur].value === "(" || tokens[cur].value === "{" || tokens[cur].value === "[")) {
            if (match[cur] !== -1) {
              cur = match[cur] + 1;
              continue;
            }
          }
          if (tokens[cur].value === ",") {
            args.push([aStart, cur - 1]);
            aStart = cur + 1;
          }
          cur++;
        }
        if (aStart <= closeP - 1) args.push([aStart, closeP - 1]);
        if (args.length < 2) continue;

        const firstArgStrParts = [];
        let anchored = false;
        if (isHomedirExpr(args[0][0], args[0][1])) {
          anchored = true;
        } else {
          // Check if first arg references a previously tracked dir variable or `this.<x>Dir`
          const a0 = sliceCode(args[0][0], args[0][1]).trim();
          if (dirVars.has(a0)) {
            anchored = true;
            firstArgStrParts.push(dirVars.get(a0));
          } else if (/(?:dir|home|root|store|config|session|wallet|cache|data)/i.test(a0)) {
            anchored = true;
          }
        }
        if (!anchored) continue;

        const segs = [...firstArgStrParts];
        for (let ai = 1; ai < args.length; ai++) {
          const sv = evalStringExpr(args[ai][0], args[ai][1], null);
          if (sv && sv.length <= 80 && !sv.includes("://")) {
            segs.push(sv.replace(/^\/+/, ""));
          }
        }
        if (segs.length > 0) {
          const hint = segs.join("/");
          localStateHints.push({
            path_hint: hint,
            line: tokens[k].line,
            symbol_id: symId,
          });
          // Track LHS assignment `this.sessionDir = ...` or `to = eo(Ca(), ".baw")`
          if (k >= 2 && tokens[k - 1].value === "=") {
            if (k >= 4 && tokens[k - 3].value === "." && tokens[k - 4].value === "this") {
              dirVars.set(`this.${tokens[k - 2].value}`, hint);
            } else if (tokens[k - 2].type === "ident") {
              dirVars.set(tokens[k - 2].value, hint);
            }
          } else if (k >= 4 && tokens[k - 1].value === "||") {
            // `this.sessionDir = process.env.BINANCE_BAW_DIR || xr(Vs(), ".baw")`
            for (let b = k - 2; b >= Math.max(startIdx, k - 10); b--) {
              if (tokens[b].value === "=") {
                if (b >= 3 && tokens[b - 2].value === "." && tokens[b - 3].value === "this") {
                  dirVars.set(`this.${tokens[b - 1].value}`, hint);
                } else if (b >= 1 && tokens[b - 1].type === "ident") {
                  dirVars.set(tokens[b - 1].value, hint);
                }
                break;
              }
            }
          }
        }
      }
    }
  }

  // Scan top-level for local state hints (e.g. `to=eo(Ca(),".baw"),Zr=eo(to,"rwa-tokens.json")`)
  scanRangeForLocalState(0, n - 1, "<module>");

  for (const sym of symbols) {
    const start = sym.tok_body_start;
    const end = sym.tok_end;
    const curCls = sym.class_name ? classInfo.get(sym.class_name) : null;
    const localVarTypes = new Map(); // varName -> ClassName
    const cmdVars = new Map(); // varName -> cmdPrefix
    const callees = new Set();
    const symEnvRefs = [];
    let callsKdf = false;
    let hasWsScheme = false;
    let hasHttpFetch = false;
    const responseChecks = [];

    // Parse first param name (for Commander registration functions like `function Do(t){ t.command("quote")... }`)
    const firstParam = (sym.params.split(",")[0] || "").split(":")[0].split("=")[0].trim();

    scanRangeForLocalState(start, end, sym.name);

    for (let k = start; k <= end; k++) {
      if (helpTokenExcluded[k]) continue;
      const tk = tokens[k];

      // Check template/string for ws:// or wss://
      if ((tk.type === "string" || tk.type === "tpl") && /wss?:\/\//i.test(tk.value)) {
        hasWsScheme = true;
      }

      // Track local `let h = new ee` or `h = new ee()`
      if (
        tk.type === "ident" &&
        tk.value === "new" &&
        k + 1 <= end &&
        tokens[k + 1].type === "ident"
      ) {
        const clsName = tokens[k + 1].value;
        callees.add(clsName);
        if (clsName === "WebSocket") hasWsScheme = true;
        if (k >= 2 && tokens[k - 1].value === "=" && tokens[k - 2].type === "ident") {
          localVarTypes.set(tokens[k - 2].value, clsName);
        }
        // Check chained `(new ce).signMessagePreview(...)` or `new ce().signMessagePreview(...)`
        let afterNew = k + 2;
        if (afterNew <= end && tokens[afterNew].value === "(" && match[afterNew] !== -1) {
          afterNew = match[afterNew] + 1;
        }
        if (afterNew <= end && tokens[afterNew].value === ")") afterNew++;
        if (
          afterNew + 2 <= end &&
          tokens[afterNew].value === "." &&
          tokens[afterNew + 1].type === "ident" &&
          tokens[afterNew + 2].value === "("
        ) {
          callees.add(`${clsName}.${tokens[afterNew + 1].value}`);
        }
      }

      // Track `process.env.X` / `process.env["X"]`
      if (
        tk.type === "ident" &&
        tk.value === "process" &&
        k + 2 <= end &&
        tokens[k + 1].value === "." &&
        tokens[k + 2].value === "env"
      ) {
        let envName = "";
        if (k + 4 <= end && tokens[k + 3].value === "." && tokens[k + 4].type === "ident") {
          envName = tokens[k + 4].value;
        } else if (
          k + 5 <= end &&
          tokens[k + 3].value === "[" &&
          tokens[k + 4].type === "string" &&
          tokens[k + 5].value === "]"
        ) {
          envName = tokens[k + 4].value;
        }
        if (envName) {
          symEnvRefs.push({ name: envName, line: tk.line });
        }
      }

      // Track response code checks like `y.code !== wt` or `res.code !== "000000"` or `!u.ok`
      if (
        tk.type === "punct" &&
        (tk.value === "!==" || tk.value === "!=" || tk.value === "===" || tk.value === "==") &&
        k >= 2 &&
        k + 1 <= end &&
        tokens[k - 2].value === "." &&
        tokens[k - 1].type === "ident" &&
        /^(?:code|status|success|ok|errorCode|errCode)$/i.test(tokens[k - 1].value)
      ) {
        const lhsProp = tokens[k - 1].value;
        let rhsStr = "";
        if (tokens[k + 1].type === "string") {
          rhsStr = JSON.stringify(tokens[k + 1].value);
        } else if (tokens[k + 1].type === "number") {
          rhsStr = tokens[k + 1].value;
        } else if (tokens[k + 1].type === "ident") {
          const resolved = stringConstants.get(tokens[k + 1].value);
          rhsStr = resolved !== undefined ? JSON.stringify(resolved) : tokens[k + 1].value;
        }
        if (rhsStr) {
          const chk = `${lhsProp} ${tk.value} ${rhsStr}`;
          if (!responseChecks.includes(chk)) responseChecks.push(chk);
        }
      }

      // Track Commander `.command("...")`, `.option("...")`, `.requiredOption("...")`
      if (
        tk.type === "punct" &&
        (tk.value === "." || tk.value === "?.") &&
        k + 2 <= end &&
        tokens[k + 1].type === "ident" &&
        tokens[k + 2].value === "(" &&
        match[k + 2] !== -1
      ) {
        const meth = tokens[k + 1].value;
        const openP = k + 2;
        const closeP = match[openP];

        if (meth === "command" && openP + 1 < closeP && tokens[openP + 1].type === "string") {
          const rawCmd = tokens[openP + 1].value.trim();
          const baseCmd = rawCmd.split(/\s+/)[0];
          if (baseCmd) {
            cliCommands.add(rawCmd);
            // Check receiver
            const recv = k >= 1 && tokens[k - 1].type === "ident" ? tokens[k - 1].value : "";
            const recvPrefix = cmdVars.get(recv) || "";
            const fullCmd = recvPrefix ? `${recvPrefix} ${baseCmd}` : baseCmd;
            // Assigned to variable? `let e = t.command("market-order")...`
            // Look backwards to `=` (skipping chaining if any)
            if (k >= 3 && tokens[k - 2].value === "=" && tokens[k - 3].type === "ident") {
              cmdVars.set(tokens[k - 3].value, fullCmd);
            } else {
              // Direct command registration on param or program
              const list = directCmdsBySym.get(sym.name) || [];
              if (!list.includes(fullCmd)) list.push(fullCmd);
              directCmdsBySym.set(sym.name, list);
            }
          }
        } else if (
          (meth === "option" || meth === "requiredOption") &&
          openP + 1 < closeP &&
          tokens[openP + 1].type === "string"
        ) {
          cliFlags.add(tokens[openP + 1].value.trim());
        }

        // Method call edges
        const prev = k >= 1 ? tokens[k - 1] : null;
        if (prev && prev.type === "ident") {
          if (prev.value === "this" && sym.class_name) {
            callees.add(`${sym.class_name}.${meth}`);
            if (curCls && curCls.extends && meth === "request") {
              callees.add(`${curCls.extends}.${meth}`);
            }
          } else if (localVarTypes.has(prev.value)) {
            const targetCls = localVarTypes.get(prev.value);
            const resolvedTarget = `${targetCls}.${meth}`;
            callees.add(resolvedTarget);
            // Capture object literal keys passed to API method call
            if (openP + 1 < closeP && tokens[openP + 1].value === "{") {
              const keys = extractObjectKeys(openP + 1);
              if (keys.length > 0) {
                if (!methodCallArgKeys.has(resolvedTarget)) methodCallArgKeys.set(resolvedTarget, new Set());
                for (const key of keys) methodCallArgKeys.get(resolvedTarget).add(key);
              }
            }
          } else if (
            k >= 3 &&
            tokens[k - 2].value === "." &&
            tokens[k - 3].value === "this" &&
            curCls &&
            curCls.fieldTypes.has(prev.value)
          ) {
            // `this.tradeApi.quote({ ... })` -> `Tn.quote`!
            const targetCls = curCls.fieldTypes.get(prev.value);
            const resolvedTarget = `${targetCls}.${meth}`;
            callees.add(resolvedTarget);
            if (openP + 1 < closeP && tokens[openP + 1].value === "{") {
              const keys = extractObjectKeys(openP + 1);
              if (keys.length > 0) {
                if (!methodCallArgKeys.has(resolvedTarget)) methodCallArgKeys.set(resolvedTarget, new Set());
                for (const key of keys) methodCallArgKeys.get(resolvedTarget).add(key);
              }
            }
          } else if (!JS_KEYWORDS.has(meth)) {
            callees.add(meth);
          }
        }

        // Network request call detection: `this.request(ep, { method: "POST", body: e })` or `axios.post(url, ...)`
        if (
          meth === "request" ||
          meth === "get" ||
          meth === "post" ||
          meth === "put" ||
          meth === "delete" ||
          meth === "patch"
        ) {
          // Split first 2 args
          let comma = -1;
          let scan = openP + 1;
          while (scan < closeP) {
            if (tokens[scan].type === "punct" && (tokens[scan].value === "(" || tokens[scan].value === "{" || tokens[scan].value === "[")) {
              if (match[scan] !== -1) {
                scan = match[scan] + 1;
                continue;
              }
            }
            if (tokens[scan].type === "tpl_open" && match[scan] !== -1) {
              scan = match[scan] + 1;
              continue;
            }
            if (tokens[scan].value === ",") {
              comma = scan;
              break;
            }
            scan++;
          }
          const arg0End = comma !== -1 ? comma - 1 : closeP - 1;
          const resolvedEp = evalStringExpr(openP + 1, arg0End, curCls);
          if (resolvedEp && (API_PATH_RE.test(resolvedEp) || URL_LITERAL_RE.test(resolvedEp))) {
            hasHttpFetch = true;
            let httpMethod =
              meth === "get" || meth === "post" || meth === "put" || meth === "delete" || meth === "patch"
                ? meth.toUpperCase()
                : "";
            const bodyKeys = [];
            if (comma !== -1 && comma + 1 < closeP) {
              const optTok = tokens[comma + 1];
              if (optTok.value === "{" && match[comma + 1] !== -1) {
                const optEnd = match[comma + 1];
                // Scan opts for method & body
                for (let oi = comma + 2; oi < optEnd - 2; oi++) {
                  if (tokens[oi].type === "ident" && tokens[oi].value === "method" && tokens[oi + 1].value === ":" && tokens[oi + 2].type === "string") {
                    httpMethod = tokens[oi + 2].value.toUpperCase();
                  }
                  if (tokens[oi].type === "ident" && (tokens[oi].value === "body" || tokens[oi].value === "data") && tokens[oi + 1].value === ":" && tokens[oi + 2].value === "{") {
                    bodyKeys.push(...extractObjectKeys(oi + 2));
                  }
                }
              }
            }
            const parsed = parseUrl(resolvedEp);
            const clsBase = sym.class_name ? resolveClassBaseUrl(sym.class_name) : null;
            const hostBase = parsed ? parsed : clsBase ? parseUrl(clsBase.url) : primaryFileHttpUrl;
            endpointRecords.push({
              host: hostBase ? hostBase.host : "",
              scheme: hostBase ? hostBase.scheme : "https",
              path: parsed ? parsed.path || "/" : resolvedEp,
              method: httpMethod,
              symbol_id: sym.name,
              body_keys: bodyKeys,
              response_checks: [],
              line: tk.line,
            });
          }
        }
        continue;
      }

      // Direct function call: `foo(...)` (not preceded by `.`)
      if (
        tk.type === "ident" &&
        !JS_KEYWORDS.has(tk.value) &&
        k + 1 <= end &&
        tokens[k + 1].value === "(" &&
        match[k + 1] !== -1 &&
        !(k >= 1 && (tokens[k - 1].value === "." || tokens[k - 1].value === "?."))
      ) {
        const calleeName = tk.value;
        const openP = k + 1;
        const closeP = match[openP];
        const impName = resolveImportName(calleeName);
        if (KDF_CRYPTO_IMPORTS.has(impName)) {
          callsKdf = true;
          callees.add(`crypto.${impName}`);
        } else {
          callees.add(calleeName);
        }

        if (calleeName === "fetch") {
          hasHttpFetch = true;
          // Check direct fetch("https://..." or "/api/...")
          const arg0End = (() => {
            let s = openP + 1;
            while (s < closeP) {
              if (tokens[s].value === "(" || tokens[s].value === "{" || tokens[s].value === "[") {
                if (match[s] !== -1) {
                  s = match[s] + 1;
                  continue;
                }
              }
              if (tokens[s].value === ",") return s - 1;
              s++;
            }
            return closeP - 1;
          })();
          const urlVal = evalStringExpr(openP + 1, arg0End, curCls);
          if (urlVal && (URL_LITERAL_RE.test(urlVal) || API_PATH_RE.test(urlVal))) {
            const parsed = parseUrl(urlVal);
            const clsBase = sym.class_name ? resolveClassBaseUrl(sym.class_name) : null;
            const hostBase = parsed ? parsed : clsBase ? parseUrl(clsBase.url) : primaryFileHttpUrl;
            endpointRecords.push({
              host: hostBase ? hostBase.host : "",
              scheme: hostBase ? hostBase.scheme : "https",
              path: parsed ? parsed.path || "/" : urlVal,
              method: "",
              symbol_id: sym.name,
              body_keys: [],
              response_checks: [],
              line: tk.line,
            });
          }
        }

        // Commander delegation: `Lo(e), Do(e), qo(e)` where `e` is in `cmdVars`!
        if (openP + 1 === closeP - 1 && tokens[openP + 1].type === "ident") {
          const argVar = tokens[openP + 1].value;
          if (cmdVars.has(argVar)) {
            cmdVarDelegations.push({
              parentSym: sym.name,
              childName: calleeName,
              prefix: cmdVars.get(argVar),
            });
          } else if (firstParam && argVar === firstParam) {
            cmdVarDelegations.push({
              parentSym: sym.name,
              childName: calleeName,
              prefix: "",
            });
          }
        }
      }
    }

    if (curCls && responseChecks.length > 0) {
      for (const rc of responseChecks) {
        if (!curCls.responseChecks.includes(rc)) curCls.responseChecks.push(rc);
      }
    }

    for (const er of symEnvRefs) {
      envUsages.push({
        name: er.name,
        line: er.line,
        symbol_id: sym.name,
        in_kdf: callsKdf,
        is_ws_only: hasWsScheme && !hasHttpFetch,
      });
    }

    // Store callees on symbol (exclude self)
    callees.delete(sym.name);
    sym.callees = Array.from(callees).slice(0, 40);
    sym.calls_kdf = callsKdf;
    sym.response_checks = responseChecks;
  }

  // Also inspect top-level `program.command(...)`, `.option(...)`, and non-method `process.env` refs
  const seenEnvNames = new Set(envUsages.map((e) => e.name));
  for (let k = 0; k < n - 2; k++) {
    if (helpTokenExcluded[k]) continue;
    if (
      tokens[k].type === "ident" &&
      tokens[k].value === "process" &&
      tokens[k + 1].value === "." &&
      tokens[k + 2].value === "env"
    ) {
      let envName = "";
      if (k + 4 < n && tokens[k + 3].value === "." && tokens[k + 4].type === "ident") {
        envName = tokens[k + 4].value;
      } else if (
        k + 5 < n &&
        tokens[k + 3].value === "[" &&
        tokens[k + 4].type === "string" &&
        tokens[k + 5].value === "]"
      ) {
        envName = tokens[k + 4].value;
      }
      if (envName && !seenEnvNames.has(envName)) {
        seenEnvNames.add(envName);
        envUsages.push({
          name: envName,
          line: tokens[k].line,
          symbol_id: "<module>",
          in_kdf: false,
          is_ws_only: false,
        });
      }
    }
    if (
      k < n - 3 &&
      tokens[k].type === "punct" &&
      tokens[k].value === "." &&
      tokens[k + 1].type === "ident" &&
      tokens[k + 2].value === "(" &&
      match[k + 2] !== -1
    ) {
      const m = tokens[k + 1].value;
      const openP = k + 2;
      const closeP = match[openP];
      if (m === "command" && openP + 1 < closeP && tokens[openP + 1].type === "string") {
        cliCommands.add(tokens[openP + 1].value.trim());
      } else if ((m === "option" || m === "requiredOption") && openP + 1 < closeP && tokens[openP + 1].type === "string") {
        cliFlags.add(tokens[openP + 1].value.trim());
      }
    }
  }

  // 5. Propagate Commander subcommand prefixes transitively
  const symPrefix = new Map();
  for (const d of cmdVarDelegations) {
    if (d.prefix) symPrefix.set(d.childName, d.prefix);
  }
  for (let pass = 0; pass < 5; pass++) {
    let changed = false;
    for (const d of cmdVarDelegations) {
      const parentPref = symPrefix.get(d.parentSym) || "";
      const combined = [parentPref, d.prefix].filter(Boolean).join(" ").trim();
      if (combined && !symPrefix.has(d.childName)) {
        symPrefix.set(d.childName, combined);
        changed = true;
      }
    }
    if (!changed) break;
  }
  for (const sym of symbols) {
    const pref = symPrefix.get(sym.name) || "";
    const direct = directCmdsBySym.get(sym.name) || [];
    if (direct.length > 0) {
      const fullPath = pref ? `${pref} ${direct[0]}` : direct[0];
      sym.command_path = fullPath;
      cliCommands.add(fullPath);
    } else if (pref) {
      sym.command_path = pref;
    } else {
      sym.command_path = "";
    }
  }

  // 6. Enrich endpoints with caller body keys & inherited client response checks + static class endpoints
  function resolveClassResponseChecks(clsName, depth = 0) {
    if (!clsName || depth > 5) return [];
    const ci = classInfo.get(clsName);
    if (!ci) return [];
    const out = [...ci.responseChecks];
    if (ci.extends) {
      for (const rc of resolveClassResponseChecks(ci.extends, depth + 1)) {
        if (!out.includes(rc)) out.push(rc);
      }
    }
    return out;
  }

  const seenEpKeys = new Set();
  const finalEndpoints = [];

  for (const ep of endpointRecords) {
    const sym = symByName.get(ep.symbol_id);
    const callerKeys = methodCallArgKeys.get(ep.symbol_id);
    if (callerKeys && callerKeys.size > 0) {
      ep.body_keys = Array.from(new Set([...ep.body_keys, ...callerKeys])).slice(0, 20);
    }
    if (sym && sym.class_name) {
      ep.response_checks = resolveClassResponseChecks(sym.class_name);
    }
    const key = `${ep.host}|${ep.path}|${ep.symbol_id}`;
    if (!seenEpKeys.has(key)) {
      seenEpKeys.add(key);
      finalEndpoints.push(ep);
    }
  }

  // Add static class endpoint constants not yet seen via method calls
  for (const [clsName, ci] of classInfo.entries()) {
    const clsBase = resolveClassBaseUrl(clsName);
    const hostBase = clsBase ? parseUrl(clsBase.url) : primaryFileHttpUrl;
    const checks = resolveClassResponseChecks(clsName);
    for (const ep of ci.endpoints) {
      const alreadyHas = finalEndpoints.some((f) => f.path === ep.path && f.host === (hostBase ? hostBase.host : ""));
      if (!alreadyHas) {
        finalEndpoints.push({
          host: hostBase ? hostBase.host : "",
          scheme: hostBase ? hostBase.scheme : "https",
          path: ep.path,
          method: "",
          symbol_id: `${clsName}.${ep.field}`,
          body_keys: [],
          response_checks: checks,
          line: ep.line,
        });
      }
    }
  }

  // Also capture any raw URL or API path literals outside help text that were missed
  const seenUrlPaths = new Set(finalEndpoints.map((e) => `${e.host}|${e.path}`));
  for (let k = 0; k < n; k++) {
    if (helpTokenExcluded[k]) continue;
    const tk = tokens[k];
    if (tk.type !== "string" && tk.type !== "tpl") continue;
    const val = tk.value;
    if (!val || val.length > 220) continue;
    const parsed = parseUrl(val);
    if (parsed && (parsed.scheme === "http" || parsed.scheme === "https")) {
      const p = parsed.path || "";
      const key = `${parsed.host}|${p}`;
      if (!seenUrlPaths.has(key)) {
        seenUrlPaths.add(key);
        finalEndpoints.push({
          host: parsed.host,
          scheme: parsed.scheme,
          path: p,
          method: "",
          symbol_id: "",
          body_keys: [],
          response_checks: [],
          line: tk.line,
        });
      }
      continue;
    }
    if (API_PATH_RE.test(val) && !/\.(?:js|mjs|cjs|ts|css|png|svg|map|wasm)$/i.test(val)) {
      const host = primaryFileHttpUrl ? primaryFileHttpUrl.host : "";
      const scheme = primaryFileHttpUrl ? primaryFileHttpUrl.scheme : "https";
      const key = `${host}|${val}`;
      if (!seenUrlPaths.has(key)) {
        seenUrlPaths.add(key);
        finalEndpoints.push({
          host,
          scheme,
          path: val,
          method: "",
          symbol_id: "",
          body_keys: [],
          response_checks: [],
          line: tk.line,
        });
      }
    }
  }

  // Strip internal token indices before JSON serialization
  const cleanSymbols = symbols.map((s) => ({
    name: s.name,
    kind: s.kind,
    class_name: s.class_name,
    method_name: s.method_name,
    extends: s.extends,
    params: s.params,
    start_line: s.start_line,
    end_line: s.end_line,
    start_offset: s.start_offset,
    end_offset: s.end_offset,
    command_path: s.command_path || "",
    callees: s.callees || [],
    calls_kdf: Boolean(s.calls_kdf),
  }));

  // Deduplicate local state hints
  const dedupState = [];
  const seenSt = new Set();
  for (const st of localStateHints) {
    const key = `${st.path_hint}:${st.line}`;
    if (!seenSt.has(key)) {
      seenSt.add(key);
      dedupState.push(st);
    }
  }

  // Also check file-level state filename literals inside fs/path/config expressions
  for (let k = 0; k < n; k++) {
    if (helpTokenExcluded[k]) continue;
    const tk = tokens[k];
    if (tk.type === "string" && STATE_FILENAME_RE.test(tk.value)) {
      // Require path/fs/join/resolve/file/dir context nearby (within 6 tokens)
      let hasPathCtx = false;
      for (let d = Math.max(0, k - 6); d <= Math.min(n - 1, k + 4); d++) {
        if (tokens[d].type === "ident") {
          const imp = resolveImportName(tokens[d].value);
          if (
            PATH_JOIN_IMPORTS.has(imp) ||
            HOMEDIR_IMPORTS.has(imp) ||
            /(?:path|file|dir|readFile|writeFile|existsSync|mkdir|fs|config|session|limit|wallet|keyring|keystore)/i.test(
              tokens[d].value
            )
          ) {
            hasPathCtx = true;
            break;
          }
        }
      }
      if (hasPathCtx) {
        const key = `${tk.value}:${tk.line}`;
        if (!seenSt.has(key)) {
          seenSt.add(key);
          dedupState.push({ path_hint: tk.value, line: tk.line, symbol_id: "" });
        }
      }
    }
  }

  return {
    file: filePath,
    symbols: cleanSymbols,
    constants: constants.slice(0, 120),
    base_urls: fileBaseUrls,
    endpoints: finalEndpoints,
    imports,
    env_usages: envUsages,
    local_state: dedupState,
    cli_commands: Array.from(cliCommands),
    cli_flags: Array.from(cliFlags),
    help_ranges: helpRanges,
  };
}

// ── CLI Entrypoint ────────────────────────────────────────────────────

const isMain = (() => {
  try {
    return path.resolve(process.argv[1] || "") === path.resolve(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isMain) {
  const args = process.argv.slice(2);
  if (args[0] === "--pretty") {
    const maxLines = Number(args[1] || 120) || 120;
    const input = fs.readFileSync(0, "utf8");
    process.stdout.write(prettyPrintJs(input, maxLines));
  } else {
    let files = [];
    if (args[0] === "--stdin") {
      const stdinText = fs.readFileSync(0, "utf8");
      files = stdinText
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
    } else {
      files = args.filter((a) => !a.startsWith("-"));
    }
    const results = {};
    for (const fp of files) {
      try {
        const content = fs.readFileSync(fp, "utf8");
        results[fp] = indexJsFile(content, fp);
      } catch (err) {
        results[fp] = { file: fp, error: String(err && err.message ? err.message : err) };
      }
    }
    process.stdout.write(JSON.stringify(results));
  }
}
