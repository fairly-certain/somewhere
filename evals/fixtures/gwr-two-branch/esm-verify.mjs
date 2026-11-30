#!/usr/bin/env node
/**
 * Standalone zero-dependency JS/ESM export-link readiness verifier.
 *
 * Usage:
 *   node esm-verify.mjs --url http://127.0.0.1:<port>/ \
 *     [--entry /src/lazy-route.js] [--max-modules 256] \
 *     [--timeout-ms 5000] [--allow-incomplete]
 *
 * Emits bounded JSON on stdout:
 *   { ok, status, checked_modules, missing_exports?, reason? }
 *
 * Exit codes:
 *   0  status === "ready" (or status === "incomplete" with --allow-incomplete)
 *   1  status === "broken_export" or status === "http_error"
 *   2  status === "incomplete" (without --allow-incomplete) or CLI usage error
 */

import { pathToFileURL } from "node:url";

const REGEX_PRECEDING_KEYWORDS = new Set([
  "return",
  "throw",
  "case",
  "delete",
  "void",
  "typeof",
  "yield",
  "await",
  "in",
  "instanceof",
  "of",
  "new",
  "else",
  "do",
  "export",
  "default",
]);

const PAREN_STMT_KEYWORDS = new Set(["if", "while", "for", "with"]);

const EXPR_BEFORE_LBRACE = new Set([
  "=",
  "(",
  "[",
  ",",
  ":",
  "?",
  "=>",
  "!",
  "~",
  "+",
  "-",
  "*",
  "/",
  "%",
  "&",
  "|",
  "^",
  "&&",
  "||",
  "??",
  "==",
  "!=",
  "===",
  "!==",
  "<",
  ">",
  "<=",
  ">=",
  "...",
  "return",
  "throw",
  "yield",
  "await",
  "default",
  "export",
  "import",
]);

const CONTINUATION_PUNCT = new Set([
  "=",
  "+",
  "-",
  "*",
  "/",
  "%",
  "**",
  "&&",
  "||",
  "??",
  "?",
  ":",
  ",",
  ".",
  "?.",
  "(",
  "[",
  "{",
  "=>",
  "==",
  "!=",
  "===",
  "!==",
  "<",
  ">",
  "<=",
  ">=",
  "&",
  "|",
  "^",
  "<<",
  ">>",
  ">>>",
]);

const STMT_START_KEYWORDS = new Set([
  "import",
  "export",
  "const",
  "let",
  "var",
  "function",
  "class",
  "async",
  "if",
  "for",
  "while",
  "do",
  "switch",
  "try",
  "return",
  "throw",
  "debugger",
]);

const MULTI_CHAR_PUNCTS = [
  ">>>=",
  "===",
  "!==",
  ">>>",
  "<<=",
  ">>=",
  "**=",
  "&&=",
  "||=",
  "??=",
  "...",
  "=>",
  "==",
  "!=",
  "<=",
  ">=",
  "&&",
  "||",
  "??",
  "++",
  "--",
  "**",
  "<<",
  ">>",
  "?.",
  "+=",
  "-=",
  "*=",
  "/=",
  "%=",
  "&=",
  "|=",
  "^=",
];

function isIdentStart(ch) {
  if (!ch) return false;
  const code = ch.charCodeAt(0);
  if (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 36 ||
    code === 95
  ) {
    return true;
  }
  return code >= 128 && /[\p{ID_Start}$_]/u.test(ch);
}

function isIdentPart(ch) {
  if (!ch) return false;
  const code = ch.charCodeAt(0);
  if (
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    (code >= 48 && code <= 57) ||
    code === 36 ||
    code === 95
  ) {
    return true;
  }
  return code >= 128 && /[\p{ID_Continue}$\u200C\u200D]/u.test(ch);
}

function decodeEscape(source, i) {
  // source[i] is backslash. Returns { char, nextIndex } or throws on EOF.
  if (i + 1 >= source.length) {
    throw new SyntaxError("Unterminated escape sequence");
  }
  const next = source[i + 1];
  switch (next) {
    case "n":
      return { char: "\n", nextIndex: i + 2 };
    case "r":
      return { char: "\r", nextIndex: i + 2 };
    case "t":
      return { char: "\t", nextIndex: i + 2 };
    case "b":
      return { char: "\b", nextIndex: i + 2 };
    case "f":
      return { char: "\f", nextIndex: i + 2 };
    case "v":
      return { char: "\v", nextIndex: i + 2 };
    case "0":
      return { char: "\0", nextIndex: i + 2 };
    case "'":
    case '"':
    case "`":
    case "\\":
    case "$":
      return { char: next, nextIndex: i + 2 };
    case "\n":
      return { char: "", nextIndex: i + 2, lineBreak: true };
    case "\r":
      return {
        char: "",
        nextIndex: source[i + 2] === "\n" ? i + 3 : i + 2,
        lineBreak: true,
      };
    case "x": {
      const hex = source.slice(i + 2, i + 4);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        return { char: String.fromCharCode(parseInt(hex, 16)), nextIndex: i + 4 };
      }
      throw new SyntaxError("Invalid hex escape sequence");
    }
    case "u": {
      if (source[i + 2] === "{") {
        const end = source.indexOf("}", i + 3);
        if (end === -1) throw new SyntaxError("Unterminated unicode escape");
        const hex = source.slice(i + 3, end);
        if (!/^[0-9a-fA-F]+$/.test(hex)) {
          throw new SyntaxError("Invalid unicode escape");
        }
        return { char: String.fromCodePoint(parseInt(hex, 16)), nextIndex: end + 1 };
      }
      const hex = source.slice(i + 2, i + 6);
      if (/^[0-9a-fA-F]{4}$/.test(hex)) {
        return { char: String.fromCharCode(parseInt(hex, 16)), nextIndex: i + 6 };
      }
      throw new SyntaxError("Invalid unicode escape");
    }
    default:
      return { char: next, nextIndex: i + 2 };
  }
}

/**
 * Character-level JS/ESM lexer that skips line/block comments and properly lexes
 * strings, nested template literals (`...${...}...`), and regex literals.
 */
export function tokenizeJs(source) {
  const tokens = [];
  const len = source.length;
  let i = 0;
  let line = 1;

  if (source.startsWith("\uFEFF")) i = 1;
  if (source.slice(i, i + 2) === "#!") {
    while (i < len && source[i] !== "\n") i++;
  }

  let regexAllowed = true;
  let braceDepth = 0;
  const templateBraceStack = [];
  const parenStmtStack = [];
  const braceExprStack = [];
  let prevToken = null;

  const pushTok = (type, value, tokLine) => {
    const tok = { type, value, line: tokLine };
    tokens.push(tok);
    prevToken = tok;
    return tok;
  };

  const scanTemplateChunk = (isHead) => {
    const startLine = line;
    let text = "";
    while (i < len) {
      const ch = source[i];
      if (ch === "`") {
        i++;
        pushTok(isHead ? "template" : "template_tail", text, startLine);
        regexAllowed = false;
        return;
      }
      if (ch === "$" && source[i + 1] === "{") {
        i += 2;
        templateBraceStack.push(braceDepth);
        braceDepth++;
        braceExprStack.push(true);
        pushTok(isHead ? "template_head" : "template_middle", text, startLine);
        regexAllowed = true;
        return;
      }
      if (ch === "\\") {
        const esc = decodeEscape(source, i);
        text += esc.char;
        if (esc.lineBreak) line++;
        i = esc.nextIndex;
        continue;
      }
      if (ch === "\n") line++;
      text += ch;
      i++;
    }
    throw new SyntaxError("Unterminated template literal");
  };

  while (i < len) {
    const ch = source[i];

    // Whitespace
    if (ch === " " || ch === "\t" || ch === "\v" || ch === "\f" || ch === "\r" || ch === "\u00A0") {
      i++;
      continue;
    }
    if (ch === "\n" || ch === "\u2028" || ch === "\u2029") {
      line++;
      i++;
      continue;
    }

    // Line comment
    if (ch === "/" && source[i + 1] === "/") {
      i += 2;
      while (i < len && source[i] !== "\n" && source[i] !== "\u2028" && source[i] !== "\u2029") {
        i++;
      }
      continue;
    }

    // Block comment
    if (ch === "/" && source[i + 1] === "*") {
      i += 2;
      let closed = false;
      while (i < len) {
        if (source[i] === "*" && source[i + 1] === "/") {
          i += 2;
          closed = true;
          break;
        }
        if (source[i] === "\n") line++;
        i++;
      }
      if (!closed) {
        throw new SyntaxError("Unterminated block comment");
      }
      continue;
    }

    // String literal
    if (ch === "'" || ch === '"') {
      const quote = ch;
      const startLine = line;
      i++;
      let value = "";
      let closed = false;
      while (i < len) {
        const c = source[i];
        if (c === quote) {
          i++;
          closed = true;
          break;
        }
        if (c === "\\") {
          const esc = decodeEscape(source, i);
          value += esc.char;
          if (esc.lineBreak) line++;
          i = esc.nextIndex;
          continue;
        }
        if (c === "\n" || c === "\r") {
          throw new SyntaxError("Unterminated string literal");
        }
        value += c;
        i++;
      }
      if (!closed) {
        throw new SyntaxError("Unterminated string literal");
      }
      pushTok("string", value, startLine);
      regexAllowed = false;
      continue;
    }

    // Template literal start
    if (ch === "`") {
      i++;
      scanTemplateChunk(true);
      continue;
    }

    // Regex literal vs division operator
    if (ch === "/" && regexAllowed) {
      const startLine = line;
      i++;
      let inClass = false;
      let closed = false;
      let raw = "/";
      while (i < len) {
        const c = source[i];
        if (c === "\n" || c === "\r") {
          throw new SyntaxError("Unterminated regex literal");
        }
        if (c === "\\") {
          if (i + 1 >= len || source[i + 1] === "\n" || source[i + 1] === "\r") {
            throw new SyntaxError("Unterminated regex escape");
          }
          raw += c + source[i + 1];
          i += 2;
          continue;
        }
        if (c === "[") {
          inClass = true;
          raw += c;
          i++;
          continue;
        }
        if (c === "]") {
          inClass = false;
          raw += c;
          i++;
          continue;
        }
        if (c === "/" && !inClass) {
          raw += "/";
          i++;
          closed = true;
          break;
        }
        raw += c;
        i++;
      }
      if (!closed) {
        throw new SyntaxError("Unterminated regex literal");
      }
      while (i < len && /[a-zA-Z]/.test(source[i])) {
        raw += source[i];
        i++;
      }
      pushTok("regex", raw, startLine);
      regexAllowed = false;
      continue;
    }

    // Number literal
    if (
      (ch >= "0" && ch <= "9") ||
      (ch === "." && i + 1 < len && source[i + 1] >= "0" && source[i + 1] <= "9")
    ) {
      const start = i;
      const startLine = line;
      if (ch === "0" && (source[i + 1] === "x" || source[i + 1] === "X")) {
        i += 2;
        while (i < len && /[0-9a-fA-F_]/.test(source[i])) i++;
      } else if (ch === "0" && (source[i + 1] === "b" || source[i + 1] === "B")) {
        i += 2;
        while (i < len && /[01_]/.test(source[i])) i++;
      } else if (ch === "0" && (source[i + 1] === "o" || source[i + 1] === "O")) {
        i += 2;
        while (i < len && /[0-7_]/.test(source[i])) i++;
      } else {
        while (i < len && /[0-9_]/.test(source[i])) i++;
        if (source[i] === ".") {
          i++;
          while (i < len && /[0-9_]/.test(source[i])) i++;
        }
        if (source[i] === "e" || source[i] === "E") {
          i++;
          if (source[i] === "+" || source[i] === "-") i++;
          while (i < len && /[0-9_]/.test(source[i])) i++;
        }
      }
      if (source[i] === "n") i++;
      pushTok("number", source.slice(start, i), startLine);
      regexAllowed = false;
      continue;
    }

    // Identifier / keyword (including \u escapes)
    if (isIdentStart(ch) || (ch === "\\" && source[i + 1] === "u")) {
      const startLine = line;
      let ident = "";
      while (i < len) {
        if (source[i] === "\\" && source[i + 1] === "u") {
          const esc = decodeEscape(source, i);
          ident += esc.char;
          i = esc.nextIndex;
        } else if (ident.length === 0 ? isIdentStart(source[i]) : isIdentPart(source[i])) {
          ident += source[i];
          i++;
        } else {
          break;
        }
      }
      const isProperty = prevToken && prevToken.type === "punct" && (prevToken.value === "." || prevToken.value === "?.");
      pushTok("ident", ident, startLine);
      regexAllowed = !isProperty && REGEX_PRECEDING_KEYWORDS.has(ident);
      continue;
    }

    // Punctuators
    const startLine = line;
    if (ch === "{") {
      const isExpr =
        prevToken !== null &&
        ((prevToken.type === "punct" && EXPR_BEFORE_LBRACE.has(prevToken.value)) ||
          (prevToken.type === "ident" && EXPR_BEFORE_LBRACE.has(prevToken.value)));
      braceDepth++;
      braceExprStack.push(isExpr);
      i++;
      pushTok("punct", "{", startLine);
      regexAllowed = true;
      continue;
    }
    if (ch === "}") {
      i++;
      if (
        templateBraceStack.length > 0 &&
        braceDepth - 1 === templateBraceStack[templateBraceStack.length - 1]
      ) {
        templateBraceStack.pop();
        braceDepth--;
        braceExprStack.pop();
        scanTemplateChunk(false);
        continue;
      }
      if (braceDepth > 0) braceDepth--;
      const wasExpr = braceExprStack.length > 0 ? braceExprStack.pop() : false;
      pushTok("punct", "}", startLine);
      regexAllowed = !wasExpr;
      continue;
    }
    if (ch === "(") {
      const isStmt = prevToken !== null && prevToken.type === "ident" && PAREN_STMT_KEYWORDS.has(prevToken.value);
      parenStmtStack.push(isStmt);
      i++;
      pushTok("punct", "(", startLine);
      regexAllowed = true;
      continue;
    }
    if (ch === ")") {
      const wasStmt = parenStmtStack.length > 0 ? parenStmtStack.pop() : false;
      i++;
      pushTok("punct", ")", startLine);
      regexAllowed = wasStmt;
      continue;
    }

    let matched = "";
    for (const p of MULTI_CHAR_PUNCTS) {
      if (source.startsWith(p, i)) {
        matched = p;
        break;
      }
    }
    if (matched) {
      i += matched.length;
      pushTok("punct", matched, startLine);
      regexAllowed = matched !== "++" && matched !== "--";
      continue;
    }

    i++;
    pushTok("punct", ch, startLine);
    regexAllowed = ch !== "]";
  }

  tokens.push({ type: "eof", value: "", line });
  return tokens;
}

/**
 * Parse static ESM imports and exports from JS source code.
 */
export function parseEsmModule(source) {
  let tokens;
  try {
    tokens = tokenizeJs(source);
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
      imports: [],
      directExports: new Set(),
      localExports: new Map(),
      localImports: new Map(),
      indirectExports: new Map(),
      namespaceReexports: new Map(),
      reexports: [],
      starExports: [],
    };
  }

  const imports = [];
  const directExports = new Set();
  const localExports = new Map();
  const localImports = new Map();
  const indirectExports = new Map();
  const namespaceReexports = new Map();
  const reexports = [];
  const starExports = [];

  let pos = 0;
  let braceDepth = 0;
  let parenDepth = 0;
  let bracketDepth = 0;

  const peek = (offset = 0) => tokens[Math.min(pos + offset, tokens.length - 1)];
  const next = () => {
    const t = tokens[pos];
    if (t.type !== "eof") pos++;
    return t;
  };
  const isPunct = (tok, val) => tok.type === "punct" && tok.value === val;
  const isIdent = (tok, val) => tok.type === "ident" && (val === undefined || tok.value === val);
  const isExportName = (tok) => tok.type === "ident" || tok.type === "string";

  const skipImportAttributes = () => {
    const t = peek();
    if (isIdent(t, "with") || isIdent(t, "assert")) {
      if (isPunct(peek(1), "{")) {
        next(); // with/assert
        next(); // {
        let depth = 1;
        let importType = null;
        while (peek().type !== "eof" && depth > 0) {
          const cur = next();
          if (isPunct(cur, "{")) depth++;
          else if (isPunct(cur, "}")) depth--;
          else if (
            depth === 1 &&
            (isIdent(cur, "type") || (cur.type === "string" && cur.value === "type")) &&
            isPunct(peek(), ":") &&
            peek(1).type === "string"
          ) {
            next(); // :
            importType = next().value;
          }
        }
        return importType;
      }
    }
    return null;
  };

  const parseNamedClause = () => {
    // Assumes current token is '{'. Returns array of { imported, exported }.
    next(); // '{'
    const items = [];
    while (peek().type !== "eof" && !isPunct(peek(), "}")) {
      const first = next();
      if (!isExportName(first)) {
        throw new SyntaxError(`Unexpected token ${first.value} in import/export clause`);
      }
      let local = first.value;
      let exported = first.value;
      if (isIdent(peek(), "as")) {
        next(); // 'as'
        const alias = next();
        if (!isExportName(alias)) {
          throw new SyntaxError(`Expected alias after 'as', got ${alias.value}`);
        }
        exported = alias.value;
      }
      items.push({ first: local, second: exported });
      if (isPunct(peek(), ",")) {
        next();
      } else if (!isPunct(peek(), "}")) {
        throw new SyntaxError(`Expected ',' or '}' in import/export clause, got ${peek().value}`);
      }
    }
    if (!isPunct(peek(), "}")) {
      throw new SyntaxError("Unterminated '{' in import/export clause");
    }
    next(); // '}'
    return items;
  };

  const skipDefaultValueExpr = () => {
    // Skip '=' initializer inside destructuring until ',' or closing '}' / ']' at depth 0.
    let dBrace = 0;
    let dParen = 0;
    let dBracket = 0;
    while (peek().type !== "eof") {
      const t = peek();
      if (dBrace === 0 && dParen === 0 && dBracket === 0) {
        if (isPunct(t, ",") || isPunct(t, "}") || isPunct(t, "]")) return;
      }
      if (isPunct(t, "{") || t.type === "template_head") dBrace++;
      else if (isPunct(t, "}") || t.type === "template_tail") {
        if (dBrace > 0) dBrace--;
      } else if (isPunct(t, "(")) dParen++;
      else if (isPunct(t, ")")) {
        if (dParen > 0) dParen--;
      } else if (isPunct(t, "[")) dBracket++;
      else if (isPunct(t, "]")) {
        if (dBracket > 0) dBracket--;
      }
      next();
    }
  };

  const parseBindingPattern = (names) => {
    const t = peek();
    if (t.type === "ident") {
      names.push(next().value);
      return;
    }
    if (isPunct(t, "{")) {
      next(); // '{'
      while (peek().type !== "eof" && !isPunct(peek(), "}")) {
        if (isPunct(peek(), "...")) {
          next();
          parseBindingPattern(names);
        } else if (isPunct(peek(), "[")) {
          // Computed property name: [expr]: binding
          next();
          let depth = 1;
          while (peek().type !== "eof" && depth > 0) {
            const c = next();
            if (isPunct(c, "[")) depth++;
            else if (isPunct(c, "]")) depth--;
          }
          if (isPunct(peek(), ":")) {
            next();
            parseBindingPattern(names);
          }
        } else {
          const key = next();
          if (isPunct(peek(), ":")) {
            next();
            parseBindingPattern(names);
          } else if (key.type === "ident") {
            names.push(key.value);
          }
        }
        if (isPunct(peek(), "=")) {
          next();
          skipDefaultValueExpr();
        }
        if (isPunct(peek(), ",")) next();
        else break;
      }
      if (isPunct(peek(), "}")) next();
      return;
    }
    if (isPunct(t, "[")) {
      next(); // '['
      while (peek().type !== "eof" && !isPunct(peek(), "]")) {
        if (isPunct(peek(), ",")) {
          next();
          continue;
        }
        if (isPunct(peek(), "...")) {
          next();
        }
        parseBindingPattern(names);
        if (isPunct(peek(), "=")) {
          next();
          skipDefaultValueExpr();
        }
        if (isPunct(peek(), ",")) next();
        else break;
      }
      if (isPunct(peek(), "]")) next();
    }
  };

  const skipVariableInitializer = () => {
    // Skips from after '=' until top-level ',', ';', or ASI boundary.
    let dBrace = 0;
    let dParen = 0;
    let dBracket = 0;
    let prev = null;
    while (peek().type !== "eof") {
      const t = peek();
      if (dBrace === 0 && dParen === 0 && dBracket === 0) {
        if (isPunct(t, ",") || isPunct(t, ";")) return;
        if (
          prev &&
          t.line > prev.line &&
          !(prev.type === "punct" && CONTINUATION_PUNCT.has(prev.value)) &&
          !(t.type === "punct" && (t.value === "." || t.value === "?." || t.value === "?" || t.value === ":" || t.value === "(" || t.value === "["))
        ) {
          if (t.type === "ident" && STMT_START_KEYWORDS.has(t.value)) {
            return;
          }
        }
      }
      if (isPunct(t, "{") || t.type === "template_head") dBrace++;
      else if (isPunct(t, "}") || t.type === "template_tail") {
        if (dBrace > 0) dBrace--;
      } else if (isPunct(t, "(")) dParen++;
      else if (isPunct(t, ")")) {
        if (dParen > 0) dParen--;
      } else if (isPunct(t, "[")) dBracket++;
      else if (isPunct(t, "]")) {
        if (dBracket > 0) dBracket--;
      }
      prev = next();
    }
  };

  try {
    let prevTok = null;
    while (peek().type !== "eof") {
      const tok = peek();
      const atTopLevel = braceDepth === 0 && parenDepth === 0 && bracketDepth === 0;
      const isPropAccess = prevTok && prevTok.type === "punct" && (prevTok.value === "." || prevTok.value === "?.");

      if (atTopLevel && !isPropAccess && isIdent(tok, "import")) {
        const after = peek(1);
        // Ignore dynamic import(...) and import.meta
        if (isPunct(after, "(") || isPunct(after, ".")) {
          prevTok = next();
          continue;
        }
        next(); // consume 'import'

        // Side-effect import: import "spec"
        if (peek().type === "string") {
          const specifier = next().value;
          const importType = skipImportAttributes();
          imports.push({ specifier, bindings: [], importType });
          if (isPunct(peek(), ";")) prevTok = next();
          else prevTok = { type: "string", value: specifier, line: tok.line };
          continue;
        }

        const bindings = [];
        // Optional default import
        if (peek().type === "ident" && !isIdent(peek(), "from")) {
          const defaultLocal = next().value; // local default binding name
          bindings.push({ imported: "default", local: defaultLocal });
          if (isPunct(peek(), ",")) {
            next();
          }
        }

        if (isPunct(peek(), "*")) {
          next(); // '*'
          if (!isIdent(peek(), "as")) {
            throw new SyntaxError("Expected 'as' after 'import *'");
          }
          next(); // 'as'
          if (peek().type !== "ident") {
            throw new SyntaxError("Expected namespace identifier after 'import * as'");
          }
          const nsLocal = next().value; // namespace name
          bindings.push({ imported: "*", local: nsLocal });
        } else if (isPunct(peek(), "{")) {
          for (const item of parseNamedClause()) {
            bindings.push({ imported: item.first, local: item.second });
          }
        }

        if (!isIdent(peek(), "from")) {
          throw new SyntaxError(`Expected 'from' in import declaration, got ${peek().value}`);
        }
        next(); // 'from'
        if (peek().type !== "string") {
          throw new SyntaxError(`Expected module specifier string after 'from', got ${peek().value}`);
        }
        const specifier = next().value;
        const importType = skipImportAttributes();
        imports.push({ specifier, bindings, importType });
        for (const b of bindings) {
          if (b.local) {
            localImports.set(b.local, { specifier, imported: b.imported, importType });
          }
        }
        if (isPunct(peek(), ";")) prevTok = next();
        else prevTok = { type: "string", value: specifier, line: tok.line };
        continue;
      }

      if (atTopLevel && !isPropAccess && isIdent(tok, "export")) {
        next(); // consume 'export'
        const after = peek();

        if (isIdent(after, "default")) {
          next();
          directExports.add("default");
          localExports.set("default", "*default*");
          prevTok = after;
          continue;
        }

        if (isPunct(after, "*")) {
          next(); // '*'
          let namespaceAlias = null;
          if (isIdent(peek(), "as")) {
            next(); // 'as'
            const aliasTok = next();
            if (!isExportName(aliasTok)) {
              throw new SyntaxError(`Expected export name after 'export * as', got ${aliasTok.value}`);
            }
            namespaceAlias = aliasTok.value;
          }
          if (!isIdent(peek(), "from")) {
            throw new SyntaxError(`Expected 'from' in export *, got ${peek().value}`);
          }
          next(); // 'from'
          if (peek().type !== "string") {
            throw new SyntaxError("Expected module specifier string after 'export * from'");
          }
          const specifier = next().value;
          const importType = skipImportAttributes();
          if (namespaceAlias !== null) {
            directExports.add(namespaceAlias);
            namespaceReexports.set(namespaceAlias, { specifier, importType });
            imports.push({ specifier, bindings: [{ imported: "*" }], importType });
          } else {
            starExports.push({ specifier, importType });
          }
          if (isPunct(peek(), ";")) prevTok = next();
          else prevTok = { type: "string", value: specifier, line: tok.line };
          continue;
        }

        if (isPunct(after, "{")) {
          const items = parseNamedClause();
          if (isIdent(peek(), "from")) {
            next(); // 'from'
            if (peek().type !== "string") {
              throw new SyntaxError("Expected module specifier string after 'export { ... } from'");
            }
            const specifier = next().value;
            const importType = skipImportAttributes();
            for (const item of items) {
              directExports.add(item.second);
              indirectExports.set(item.second, { specifier, imported: item.first, importType });
              reexports.push({ specifier, imported: item.first, exported: item.second, importType });
            }
          } else {
            for (const item of items) {
              directExports.add(item.second);
              localExports.set(item.second, item.first);
            }
          }
          if (isPunct(peek(), ";")) prevTok = next();
          else prevTok = { type: "punct", value: "}", line: tok.line };
          continue;
        }

        if (isIdent(after, "async") && isIdent(peek(1), "function")) {
          next(); // 'async'
          next(); // 'function'
          if (isPunct(peek(), "*")) next();
          if (peek().type === "ident") {
            const fn = next();
            directExports.add(fn.value);
            localExports.set(fn.value, fn.value);
            prevTok = fn;
          }
          continue;
        }

        if (isIdent(after, "function")) {
          next(); // 'function'
          if (isPunct(peek(), "*")) next();
          if (peek().type === "ident") {
            const fn = next();
            directExports.add(fn.value);
            localExports.set(fn.value, fn.value);
            prevTok = fn;
          }
          continue;
        }

        if (isIdent(after, "class")) {
          next(); // 'class'
          if (peek().type === "ident") {
            const cls = next();
            directExports.add(cls.value);
            localExports.set(cls.value, cls.value);
            prevTok = cls;
          }
          continue;
        }

        if (isIdent(after, "const") || isIdent(after, "let") || isIdent(after, "var")) {
          next(); // const/let/var
          while (peek().type !== "eof") {
            const names = [];
            parseBindingPattern(names);
            for (const n of names) {
              directExports.add(n);
              localExports.set(n, n);
            }
            if (isPunct(peek(), "=")) {
              next();
              skipVariableInitializer();
            }
            if (isPunct(peek(), ",")) {
              next();
              continue;
            }
            break;
          }
          if (isPunct(peek(), ";")) prevTok = next();
          else prevTok = after;
          continue;
        }

        throw new SyntaxError(`Unsupported or invalid export syntax near '${after.value}'`);
      }

      // Advance non-ESM token and maintain nesting depths
      const cur = next();
      if (isPunct(cur, "{") || cur.type === "template_head") braceDepth++;
      else if (isPunct(cur, "}") || cur.type === "template_tail") {
        if (braceDepth > 0) braceDepth--;
      } else if (isPunct(cur, "(")) parenDepth++;
      else if (isPunct(cur, ")")) {
        if (parenDepth > 0) parenDepth--;
      } else if (isPunct(cur, "[")) bracketDepth++;
      else if (isPunct(cur, "]")) {
        if (bracketDepth > 0) bracketDepth--;
      }
      prevTok = cur;
    }
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
      imports,
      directExports,
      localExports,
      localImports,
      indirectExports,
      namespaceReexports,
      reexports,
      starExports,
    };
  }

  return {
    ok: true,
    imports,
    directExports,
    localExports,
    localImports,
    indirectExports,
    namespaceReexports,
    reexports,
    starExports,
  };
}

function extractHtmlEntries(html, pageUrl) {
  const stripped = html.replace(/<!--[\s\S]*?-->/g, "");
  const scriptUrls = [];
  const inlineScripts = [];
  let importMap = null;

  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  let match;
  while ((match = scriptRe.exec(stripped)) !== null) {
    const attrsRaw = match[1] || "";
    const body = match[2] || "";
    const attrs = {};
    const attrRe = /([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
    let am;
    while ((am = attrRe.exec(attrsRaw)) !== null) {
      const name = am[1].toLowerCase();
      const val = am[2] ?? am[3] ?? am[4] ?? "";
      attrs[name] = val;
    }
    const type = (attrs.type || "").trim().toLowerCase();
    if (type === "importmap") {
      try {
        importMap = JSON.parse(body);
      } catch {
        // Ignore invalid importmap
      }
      continue;
    }
    if (type !== "module") continue;
    if (attrs.src) {
      scriptUrls.push(new URL(attrs.src, pageUrl).href);
    } else if (body.trim()) {
      inlineScripts.push(body);
    }
  }
  return { scriptUrls, inlineScripts, importMap };
}

function resolveSpecifier(specifier, importerUrl, importMap) {
  if (
    specifier.startsWith("/") ||
    specifier.startsWith("./") ||
    specifier.startsWith("../") ||
    specifier.startsWith("http://") ||
    specifier.startsWith("https://")
  ) {
    return { kind: "url", url: new URL(specifier, importerUrl).href };
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(specifier)) {
    return { kind: "skip", reason: `non-http scheme specifier: ${specifier}` };
  }
  if (importMap && importMap.imports && typeof importMap.imports === "object") {
    if (typeof importMap.imports[specifier] === "string") {
      return { kind: "url", url: new URL(importMap.imports[specifier], importerUrl).href };
    }
    for (const [prefix, target] of Object.entries(importMap.imports)) {
      if (prefix.endsWith("/") && specifier.startsWith(prefix) && typeof target === "string") {
        const rest = specifier.slice(prefix.length);
        return { kind: "url", url: new URL(target + rest, importerUrl).href };
      }
    }
  }
  return { kind: "bare", reason: `unresolvable bare specifier '${specifier}'` };
}

function formatModulePath(href, baseOrigin) {
  try {
    const u = new URL(href);
    if (u.origin === baseOrigin) {
      return `${u.pathname}${u.search}`;
    }
    return href;
  } catch {
    return href;
  }
}

async function fetchWithDeadline(url, deadlineMs) {
  const remaining = Math.max(1, deadlineMs - Date.now());
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), remaining);
  try {
    const res = await fetch(url, { signal: controller.signal, redirect: "follow" });
    const text = await res.text();
    return { ok: true, status: res.status, url: res.url || url, contentType: res.headers.get("content-type") || "", text };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Fetch the entry HTML page, walk reachable ES modules up to maxModules, and verify
 * every static import and named re-export against target module exports.
 */
export async function verifyEsmGraph(options) {
  const {
    url,
    entries = [],
    maxModules = 256,
    timeoutMs = 5000,
    allowIncomplete = false,
  } = options;

  const deadlineMs = Date.now() + timeoutMs;
  const baseUrl = new URL(url);
  const baseOrigin = baseUrl.origin;

  const entryRes = await fetchWithDeadline(baseUrl.href, deadlineMs);
  if (!entryRes.ok) {
    return {
      ok: false,
      status: "http_error",
      checked_modules: 0,
      reason: `failed to fetch entry URL ${baseUrl.href}: ${entryRes.error}`,
    };
  }
  if (entryRes.status !== 200) {
    return {
      ok: false,
      status: "http_error",
      checked_modules: 0,
      reason: `entry URL ${baseUrl.href} returned HTTP ${entryRes.status}`,
    };
  }

  const { scriptUrls, inlineScripts, importMap } = extractHtmlEntries(entryRes.text, entryRes.url);

  const queue = [];
  const queued = new Set();
  const enqueue = (href, importType = null) => {
    if (queued.has(href)) return;
    queued.add(href);
    queue.push({ href, importType });
  };

  for (const s of scriptUrls) enqueue(s);
  for (const e of entries) {
    enqueue(new URL(e, entryRes.url).href);
  }

  const modules = new Map();
  const unfetchedBudget = new Set();
  const incompleteReasons = [];

  // Parse any inline <script type="module"> blocks as synthetic entry modules
  for (let idx = 0; idx < inlineScripts.length; idx++) {
    const syntheticId = `${entryRes.url}#inline-module-${idx}`;
    const parsed = parseEsmModule(inlineScripts[idx]);
    if (!parsed.ok) {
      incompleteReasons.push(`unparsable inline module #${idx}: ${parsed.error}`);
      modules.set(syntheticId, { unparsable: true, error: parsed.error, synthetic: true });
      continue;
    }
    modules.set(syntheticId, { ...parsed, unparsable: false, synthetic: true });
    for (const imp of parsed.imports) {
      const r = resolveSpecifier(imp.specifier, entryRes.url, importMap);
      if (r.kind === "url") enqueue(r.url, imp.importType);
      else if (r.kind === "bare") incompleteReasons.push(r.reason);
    }
    for (const reexp of parsed.reexports) {
      const r = resolveSpecifier(reexp.specifier, entryRes.url, importMap);
      if (r.kind === "url") enqueue(r.url, reexp.importType);
      else if (r.kind === "bare") incompleteReasons.push(r.reason);
    }
    for (const star of parsed.starExports) {
      const r = resolveSpecifier(star.specifier, entryRes.url, importMap);
      if (r.kind === "url") enqueue(r.url, star.importType);
      else if (r.kind === "bare") incompleteReasons.push(r.reason);
    }
  }

  let fetchedCount = 0;
  let head = 0;

  while (head < queue.length) {
    const item = queue[head++];
    if (modules.has(item.href)) continue;

    if (fetchedCount >= maxModules) {
      unfetchedBudget.add(item.href);
      continue;
    }
    if (Date.now() >= deadlineMs) {
      return {
        ok: false,
        status: "http_error",
        checked_modules: fetchedCount,
        reason: `timeout after ${timeoutMs}ms while fetching ${formatModulePath(item.href, baseOrigin)}`,
      };
    }

    const res = await fetchWithDeadline(item.href, deadlineMs);
    if (!res.ok) {
      return {
        ok: false,
        status: "http_error",
        checked_modules: fetchedCount,
        reason: `failed to fetch ${formatModulePath(item.href, baseOrigin)}: ${res.error}`,
      };
    }
    if (res.status !== 200) {
      return {
        ok: false,
        status: "http_error",
        checked_modules: fetchedCount,
        reason: `module ${formatModulePath(item.href, baseOrigin)} returned HTTP ${res.status}`,
      };
    }

    fetchedCount++;

    if (item.importType === "json" || res.contentType.toLowerCase().includes("application/json")) {
      modules.set(item.href, {
        unparsable: false,
        imports: [],
        directExports: new Set(["default"]),
        localExports: new Map([["default", "*default*"]]),
        localImports: new Map(),
        indirectExports: new Map(),
        namespaceReexports: new Map(),
        reexports: [],
        starExports: [],
      });
      continue;
    }

    const parsed = parseEsmModule(res.text);
    if (!parsed.ok) {
      incompleteReasons.push(
        `unparsable module ${formatModulePath(item.href, baseOrigin)}: ${parsed.error}`,
      );
      modules.set(item.href, { unparsable: true, error: parsed.error });
      continue;
    }

    modules.set(item.href, { ...parsed, unparsable: false });

    const deps = [
      ...parsed.imports.map((d) => ({ specifier: d.specifier, importType: d.importType })),
      ...parsed.reexports.map((d) => ({ specifier: d.specifier, importType: d.importType })),
      ...parsed.starExports.map((d) => ({ specifier: d.specifier, importType: d.importType })),
    ];
    for (const dep of deps) {
      const r = resolveSpecifier(dep.specifier, item.href, importMap);
      if (r.kind === "url") {
        enqueue(r.url, dep.importType);
      } else if (r.kind === "bare") {
        incompleteReasons.push(`${formatModulePath(item.href, baseOrigin)}: ${r.reason}`);
      }
    }
  }

  if (unfetchedBudget.size > 0) {
    incompleteReasons.push(
      `module budget capped at --max-modules=${maxModules} (${unfetchedBudget.size} module(s) not fetched)`,
    );
  }

  // Resolve exports per ECMA-262 ResolveExport with origin-binding identity & ambiguity detection.
  const exportMemo = new Map();

  const resolveExport = (href, exportName, active = new Set()) => {
    if (unfetchedBudget.has(href)) {
      return { kind: "incomplete", cycle: false };
    }
    const mod = modules.get(href);
    if (!mod || mod.unparsable) {
      return { kind: "incomplete", cycle: false };
    }

    const key = `${href}\0${exportName}`;
    if (active.has(key)) {
      return { kind: "null", cycle: true };
    }
    if (exportMemo.has(key)) {
      return exportMemo.get(key);
    }

    active.add(key);
    const baseHref = href.includes("#inline-module-") ? entryRes.url : href;
    let result = { kind: "null", cycle: false };

    try {
      // 1. Explicit local exports take precedence over star re-exports.
      if (mod.localExports && mod.localExports.has(exportName)) {
        const localName = mod.localExports.get(exportName);
        if (mod.localImports && mod.localImports.has(localName)) {
          const imp = mod.localImports.get(localName);
          const r = resolveSpecifier(imp.specifier, baseHref, importMap);
          if (r.kind === "bare") {
            result = { kind: "incomplete", cycle: false };
          } else if (r.kind !== "url") {
            result = { kind: "null", cycle: false };
          } else if (imp.imported === "*") {
            result = { kind: "binding", module: r.url, name: "*namespace*", cycle: false };
          } else {
            result = resolveExport(r.url, imp.imported, active);
          }
        } else {
          result = { kind: "binding", module: href, name: localName, cycle: false };
        }
        return result;
      }

      // 2. Explicit namespace re-export (`export * as ns from "./m.js"`).
      if (mod.namespaceReexports && mod.namespaceReexports.has(exportName)) {
        const ns = mod.namespaceReexports.get(exportName);
        const r = resolveSpecifier(ns.specifier, baseHref, importMap);
        if (r.kind === "url") {
          result = { kind: "binding", module: r.url, name: "*namespace*", cycle: false };
        } else {
          result = { kind: "binding", module: href, name: exportName, cycle: false };
        }
        return result;
      }

      // 3. Explicit named re-export (`export { a as b } from "./m.js"`) shadows `export *`.
      if (mod.indirectExports && mod.indirectExports.has(exportName)) {
        const ind = mod.indirectExports.get(exportName);
        const r = resolveSpecifier(ind.specifier, baseHref, importMap);
        if (r.kind === "bare") {
          result = { kind: "incomplete", cycle: false };
        } else if (r.kind !== "url") {
          result = { kind: "null", cycle: false };
        } else {
          result = resolveExport(r.url, ind.imported, active);
        }
        return result;
      }

      // 4. Per ECMA-262, bare `export * from "..."` never re-exports `"default"`.
      if (exportName === "default") {
        result = { kind: "null", cycle: false };
        return result;
      }

      // 5. Star re-exports: identical origin `(module, name)` diamond is valid; distinct origins are ambiguous.
      let starResolution = null;
      let sawIncomplete = false;
      let sawCycle = false;

      for (const star of mod.starExports) {
        const r = resolveSpecifier(star.specifier, baseHref, importMap);
        if (r.kind === "bare") {
          sawIncomplete = true;
          continue;
        }
        if (r.kind !== "url") continue;

        const sub = resolveExport(r.url, exportName, active);
        if (sub.cycle) sawCycle = true;
        if (sub.kind === "ambiguous") {
          result = { kind: "ambiguous", origins: sub.origins, cycle: sawCycle };
          return result;
        }
        if (sub.kind === "incomplete") {
          sawIncomplete = true;
          continue;
        }
        if (sub.kind === "binding") {
          if (starResolution === null) {
            starResolution = { module: sub.module, name: sub.name };
          } else if (starResolution.module !== sub.module || starResolution.name !== sub.name) {
            result = {
              kind: "ambiguous",
              origins: [starResolution, { module: sub.module, name: sub.name }],
              cycle: sawCycle,
            };
            return result;
          }
        }
      }

      if (starResolution !== null) {
        result = {
          kind: "binding",
          module: starResolution.module,
          name: starResolution.name,
          cycle: sawCycle,
        };
      } else if (sawIncomplete) {
        result = { kind: "incomplete", cycle: sawCycle };
      } else {
        result = { kind: "null", cycle: sawCycle };
      }
      return result;
    } finally {
      active.delete(key);
      if (!result.cycle) {
        exportMemo.set(key, result);
      }
    }
  };

  const missingExports = [];
  const ambiguousExports = [];
  const seenMissing = new Set();
  const MAX_MISSING = 50;

  const checkLink = (importerHref, specifier, exportName) => {
    if (exportName === "*") return;
    const baseHref = importerHref.includes("#inline-module-") ? entryRes.url : importerHref;
    const r = resolveSpecifier(specifier, baseHref, importMap);
    if (r.kind !== "url") return;

    if (unfetchedBudget.has(r.url)) {
      return; // Budget-capped target -> incomplete, never false broken_export
    }
    const targetMod = modules.get(r.url);
    if (!targetMod || targetMod.unparsable) {
      return; // Unparsable target -> incomplete, never false broken_export
    }

    const resolved = resolveExport(r.url, exportName);
    if (resolved.kind === "binding") return;
    if (resolved.kind === "incomplete") return; // Star-reexport target was truncated/unparsable -> incomplete

    const importerLabel = formatModulePath(importerHref, baseOrigin);
    const specifierLabel = formatModulePath(r.url, baseOrigin);
    const dedupeKey = `${importerLabel}\0${specifierLabel}\0${exportName}\0${resolved.kind}`;
    if (seenMissing.has(dedupeKey)) return;
    seenMissing.add(dedupeKey);
    if (missingExports.length < MAX_MISSING) {
      if (resolved.kind === "ambiguous") {
        const origins = (resolved.origins || []).map((o) => ({
          module: formatModulePath(o.module, baseOrigin),
          name: o.name,
        }));
        const entry = {
          importer: importerLabel,
          specifier: specifierLabel,
          export_name: exportName,
          reason: "ambiguous",
          origins,
        };
        missingExports.push(entry);
        ambiguousExports.push(entry);
      } else {
        missingExports.push({
          importer: importerLabel,
          specifier: specifierLabel,
          export_name: exportName,
        });
      }
    }
  };

  for (const [href, mod] of modules.entries()) {
    if (mod.unparsable) continue;
    for (const imp of mod.imports) {
      for (const b of imp.bindings) {
        checkLink(href, imp.specifier, b.imported);
      }
    }
    for (const reexp of mod.reexports) {
      checkLink(href, reexp.specifier, reexp.imported);
    }
  }

  if (missingExports.length > 0) {
    const out = {
      ok: false,
      status: "broken_export",
      checked_modules: fetchedCount,
      missing_exports: missingExports,
    };
    if (ambiguousExports.length > 0) {
      const first = ambiguousExports[0];
      out.ambiguous_exports = ambiguousExports;
      out.reason = `ambiguous star re-export '${first.export_name}' in ${first.specifier} imported by ${first.importer}`;
    }
    return out;
  }

  if (incompleteReasons.length > 0) {
    return {
      ok: Boolean(allowIncomplete),
      status: "incomplete",
      checked_modules: fetchedCount,
      reason: incompleteReasons[0],
    };
  }

  return {
    ok: true,
    status: "ready",
    checked_modules: fetchedCount,
  };
}

function parseCliArgs(argv) {
  const opts = {
    url: "",
    entries: [],
    maxModules: 256,
    timeoutMs: 5000,
    allowIncomplete: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    switch (arg) {
      case "--url":
        opts.url = argv[++i] || "";
        break;
      case "--entry":
        opts.entries.push(argv[++i] || "");
        break;
      case "--max-modules":
        opts.maxModules = Number.parseInt(argv[++i] || "", 10);
        break;
      case "--timeout-ms":
        opts.timeoutMs = Number.parseInt(argv[++i] || "", 10);
        break;
      case "--allow-incomplete":
        opts.allowIncomplete = true;
        break;
      case "-h":
      case "--help":
        opts.help = true;
        break;
      default:
        throw new Error(`unknown argument: ${arg}`);
    }
  }
  return opts;
}

async function main() {
  let opts;
  try {
    opts = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`${err.message}\n`);
    process.exit(2);
  }
  if (opts.help || !opts.url) {
    process.stderr.write(
      "usage: esm-verify.mjs --url <http-url> [--entry <path>] [--max-modules 256] [--timeout-ms 5000] [--allow-incomplete]\n",
    );
    process.exit(opts.help ? 0 : 2);
  }
  if (!Number.isFinite(opts.maxModules) || opts.maxModules <= 0) {
    process.stderr.write("--max-modules must be a positive integer\n");
    process.exit(2);
  }
  if (!Number.isFinite(opts.timeoutMs) || opts.timeoutMs <= 0) {
    process.stderr.write("--timeout-ms must be a positive integer\n");
    process.exit(2);
  }

  const result = await verifyEsmGraph(opts);
  process.stdout.write(`${JSON.stringify(result)}\n`);
  if (result.status === "ready") {
    process.exit(0);
  }
  if (result.status === "incomplete") {
    process.exit(opts.allowIncomplete ? 0 : 2);
  }
  process.exit(1);
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  main();
}
