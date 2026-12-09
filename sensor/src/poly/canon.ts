/**
 * Canonical payload JSON (the input of the VM token, architecture 16.3). Defined precisely so the JS sensor and the Go edge agree byte for byte:
 *  - object keys sorted by UTF-16 code units (JavaScript default sort), no whitespace, `undefined` members omitted;
 *  - numbers: the shortest round-trip decimal of `String(n)` (the payload only holds finite numbers; the edge keeps the literal the sensor sent);
 *  - strings: JSON.stringify escaping (`"`, `\`, `\b \f \n \r \t`, other < 0x20 as `\u00xx` lowercase), everything else raw UTF-8;
 *    unpaired surrogates become U+FFFD first (what Go's decoder produces for them);
 *  - arrays in order, `true`/`false`/`null` literally. The token member `vm` is NOT part of the canonical form (it is added after hashing).
 */
export function canonical(v: unknown): string {
  switch (typeof v) {
    case "string":
      return str(v);
    case "number":
      return Number.isFinite(v) ? String(v) : "null";
    case "boolean":
      return v ? "true" : "false";
    case "object": {
      if (v === null) return "null";
      if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
      const o = v as Record<string, unknown>;
      const parts: string[] = [];
      for (const k of Object.keys(o).sort()) if (o[k] !== undefined) parts.push(str(k) + ":" + canonical(o[k]));
      return "{" + parts.join(",") + "}";
    }
    default:
      return "null";
  }
}

function str(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length && (s.charCodeAt(i + 1) & 0xfc00) === 0xdc00) {
      out += s.charAt(i) + s.charAt(i + 1);
      i++;
    } else if (c >= 0xd800 && c <= 0xdfff) out += "\ufffd";
    else if (c === 34) out += '\\"';
    else if (c === 92) out += "\\\\";
    else if (c === 8) out += "\\b";
    else if (c === 12) out += "\\f";
    else if (c === 10) out += "\\n";
    else if (c === 13) out += "\\r";
    else if (c === 9) out += "\\t";
    else if (c < 32) out += "\\u00" + (c < 16 ? "0" : "") + c.toString(16);
    else out += s[i];
  }
  return '"' + out + '"';
}
