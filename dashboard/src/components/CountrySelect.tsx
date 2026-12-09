"use client";

import { useId, useState } from "react";
import { COUNTRY_CODES } from "@/lib/countries";
import { countryName } from "@/lib/format";
import { validateCountryCode } from "@/lib/validation";

/** Multi-select of ISO country codes: chips plus a type-ahead input (datalist). */
export function CountrySelect({ value, onChange, label, invalid, id }: { value: string[]; onChange: (v: string[]) => void; label: string; invalid?: boolean; id?: string }) {
  const [text, setText] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const listId = useId();

  function commit(raw: string) {
    const code = raw.trim().toUpperCase().slice(0, 2);
    if (!code) return;
    if (!validateCountryCode(code)) return setErr("Use a two-letter country code, for example CH");
    setErr(null);
    if (!value.includes(code)) onChange([...value, code]);
    setText("");
  }

  return (
    <div>
      <div className={`flex min-h-9 flex-wrap items-center gap-1.5 rounded-md border bg-surface px-2 py-1 ${invalid || err ? "border-danger" : "border-linestrong"}`}>
        {value.map((c) => (
          <span key={c} className="inline-flex items-center gap-1 rounded bg-surface2 py-0.5 pl-2 pr-1 text-xs font-medium text-fg">
            {c}
            <button type="button" aria-label={`Remove ${countryName(c)}`} onClick={() => onChange(value.filter((x) => x !== c))} className="rounded px-1 text-muted hover:text-fg">
              x
            </button>
          </span>
        ))}
        <input
          id={id}
          aria-label={label}
          aria-invalid={invalid || !!err}
          list={listId}
          value={text}
          placeholder={value.length ? "" : "Add country (CH, US ...)"}
          onChange={(e) => {
            const v = e.target.value;
            setText(v);
            setErr(null);
            if (/^[A-Za-z]{2}$/.test(v) && (COUNTRY_CODES as readonly string[]).includes(v.toUpperCase())) commit(v);
          }}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === "," || e.key === " ") {
              e.preventDefault();
              commit(text);
            } else if (e.key === "Backspace" && !text && value.length) onChange(value.slice(0, -1));
          }}
          onBlur={() => text && commit(text)}
          className="min-w-24 flex-1 bg-transparent px-1 py-1 text-sm text-fg outline-none placeholder:text-muted"
        />
        <datalist id={listId}>
          {COUNTRY_CODES.filter((c) => !value.includes(c)).map((c) => (
            <option key={c} value={c}>
              {countryName(c)}
            </option>
          ))}
        </datalist>
      </div>
      {err && (
        <p role="alert" className="mt-1 text-xs text-danger">
          {err}
        </p>
      )}
    </div>
  );
}
