"use client";

import { downloadText } from "@/lib/download";
import { CopyButton } from "./CopyButton";
import { Alert, Button } from "./ui";

/** Recovery codes, shown exactly once with copy and download. */
export function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  return (
    <div className="space-y-4" data-testid="recovery-codes">
      <Alert tone="warn">Save these recovery codes now. They are shown only once. Each code signs you in once if you lose your authenticator.</Alert>
      <ul className="grid grid-cols-1 gap-2 sm:grid-cols-2" aria-label="Recovery codes">
        {codes.map((c) => (
          <li key={c} className="rounded-md bg-surface2 px-3 py-2 font-mono text-sm tracking-wide text-fg">
            {c}
          </li>
        ))}
      </ul>
      <div className="flex flex-wrap items-center gap-2">
        <CopyButton text={codes.join("\n")} label="Copy all codes" />
        <Button size="sm" onClick={() => downloadText("antibot-recovery-codes.txt", `ANTIBOT recovery codes\n\n${codes.join("\n")}\n`)}>
          Download .txt
        </Button>
        <Button variant="primary" size="sm" className="ml-auto" onClick={onDone}>
          I have saved them
        </Button>
      </div>
    </div>
  );
}
