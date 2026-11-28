import { type ReactNode, useEffect, useRef, useState } from "react";
import { Bot, TriangleAlert } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import type { Pki } from "@/lib/api";
import { t } from "@/lib/text";

/** Something that cannot be undone, or that a program asks for and only
 *  the person can agree to, and so is asked about first. */
export interface Confirmation {
  title: string;
  /** What it is done to: the names of a certificate, the name of a CA,
   *  the folder a workspace goes into. */
  subject: string;
  /** What it is done with, where that is more than a line: shown above
   *  what it means. */
  detail?: ReactNode;
  /** What it means, in a sentence or two. */
  body: string;
  /** Something to keep in mind about it, in smaller print. */
  footnote?: string;
  /** The word on the button that does it. */
  confirm: string;
  /** Nothing is destroyed by it, so the button that does it is an
   *  ordinary one and not a red one. */
  plain?: boolean;
  /** Does it, and resolves to the workspace as it is afterwards. */
  run: () => Promise<Pki>;
  /** The program that asks for it on the person's behalf, if one does,
   *  and the id of its request. */
  from?: string;
  requestId?: string;
  /** Called once it is done, or once the question is put away undone:
   *  then with why it could not be done, where it was agreed to and
   *  failed. Whoever asked is not to take that for a no. */
  onSettled?: (done: boolean, failure?: string) => void;
}

interface Props {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Kept while the dialog fades out, so its words do not change. */
  asked: Confirmation | null;
  /** Called with the workspace as it is afterwards. */
  onDone: (pki: Pki) => void;
  /** Told when it starts doing what was confirmed, and when that is over.
   *  In between, the question is not one to take away any more. */
  onBusy?: (busy: boolean) => void;
}

/**
 * Asks before something that cannot be undone and needs no YubiKey:
 * revoking a certificate, deleting one from the list, revoking an issuing
 * CA that was replaced.
 */
export function ConfirmDialog({ open, onOpenChange, asked, onDone, onBusy }: Props) {
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (open) setError(null);
  }, [open, asked]);
  // The question that is up at this moment, for an answer that comes
  // after a wait to find out whether it is still the one it belongs to.
  const shown = useRef<Confirmation | null>(null);
  shown.current = open ? asked : null;
  // Whoever asked is told how it ended, once. It is kept by question: what
  // became of one is never taken for the answer to another.
  const settled = useRef(new WeakSet<Confirmation>());
  const settle = (question: Confirmation, done: boolean, failure?: string) => {
    if (settled.current.has(question)) return;
    settled.current.add(question);
    question.onSettled?.(done, failure);
  };
  // Once it is being done, there is nothing left to say no to. Putting
  // the question away then would tell a program that asked "declined"
  // about something that goes on and is done a moment later.
  const close = () => {
    if (busy) return;
    // Put away after it was agreed to and failed, it was not turned down:
    // it failed, and that is what whoever asked is told.
    if (asked) settle(asked, false, error ?? undefined);
    onOpenChange(false);
  };

  async function confirm() {
    if (!asked || busy) return;
    const question = asked;
    setBusy(true);
    onBusy?.(true);
    try {
      onDone(await question.run());
      settle(question, true);
      if (shown.current === question) onOpenChange(false);
    } catch (reason) {
      if (shown.current === question) setError(String(reason));
    } finally {
      setBusy(false);
      onBusy?.(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={(next) => (next ? onOpenChange(true) : close())}>
      {/* A click beside the dialog is not an answer. It is easily made by
          accident, as when bringing the window to the front, and a program
          that asked would be told that the person said no. */}
      {/* Nor is a key pressed without looking. The dialog itself takes the
          keyboard, not one of its buttons: Return and Space then answer
          nothing, where they would have pressed Cancel for a person who
          meant yes, or the red button for one who was typing elsewhere
          when a program's question came up. */}
      {/* No taller than the window: with many names, the buttons stay
          within reach by scrolling. */}
      <DialogContent
        className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-[calc(28rem+6px)]"
        showCloseButton={!busy}
        onInteractOutside={(event) => event.preventDefault()}
        onOpenAutoFocus={(event) => {
          event.preventDefault();
          (event.currentTarget as HTMLElement | null)?.focus();
        }}
      >
        <DialogHeader>
          <DialogTitle>{asked?.title}</DialogTitle>
          {/* A path has no spaces to break at. */}
          <DialogDescription className="wrap-anywhere">{asked?.subject}</DialogDescription>
        </DialogHeader>
        {asked?.from && (
          <p className="flex items-start gap-2 rounded-md border border-primary/30 bg-primary/5 px-3 py-2 text-sm">
            <Bot className="mt-0.5 size-4 shrink-0 text-primary" />
            <span>
              <span className="font-medium">{t.agent.asks(asked.from)}</span> {t.agent.checkDelete}
            </span>
          </p>
        )}
        {asked?.detail}
        <p className="text-sm text-muted-foreground">{asked?.body}</p>
        {asked?.footnote && <p className="text-xs text-muted-foreground">{asked.footnote}</p>}
        {error && (
          <p className="flex items-start gap-2 rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">
            <TriangleAlert className="mt-0.5 size-4 shrink-0" />
            {error}
          </p>
        )}
        <DialogFooter>
          <Button variant="ghost" className="mr-auto" disabled={busy} onClick={close}>
            {t.cancel}
          </Button>
          <Button
            variant={asked?.plain ? "default" : "destructive"}
            disabled={busy}
            onClick={() => void confirm()}
          >
            {asked?.confirm}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
