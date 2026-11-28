import { useEffect, useRef } from "react";

/**
 * Calls `forget` once a dialog has closed and faded out, so that what was
 * typed into it, a PIN or a password, is not kept until it opens again.
 * The dialog keeps its words while it fades, so this waits for that.
 */
export function useForgetOnClose(open: boolean, forget: () => void) {
  const latest = useRef(forget);
  latest.current = forget;
  useEffect(() => {
    if (open) return;
    const timer = window.setTimeout(() => latest.current(), 300);
    return () => window.clearTimeout(timer);
  }, [open]);
}
