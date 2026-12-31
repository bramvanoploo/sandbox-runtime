/**
 * Conventional 128+signum exit codes for the signals the CLI forwards to
 * the child after its own SIGINT/SIGTERM. Any other signal maps to 1.
 */
export const SIGNAL_EXIT: Partial<Record<NodeJS.Signals, number>> = {
  SIGINT: 130,
  SIGTERM: 143,
}

/**
 * Map a child `'exit'` event to the CLI's own process exit code.
 *
 * Exit 0 only when the child died from the exact signal the CLI forwarded
 * after receiving SIGINT/SIGTERM itself — that is a graceful parent
 * shutdown. A different signal (including a SIGKILL that arrives before the
 * force-kill timer takes over) or a signal the child died from on its own
 * uses the conventional code, so it never looks like success.
 */
export function mapChildExitToProcessExit(
  code: number | null,
  signal: NodeJS.Signals | null,
  parentSignal: NodeJS.Signals | null,
): number {
  if (!signal) return code ?? 0
  if (parentSignal && signal === parentSignal) return 0
  return SIGNAL_EXIT[signal] ?? 1
}
