// Predictive echo (mosh-like) for SSH terminals on slow links: typed characters are shown at once in an overlay
// over the terminal, then reconciled with what the server actually echoes. The overlay never enters the xterm
// buffer, so rolling a prediction back is just removing it — no double characters, nothing in the scrollback.
//
// Safety rules, in order:
// - A pane starts in "learning": the first characters typed on a line are not shown, they only probe whether the
//   server echoes them back plainly. Only a plain echo enables prediction ("plain" mode). A password prompt never
//   echoes, so it never leaves learning and its characters are never shown.
// - Enter and every control character (arrows, Tab, Ctrl+C…) return the pane to learning, so the next line — which
//   may be a password prompt — is probed again. Predictions already shown stay until the echo confirms them.
//   Server output that arrives while nothing is predicted does the same: a command the application itself sent
//   (a start action, a broadcast to another pane) may end at a password prompt the predictor never saw typed.
// - Only printable, single-width characters are predicted, and only at the end of the line (the caller checks the
//   cells after the cursor are blank and there is room before the last column). Backspace is predicted as an
//   erasure. Nothing is predicted in the alternate screen (vim, top…): the caller clears the predictor there.
// - Server output that does not start with the expected echo rolls the predictions back and returns to learning.
//   Repeated mismatches (a shell that redraws the line, syntax highlighting…) suspend prediction for the session.
// - Unconfirmed predictions expire after PREDICTION_TIMEOUT_MS and roll back.

/** how long a prediction (or a probe) waits for the server's echo before rolling back */
export const PREDICTION_TIMEOUT_MS = 2000
/** mismatches in a row after which prediction suspends itself for the session */
const MAX_MISMATCHES = 4
/** predictions kept at once; typing faster than the echo beyond this is simply not predicted */
const MAX_PENDING = 64
/** the longest chunk of typed text predicted (or probed) at once; longer is a paste, never predicted */
const MAX_CHUNK = 16

/** what the server is expected to echo for a predicted backspace, longest first */
const ERASE_ECHOES = ['\b \b', '\x1b[D \x1b[D', '\b\x1b[K', '\x1b[D\x1b[P', '\b', '\x1b[D']

export type EchoMode = 'learning' | 'plain' | 'suspended'

type Op = { kind: 'char'; ch: string; at: number } | { kind: 'erase'; at: number }

/** a cell of the overlay, at `offset` columns from the real cursor; empty text blanks the cell under it */
export interface PredictionCell {
  offset: number
  text: string
}

/**
 * A character that can be predicted: printable, one code point, one column wide. Wide scripts (CJK, emoji),
 * combining marks and right-to-left text are left to the server's echo.
 */
export function isPredictableChar(ch: string): boolean {
  const cp = ch.codePointAt(0) ?? 0
  return [...ch].length === 1 && cp >= 0x20 && cp !== 0x7f && cp < 0x2e80 && !/[\p{M}\p{C}]/u.test(ch)
}

const isBackspace = (data: string): boolean => data === '\x7f' || data === '\b'

/** the echo of a predicted character at the head of the output, if it is there */
const charEcho = (ch: string, data: string): string | null => (data.startsWith(ch) ? ch : null)

export class Predictor {
  mode: EchoMode = 'learning'
  private pending: Op[] = []
  /** the echo expected while learning (not shown); null when not probing */
  private probe: string | null = null
  private probeAt = 0
  private mismatches = 0

  get hasPending(): boolean {
    return this.pending.length > 0
  }

  /** where the cursor would be, in columns from the real cursor, once every prediction is confirmed */
  get cursorOffset(): number {
    return this.pending.reduce((offset, op) => offset + (op.kind === 'char' ? 1 : -1), 0)
  }

  /** the overlay to draw: the predicted cells and the predicted cursor, relative to the real cursor */
  view(): { cells: PredictionCell[]; cursorOffset: number } {
    const byOffset = new Map<number, string>()
    let offset = 0
    for (const op of this.pending) {
      if (op.kind === 'char') byOffset.set(offset++, op.ch)
      else byOffset.set(--offset, '')
    }
    const cells = [...byOffset].map(([cellOffset, text]) => ({ offset: cellOffset, text }))
    cells.sort((a, b) => a.offset - b.offset)
    return { cells, cursorOffset: offset }
  }

  /**
   * What was typed. `room` is how many more characters fit before the last column (0: predict nothing, the line
   * would wrap or the cursor is not at its end); `canErase` says a backspace has a character to erase.
   * Returns whether the overlay changed.
   */
  feedInput(data: string, now: number, room: number, canErase: boolean): boolean {
    if (this.mode === 'suspended') return false
    if (isBackspace(data)) return this.feedBackspace(now, canErase)
    const chars = [...data]
    if (chars.length > MAX_CHUNK || !chars.every(isPredictableChar)) {
      // Enter, arrows, Tab, control characters, pastes: the next line is probed again; what is already shown
      // stays until its echo arrives (or the timeout), so pressing Enter does not blank the typed command.
      this.probe = null
      this.mode = 'learning'
      return false
    }
    if (this.mode === 'plain') return this.feedPlain(chars, now, room)
    // Learning: probe the echo, showing nothing. While earlier predictions are still draining, or when the
    // cursor is not at the end of the line (the echo would not be plain), do not probe at all.
    if (this.pending.length > 0 || room <= 0) return false
    if (this.probe !== null && this.probe.length + data.length > MAX_PENDING) {
      this.probe = null
      return false
    }
    this.probe = (this.probe ?? '') + data
    this.probeAt = now
    return false
  }

  private feedPlain(chars: string[], now: number, room: number): boolean {
    if (chars.length > room || this.pending.length + chars.length > MAX_PENDING) {
      // A character that cannot be predicted (the line is full, or the echo is far behind) would leave every
      // later prediction one column early: drop them all and probe again instead of skipping it.
      return this.clear()
    }
    for (const ch of chars) this.pending.push({ kind: 'char', ch, at: now })
    return true
  }

  private feedBackspace(now: number, canErase: boolean): boolean {
    if (this.mode === 'plain') {
      if (!canErase || this.pending.length >= MAX_PENDING) return false
      // The erasure is queued as an expectation even over a still-unconfirmed character: the server echoes the
      // character first, then the erasure, and the overlay follows both.
      this.pending.push({ kind: 'erase', at: now })
      return true
    }
    // Learning: a backspace probes like a character, expecting an erasure echo (empty probe = erasure expected).
    if (this.pending.length > 0 || !canErase || this.probe !== null) return false
    this.probe = ''
    this.probeAt = now
    return false
  }

  /** What the server sent. Returns whether the overlay changed. The data itself is always written to the screen. */
  feedOutput(data: string): boolean {
    if (this.pending.length > 0) return this.confirmPending(data)
    if (data === '') return false
    if (this.probe === null) {
      // Output nobody predicted: whatever the server is doing now, the next line is probed again before
      // anything is shown (it may be a password prompt after a command the application sent itself).
      if (this.mode === 'plain') this.mode = 'learning'
      return false
    }
    if (this.probe === '') {
      // an erasure was probed
      if (ERASE_ECHOES.some(echo => data.startsWith(echo))) return this.learned()
      return this.mismatch()
    }
    if (data.startsWith(this.probe)) return this.learned()
    // the echo may arrive in pieces
    if (this.probe.startsWith(data)) {
      this.probe = this.probe.slice(data.length)
      return false
    }
    return this.mismatch()
  }

  private confirmPending(data: string): boolean {
    let rest = data
    let confirmed = 0
    while (this.pending.length > 0 && rest !== '') {
      const op = this.pending[0] as Op
      const echo = op.kind === 'char' ? charEcho(op.ch, rest) : ERASE_ECHOES.find(e => rest.startsWith(e))
      if (!echo) break
      rest = rest.slice(echo.length)
      this.pending.shift()
      confirmed++
    }
    if (confirmed > 0) this.mismatches = 0
    if (rest !== '' && this.pending.length > 0) {
      // Output that is not the expected echo: roll back what is still shown and probe the next line again.
      // (Output after every prediction was confirmed is ordinary output and changes nothing.)
      this.pending = []
      this.probe = null
      if (this.mode === 'plain') this.mode = 'learning'
      this.countMismatch()
      return true
    }
    return confirmed > 0
  }

  private learned(): boolean {
    this.probe = null
    this.mode = 'plain'
    this.mismatches = 0
    return false
  }

  private mismatch(): boolean {
    this.probe = null
    this.countMismatch()
    return false
  }

  private countMismatch(): void {
    if (++this.mismatches >= MAX_MISMATCHES) {
      this.mode = 'suspended'
      this.pending = []
      this.probe = null
    }
  }

  /** Rolls back predictions (and drops a probe) the server has not confirmed in time. Returns whether it changed. */
  expire(now: number): boolean {
    if (this.probe !== null && now - this.probeAt >= PREDICTION_TIMEOUT_MS) this.probe = null
    const oldest = this.pending[0]
    if (!oldest || now - oldest.at < PREDICTION_TIMEOUT_MS) return false
    this.pending = []
    if (this.mode === 'plain') this.mode = 'learning'
    return true
  }

  /** Whether anything is waiting for an echo (the caller arms the expiry timer while this holds). */
  get waiting(): boolean {
    return this.pending.length > 0 || this.probe !== null
  }

  /** when the oldest thing waiting for an echo expires; null when nothing waits */
  deadline(): number | null {
    const times = [this.pending[0]?.at, this.probe === null ? undefined : this.probeAt].filter(
      (at): at is number => at !== undefined,
    )
    return times.length > 0 ? Math.min(...times) + PREDICTION_TIMEOUT_MS : null
  }

  /** Drops what is shown and probed (alternate screen, broadcasting, the setting turned off); suspension stays. */
  clear(): boolean {
    const changed = this.pending.length > 0
    this.pending = []
    this.probe = null
    if (this.mode === 'plain') this.mode = 'learning'
    return changed
  }

  /** A new session (or the setting turned back on): prediction starts over, suspension included. */
  reset(): void {
    this.pending = []
    this.probe = null
    this.mismatches = 0
    this.mode = 'learning'
  }
}
