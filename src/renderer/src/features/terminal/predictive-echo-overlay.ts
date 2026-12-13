// The overlay of predictive echo: the characters a Predictor (predictive-echo.ts) expects the server to echo,
// drawn over the cells after the real cursor until the echo confirms them or they roll back. The overlay is a
// plain div inside the xterm screen; it never enters the terminal buffer.
import type { Terminal } from '@xterm/xterm'
import type { Predictor } from './predictive-echo'

/** the part of a terminal pane the overlay needs (TerminalPane of terminal-dock.ts) */
export interface PredictionPane {
  kind: string
  connected: boolean
  term: Terminal
  predictor: Predictor
  input: { reliable: boolean; text: string }
}

const overlays = new WeakMap<PredictionPane, HTMLElement>()
const timers = new WeakMap<PredictionPane, number>()

export function hidePrediction(pane: PredictionPane): void {
  overlays.get(pane)?.remove()
  overlays.delete(pane)
}

function ensureOverlay(pane: PredictionPane, screen: HTMLElement): HTMLElement {
  let overlay = overlays.get(pane)
  if (!overlay || overlay.parentElement !== screen) {
    overlay?.remove()
    overlay = document.createElement('div')
    overlay.className = 'term-prediction'
    screen.appendChild(overlay)
    overlays.set(pane, overlay)
  }
  return overlay
}

interface CellBox {
  left: number
  top: number
  width: number
  height: number
}

function cellSpan(text: string, cursor: boolean, box: CellBox): HTMLElement {
  const span = document.createElement('span')
  span.className = cursor ? 'term-prediction-cursor' : 'term-prediction-cell'
  span.textContent = text || ' '
  span.style.left = `${box.left}px`
  span.style.top = `${box.top}px`
  span.style.width = `${box.width}px`
  span.style.height = `${box.height}px`
  return span
}

interface Geometry {
  screen: HTMLElement
  row: number
  cellWidth: number
  cellHeight: number
}

/** where the overlay goes, or null when it must stay hidden (nothing predicted, full-screen program, scrolled away) */
function geometryOf(pane: PredictionPane): Geometry | null {
  const { term, predictor } = pane
  const screen = term.element?.querySelector<HTMLElement>('.xterm-screen')
  const buffer = term.buffer.active
  if (!predictor.hasPending || !screen || buffer.type === 'alternate') return null
  const row = buffer.baseY + buffer.cursorY - buffer.viewportY
  const cellWidth = screen.clientWidth / term.cols
  const cellHeight = screen.clientHeight / term.rows
  if (row < 0 || row >= term.rows || !cellWidth || !cellHeight) return null
  return { screen, row, cellWidth, cellHeight }
}

/** Draws the predicted characters over the cells after the real cursor (which they cover), with a predicted cursor. */
export function renderPrediction(pane: PredictionPane): void {
  const { term, predictor } = pane
  const buffer = term.buffer.active
  const geometry = geometryOf(pane)
  if (!geometry) return hidePrediction(pane)
  const { screen, row, cellWidth, cellHeight } = geometry
  const overlay = ensureOverlay(pane, screen)
  overlay.style.fontFamily = String(term.options.fontFamily ?? '')
  overlay.style.fontSize = `${term.options.fontSize ?? 13}px`
  overlay.style.lineHeight = `${cellHeight}px`
  const { cells, cursorOffset } = predictor.view()
  const byOffset = new Map(cells.map(cell => [cell.offset, cell.text]))
  if (!byOffset.has(0)) byOffset.set(0, '') // cover the real cursor
  if (!byOffset.has(cursorOffset)) byOffset.set(cursorOffset, '')
  overlay.replaceChildren(
    ...[...byOffset]
      .sort(([a], [b]) => a - b)
      .map(([offset, text]) =>
        cellSpan(text, offset === cursorOffset, {
          left: (buffer.cursorX + offset) * cellWidth,
          top: row * cellHeight,
          width: cellWidth,
          height: cellHeight,
        }),
      ),
  )
}

/** arms the rollback of predictions the server does not confirm in time */
export function armPredictionTimer(pane: PredictionPane): void {
  window.clearTimeout(timers.get(pane))
  const deadline = pane.predictor.deadline()
  if (deadline === null) return
  // from the oldest unconfirmed prediction, so typing on a link that never echoes cannot keep them alive
  const delay = Math.max(0, deadline - Date.now()) + 50
  timers.set(
    pane,
    window.setTimeout(() => {
      if (pane.predictor.expire(Date.now())) renderPrediction(pane)
      armPredictionTimer(pane)
    }, delay),
  )
}

export function stopPredictionTimer(pane: PredictionPane): void {
  window.clearTimeout(timers.get(pane))
  timers.delete(pane)
}

/** how many more characters fit at the end of the cursor's line before the last column; 0 away from its end */
function roomAtLineEnd(pane: PredictionPane): number {
  const { term, predictor } = pane
  const buffer = term.buffer.active
  const line = buffer.getLine(buffer.baseY + buffer.cursorY)
  if (!line || buffer.viewportY !== buffer.baseY) return 0
  for (let x = buffer.cursorX; x < term.cols; x++) {
    const chars = line.getCell(x)?.getChars() ?? ''
    if (chars && chars !== ' ') return 0
  }
  return term.cols - 1 - buffer.cursorX - predictor.cursorOffset
}

/**
 * Feeds what is typed to the predictor: SSH panes only (a local shell echoes at once), never while broadcasting,
 * never in a full-screen program, and only at the end of the line with room before the last column.
 */
export function feedPredictionInput(pane: PredictionPane, broadcast: boolean, enabled: boolean, data: string): void {
  const { predictor, term } = pane
  const allowed =
    pane.kind === 'ssh' && pane.connected && !broadcast && enabled && term.buffer.active.type !== 'alternate'
  if (!allowed) {
    if (predictor.clear()) hidePrediction(pane)
    return
  }
  // a backspace erases a predicted character, or one of the line being typed (never the prompt)
  const canErase =
    term.buffer.active.cursorX + predictor.cursorOffset > 0 &&
    (predictor.cursorOffset > 0 || (pane.input.reliable && pane.input.text.length > 0))
  if (predictor.feedInput(data, Date.now(), roomAtLineEnd(pane), canErase)) renderPrediction(pane)
  armPredictionTimer(pane)
}
