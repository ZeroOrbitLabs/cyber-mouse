// Predictive echo: characters are shown only after the server proved it echoes plainly, reconciled with its echo,
// and rolled back when the echo differs, never comes, or a full-screen program takes over.
import { describe, expect, it } from 'vitest'
import {
  isPredictableChar,
  PREDICTION_TIMEOUT_MS,
  Predictor,
} from '../../../src/renderer/src/features/terminal/predictive-echo'

const ROOM = 40
/** a predictor that has proved plain echo on this line */
function plain(): Predictor {
  const predictor = new Predictor()
  predictor.feedInput('l', 0, ROOM, false)
  predictor.feedOutput('l')
  expect(predictor.mode).toBe('plain')
  return predictor
}

describe('isPredictableChar', () => {
  it('accepts printable single-width characters', () => {
    for (const ch of ['a', 'Z', '0', ' ', '-', '/', 'é', 'Ж', 'λ']) expect(isPredictableChar(ch)).toBe(true)
  })

  it('rejects control, wide, combining and emoji characters', () => {
    for (const ch of ['\r', '\t', '\x1b', '\x7f', '中', 'あ', '한', '😀', '́']) expect(isPredictableChar(ch)).toBe(false)
  })
})

describe('Predictor learning', () => {
  it('shows nothing until the server echoes plainly, then predicts', () => {
    const predictor = new Predictor()
    expect(predictor.feedInput('l', 0, ROOM, false)).toBe(false)
    expect(predictor.hasPending).toBe(false)
    predictor.feedOutput('l')
    expect(predictor.mode).toBe('plain')
    expect(predictor.feedInput('s', 10, ROOM, true)).toBe(true)
    expect(predictor.view()).toEqual({ cells: [{ offset: 0, text: 's' }], cursorOffset: 1 })
  })

  it('never predicts a password: no echo, no prediction, probe expires', () => {
    const predictor = new Predictor()
    for (const ch of 'hunter2') {
      expect(predictor.feedInput(ch, 0, ROOM, true)).toBe(false)
      expect(predictor.hasPending).toBe(false)
    }
    expect(predictor.mode).toBe('learning')
    predictor.expire(PREDICTION_TIMEOUT_MS)
    expect(predictor.waiting).toBe(false)
    expect(predictor.mode).toBe('learning')
  })

  it('learns from an echo arriving in pieces', () => {
    const predictor = new Predictor()
    predictor.feedInput('l', 0, ROOM, false)
    predictor.feedInput('s', 1, ROOM, true)
    predictor.feedOutput('l')
    expect(predictor.mode).toBe('learning')
    predictor.feedOutput('s')
    expect(predictor.mode).toBe('plain')
  })

  it('does not probe away from the end of the line', () => {
    const predictor = new Predictor()
    predictor.feedInput('x', 0, 0, false)
    expect(predictor.waiting).toBe(false)
    predictor.feedOutput('x')
    expect(predictor.mode).toBe('learning')
  })

  it('probes again after Enter, so a password prompt after a command is never predicted', () => {
    const predictor = plain()
    predictor.feedInput('\r', 10, ROOM, false)
    expect(predictor.mode).toBe('learning')
    expect(predictor.feedInput('p', 20, ROOM, false)).toBe(false)
    expect(predictor.hasPending).toBe(false)
  })

  it('suspends itself after repeated mismatches (a shell that redraws the line), until reset', () => {
    const predictor = new Predictor()
    for (let i = 0; i < 4; i++) {
      predictor.feedInput('a', i * 10, ROOM, false)
      predictor.feedOutput('\r\x1b[K$ a')
    }
    expect(predictor.mode).toBe('suspended')
    expect(predictor.feedInput('b', 100, ROOM, false)).toBe(false)
    predictor.reset()
    expect(predictor.mode).toBe('learning')
  })
})

describe('Predictor reconciliation', () => {
  it('confirms predicted characters as their echo arrives, without doubling', () => {
    const predictor = plain()
    predictor.feedInput('s', 10, ROOM, true)
    predictor.feedInput(' ', 11, ROOM, true)
    predictor.feedInput('-', 12, ROOM, true)
    expect(predictor.view().cursorOffset).toBe(3)
    expect(predictor.feedOutput('s ')).toBe(true)
    expect(predictor.view()).toEqual({ cells: [{ offset: 0, text: '-' }], cursorOffset: 1 })
    expect(predictor.feedOutput('-')).toBe(true)
    expect(predictor.hasPending).toBe(false)
    expect(predictor.mode).toBe('plain')
  })

  it('ignores ordinary output after every prediction was confirmed', () => {
    const predictor = plain()
    predictor.feedInput('s', 10, ROOM, true)
    predictor.feedOutput('s\x1b[90muggestion\x1b[0m')
    expect(predictor.hasPending).toBe(false)
    expect(predictor.mode).toBe('plain')
  })

  it('rolls back and probes again when the echo differs', () => {
    const predictor = plain()
    predictor.feedInput('s', 10, ROOM, true)
    predictor.feedInput('x', 11, ROOM, true)
    expect(predictor.feedOutput('s\r\noutput')).toBe(true)
    expect(predictor.hasPending).toBe(false)
    expect(predictor.mode).toBe('learning')
  })

  it('rolls back predictions the server never confirms', () => {
    const predictor = plain()
    predictor.feedInput('s', 1000, ROOM, true)
    expect(predictor.expire(1000 + PREDICTION_TIMEOUT_MS - 1)).toBe(false)
    expect(predictor.expire(1000 + PREDICTION_TIMEOUT_MS)).toBe(true)
    expect(predictor.hasPending).toBe(false)
    expect(predictor.mode).toBe('learning')
  })

  it('keeps predictions across Enter until their echo arrives', () => {
    const predictor = plain()
    predictor.feedInput('s', 10, ROOM, true)
    predictor.feedInput('\r', 11, ROOM, false)
    expect(predictor.hasPending).toBe(true)
    predictor.feedOutput('s\r\nfile.txt\r\n$ ')
    expect(predictor.hasPending).toBe(false)
    expect(predictor.mode).toBe('learning')
  })

  it('does not probe while earlier predictions are still draining', () => {
    const predictor = plain()
    predictor.feedInput('s', 10, ROOM, true)
    predictor.feedInput('\r', 11, ROOM, false)
    predictor.feedInput('p', 12, ROOM, false)
    expect(predictor.waiting).toBe(true) // only the draining prediction
    predictor.feedOutput('s\r\nPassword: ')
    expect(predictor.waiting).toBe(false)
    expect(predictor.mode).toBe('learning')
  })

  it('probes again after output nobody predicted (a command the application sent may ask a password)', () => {
    const predictor = plain()
    predictor.feedOutput('Password: ')
    expect(predictor.mode).toBe('learning')
    expect(predictor.feedInput('p', 10, ROOM, false)).toBe(false)
    expect(predictor.hasPending).toBe(false)
  })

  it('expires from the oldest unconfirmed prediction, however long typing continues', () => {
    const predictor = plain()
    predictor.feedInput('a', 1000, ROOM, true)
    predictor.feedInput('b', 2500, ROOM, true)
    expect(predictor.deadline()).toBe(1000 + PREDICTION_TIMEOUT_MS)
    expect(predictor.expire(1000 + PREDICTION_TIMEOUT_MS)).toBe(true)
    expect(predictor.hasPending).toBe(false)
    expect(predictor.deadline()).toBeNull()
  })

  it('clears at once for a full-screen program, keeping suspension', () => {
    const predictor = plain()
    predictor.feedInput('s', 10, ROOM, true)
    expect(predictor.clear()).toBe(true)
    expect(predictor.hasPending).toBe(false)
    expect(predictor.mode).toBe('learning')
  })

  it('drops every prediction rather than skip a character that does not fit, and never predicts a paste', () => {
    const predictor = plain()
    predictor.feedInput('x', 10, ROOM, true)
    expect(predictor.feedInput('abc', 11, 2, true)).toBe(true)
    expect(predictor.hasPending).toBe(false)
    expect(predictor.mode).toBe('learning')
    const pasted = plain()
    pasted.feedInput('a'.repeat(17), 10, ROOM, true)
    expect(pasted.hasPending).toBe(false)
    expect(pasted.mode).toBe('learning')
  })
})

describe('Predictor backspace', () => {
  it('predicts erasing a confirmed character and reconciles the erasure echo', () => {
    const predictor = plain()
    expect(predictor.feedInput('\x7f', 10, ROOM, true)).toBe(true)
    expect(predictor.view()).toEqual({ cells: [{ offset: -1, text: '' }], cursorOffset: -1 })
    expect(predictor.feedOutput('\b \b')).toBe(true)
    expect(predictor.hasPending).toBe(false)
    expect(predictor.mode).toBe('plain')
  })

  it('queues the erasure behind a still-unconfirmed character', () => {
    const predictor = plain()
    predictor.feedInput('x', 10, ROOM, true)
    predictor.feedInput('\x7f', 11, ROOM, true)
    expect(predictor.view()).toEqual({ cells: [{ offset: 0, text: '' }], cursorOffset: 0 })
    predictor.feedOutput('x')
    expect(predictor.view()).toEqual({ cells: [{ offset: -1, text: '' }], cursorOffset: -1 })
    predictor.feedOutput('\b \b')
    expect(predictor.hasPending).toBe(false)
  })

  it('does not predict erasing the prompt', () => {
    const predictor = plain()
    expect(predictor.feedInput('\x7f', 10, ROOM, false)).toBe(false)
    expect(predictor.hasPending).toBe(false)
  })

  it('learns plain echo from a backspace erasure', () => {
    const predictor = new Predictor()
    predictor.feedInput('\x7f', 0, ROOM, true)
    predictor.feedOutput('\b \b')
    expect(predictor.mode).toBe('plain')
  })
})
