// Themes: their two colors (the swatch of the menu) and their application to the page.
import type { ThemeId } from '@shared/settings/types'

export const THEMES: Record<ThemeId, readonly [string, string]> = {
  system: ['#ffffff', '#16171d'],
  light: ['#4f6bff', '#19c3d6'],
  lavender: ['#7c5cff', '#c25cf0'],
  sand: ['#d2691e', '#e3a33a'],
  mint: ['#0e9f74', '#13b3c4'],
  dark: ['#6d8bff', '#22d3c5'],
  nebula: ['#a98bff', '#e3a1ff'],
  midnight: ['#3ea6ff', '#7c5cff'],
  dracula: ['#bd93f9', '#ff79c6'],
  forest: ['#34d399', '#a3e635'],
  sunset: ['#ff7a59', '#ffc46b'],
  rose: ['#e5487d', '#f78fb3'],
  peach: ['#f08c4a', '#ffc46b'],
  ocean: ['#22b8cf', '#3b82f6'],
  nord: ['#88c0d0', '#81a1c1'],
  solarized: ['#268bd2', '#2aa198'],
  mono: ['#f5f5f5', '#8a8a8a'],
  catppuccin: ['#cba6f7', '#89b4fa'],
  gruvbox: ['#fabd2f', '#fe8019'],
  tokyonight: ['#7aa2f7', '#bb9af7'],
  onedark: ['#61afef', '#c678dd'],
  ayu: ['#ffb454', '#39bae6'],
  synthwave: ['#ff7edb', '#36f9f6'],
  matrix: ['#00ff41', '#008f11'],
  paper: ['#b58900', '#268bd2'],
}

export const THEME_IDS = Object.keys(THEMES) as ThemeId[]

const darkScheme = matchMedia('(prefers-color-scheme: dark)')

/** The theme the page shows: 'system' follows the system's light or dark mode. */
export const shownTheme = (theme: string): string => {
  if (theme !== 'system') return theme
  return darkScheme.matches ? 'dark' : 'light'
}

export function applyTheme(theme: string): void {
  document.documentElement.dataset.theme = shownTheme(theme)
}

/** Calls back when the system switches between light and dark. */
export function onSystemSchemeChange(callback: () => void): void {
  darkScheme.addEventListener('change', callback)
}

/** The colors of the terminal, read from the theme's CSS variables.
 * Themes may define a full ANSI palette (--term-black, --term-red, …,
 * --term-bright-white); when a variable is absent the xterm default is kept. */
export function terminalColors(): Record<string, string> {
  const style = getComputedStyle(document.documentElement)
  const read = (name: string) => style.getPropertyValue(name).trim()
  const colors: Record<string, string> = {
    background: read('--term-bg'),
    foreground: read('--term-fg'),
    cursor: read('--accent'),
    selectionBackground: read('--sel'),
  }
  const ansi = [
    'black',
    'red',
    'green',
    'yellow',
    'blue',
    'magenta',
    'cyan',
    'white',
    'brightBlack',
    'brightRed',
    'brightGreen',
    'brightYellow',
    'brightBlue',
    'brightMagenta',
    'brightCyan',
    'brightWhite',
  ]
  for (const name of ansi) {
    const value = read('--term-' + name.replace(/[A-Z]/g, c => '-' + c.toLowerCase()))
    if (value) colors[name] = value
  }
  return colors
}
