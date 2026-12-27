// Archives: which files are, the command that extracts them on the server, and the one that creates them.

type Quote = (value: string) => string

export interface ArchiveKind {
  id: string
  tool: string
  /** the suffixes recognized */
  ext: string[]
  /** a single compressed file (.gz), not a folder archive */
  single?: boolean
  cmd(file: string, target: string, out: string): string
}

const KINDS: ArchiveKind[] = [
  {
    id: 'tar',
    tool: 'tar',
    ext: ['.tar.gz', '.tar.bz2', '.tar.xz', '.tar.zst', '.tgz', '.tbz2', '.tbz', '.txz', '.tzst', '.tar'],
    cmd: (f, t) => `tar -xf ${f} -C ${t}`,
  },
  {
    id: 'zip',
    tool: 'unzip',
    ext: ['.zip', '.jar', '.war'],
    cmd: (f, t) => `{ unzip -o -q ${f} -d ${t}; rc=$?; [ $rc -le 1 ] || (exit $rc); }`,
  },
  { id: '7z', tool: '7z', ext: ['.7z'], cmd: (f, t) => `7z x -y ${f} -o${t}` },
  { id: 'rar', tool: 'unrar', ext: ['.rar'], cmd: (f, t) => `unrar x -y ${f} ${t}/` },
  { id: 'gz', tool: 'gzip', single: true, ext: ['.gz'], cmd: (f, _t, out) => `gzip -dc ${f} > ${out}` },
  { id: 'bz2', tool: 'bzip2', single: true, ext: ['.bz2'], cmd: (f, _t, out) => `bzip2 -dc ${f} > ${out}` },
  { id: 'xz', tool: 'xz', single: true, ext: ['.xz'], cmd: (f, _t, out) => `xz -dc ${f} > ${out}` },
]

function match(name: string): { kind: ArchiveKind; ext: string } | null {
  const lower = name.toLowerCase()
  for (const kind of KINDS) {
    const ext = kind.ext.find(e => lower.endsWith(e) && lower.length > e.length)
    if (ext) return { kind, ext }
  }
  return null
}

export const kind = (name: string): ArchiveKind | null => match(name)?.kind ?? null

/** the folder it extracts to: the name of the archive without its extension */
export function folderName(name: string): string {
  const found = match(name)
  return found ? name.slice(0, name.length - found.ext.length) : name
}

const requireTool = (tool: string): string =>
  `command -v ${tool} >/dev/null 2>&1 || { echo "MISSING:${tool}"; exit 127; }`

/**
 * The extraction of `file` into `target` (absolute remote paths), quoted with `q`.
 * Without `overwrite` (the user confirmed replacing same-named files) an existing
 * target is refused with EXISTS/17 instead of being silently overwritten: for a
 * single-file archive the output file, otherwise the target folder itself.
 */
// eslint-disable-next-line max-params -- name/file/target/quote/options are the extraction inputs
export function command(
  name: string,
  file: string,
  target: string,
  q: Quote,
  { overwrite = false }: { overwrite?: boolean } = {},
): string | null {
  const found = match(name)
  if (!found) return null
  const { kind: k } = found
  const outPath = `${target}/${folderName(name)}`
  const out = k.single ? q(outPath) : ''
  if (overwrite) return `${requireTool(k.tool)}\nmkdir -p ${q(target)} && ${k.cmd(q(file), q(target), out)}`
  if (k.single) {
    // extract to a unique temporary name and publish with ln (no clobber), so
    // cleanup can only ever remove this command's own partial output
    const tmp = `${out}.tmp.$$`
    return [
      requireTool(k.tool),
      `[ -e ${out} ] || [ -L ${out} ] && { echo "EXISTS"; exit 17; }`,
      `mkdir -p ${q(target)} || exit $?`,
      `( set -C; ${k.cmd(q(file), q(target), tmp)} ) || { rc=$?; rm -f ${tmp}; exit $rc; }`,
      // ln needs hard-link support; fall back to a noclobber copy where it has none
      `ln ${tmp} ${out} 2>/dev/null || ( set -C; command exec 3>${out} || exit 17; cat ${tmp} >&3 || { rc=$?; rm -f ${out}; exit $rc; } ) || { rc=$?; rm -f ${tmp}; if [ $rc -eq 17 ]; then echo "EXISTS"; fi; exit $rc; }`,
      `rm -f ${tmp}`,
    ].join('\n')
  }
  return [
    requireTool(k.tool),
    `[ -e ${q(target)} ] || [ -L ${q(target)} ] && { echo "EXISTS"; exit 17; }`,
    // mkdir on its own: if it fails, nothing here was created and nothing is removed
    `mkdir ${q(target)} || { rc=$?; if [ -e ${q(target)} ] || [ -L ${q(target)} ]; then echo "EXISTS"; exit 17; fi; exit $rc; }`,
    `${k.cmd(q(file), q(target), out)} || { rc=$?; rm -rf ${q(target)}; exit $rc; }`,
  ].join('\n')
}

const FORMATS: Record<string, { tool: string; cmd(out: string, items: string): string }> = {
  'tar.gz': { tool: 'tar', cmd: (out, items) => `tar -czf ${out} ${items}` },
  zip: { tool: 'zip', cmd: (out, items) => `zip -r -q -y ${out} ${items}` },
}

export const formats = Object.keys(FORMATS)

export const archiveName = (names: string[], format: string): string =>
  `${names.length === 1 ? names[0] : 'archive'}.${format}`

export interface NewArchive {
  format: string
  /** the folder of the items, where the archive is written */
  dir: string
  names: string[]
  /** the name of the archive */
  out: string
}

/** an archive of items of a folder; it never replaces a file */
export function createCommand({ format, dir, names, out }: NewArchive, q: Quote): string | null {
  const spec = FORMATS[format]
  if (!spec || !names.length) return null
  // ./ first: a name starting with "-" is never read as an option
  const items = names.map(name => q('./' + name)).join(' ')
  return [
    requireTool(spec.tool),
    `cd ${q(dir)} || exit 1`,
    `[ -e ${q(out)} ] && { echo "EXISTS"; exit 17; }`,
    `${spec.cmd(q(out), items)} || { rc=$?; rm -f ${q(out)}; exit $rc; }`,
  ].join('\n')
}
