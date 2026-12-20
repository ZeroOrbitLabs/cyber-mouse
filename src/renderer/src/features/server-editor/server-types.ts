// How the editor shows the server types: icons, the main types as cards, the others behind "Other".

// ftp/webdav/smb were removed in 2.5.18 and s3/azure/azurefiles/dropbox/onedrive/gdrive in 2.5.17; icons stay so a saved server of one
// of those types still shows in the list (it can neither be connected nor edited)
export const SERVER_TYPE_ICONS: Record<string, string> = {
  ssh: 'terminal',
  ftp: 'transfer',
  s3: 'box',
  webdav: 'layers',
  smb: 'folder',
  azure: 'cloud',
  azurefiles: 'cloud',
  dropbox: 'cloud',
  onedrive: 'cloud',
  gdrive: 'cloud',
}

export const PRIMARY_SERVER_TYPES = ['ssh']

export const SHORT_TYPE_LABELS: Record<string, string> = {
  ssh: 'SSH / SFTP',
  // removed in 2.5.18; labels stay so a saved server still shows its type
  ftp: 'FTP / FTPS',
  webdav: 'WebDAV',
  smb: 'SMB',
}

/** The icon of an input of the editor, by the key it saves. */
export const SERVER_FIELD_ICONS: Record<string, string> = {
  name: 'server',
  group: 'folder',
  host: 'network',
  port: 'hash',
  user: 'user',
  pass: 'key',
  url: 'link',
  bucket: 'box',
  domain: 'globe',
  security: 'lock',
  authMethod: 'shield',
  proxyType: 'network',
  proxyHost: 'network',
  proxyPort: 'hash',
  proxyUser: 'user',
  proxyPass: 'key',
  website: 'globe',
  tags: 'tag',
  downloadDir: 'download',
}
