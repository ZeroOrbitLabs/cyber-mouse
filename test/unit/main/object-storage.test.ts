import { describe, expect, it } from 'vitest'
import { open } from '../../../src/main/features/storage/object-storage'
import { isRemovedType, storageFields } from '../../../src/shared/servers/server-type'

describe('removed server types (FTP, WebDAV, SMB in 2.5.18; cloud in 2.5.17)', () => {
  it('storageFields accepts SSH and rejects every removed type', () => {
    expect(storageFields({ type: 'ssh', host: 'h' })).toBeNull()
    expect(storageFields({ host: 'h' })).toBeNull()
    for (const type of ['ftp', 'webdav', 'smb', 's3', 'azure', 'dropbox'])
      expect(() => storageFields({ type, host: 'h' })).toThrow(/only SSH \/ SFTP remains/)
    expect(() => storageFields({ type: 'nope', host: 'h' })).toThrow(/invalid_server/)
  })

  it('isRemovedType covers the removed types only', () => {
    for (const type of ['ftp', 'webdav', 'smb']) expect(isRemovedType(type)).toBe(true)
    expect(isRemovedType('ssh')).toBe(false)
    expect(isRemovedType(undefined)).toBe(false)
  })

  it('opening a saved removed-type server fails clearly, never connects', async () => {
    for (const type of ['ftp', 'webdav', 'smb'])
      await expect(open({ type, host: 'h' }, 'pw')).rejects.toThrow(/only SSH \/ SFTP remains/)
  })
})
