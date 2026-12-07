import { describe, expect, it } from 'vitest'
import { acceptedNotice } from './shareNotice'

const work = { title: 'Berserk' }

describe('acceptedNotice', () => {
  it('addedToLibrary=true：顯示已加入書庫', () => {
    const msg = acceptedNotice({ addedToLibrary: true, work })
    expect(msg).toContain('Berserk')
    expect(msg).toMatch(/Added .* to your library/)
  })

  it('addedToLibrary=false：只說已接受，不說已加入書庫', () => {
    const msg = acceptedNotice({ addedToLibrary: false, work })
    expect(msg).toContain('Berserk')
    expect(msg).toMatch(/^Accepted/)
    expect(msg).not.toMatch(/Added .* to your library/)
  })
})
