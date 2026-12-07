import type { AcceptedShare } from '@/api/types'
import { t } from '@/i18n'

/**
 * 接受分享後的提示。只有伺服器真的寫入書庫（addedToLibrary=true）才說「已加入書庫」；
 * 加密帳號或要求加密的實例回 false，由 App 之後自行加入書庫，網頁只說「已接受」。
 */
export function acceptedNotice(res: Pick<AcceptedShare, 'addedToLibrary'> & { work: { title: string } }): string {
  return res.addedToLibrary
    ? t('shares.accepted', { title: res.work.title })
    : t('shares.acceptedNotAdded', { title: res.work.title })
}
