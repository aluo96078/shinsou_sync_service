import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'
import { b64uDecode, b64uEncode, hexDecode, hexEncode } from './b64u'
import {
  ENVELOPE_RE, blindKey, computeCheck, formatRecoveryKey, kPrfFromOutput, openField, openHandoff, openPrf,
  parseEnvelope, parseRecoveryKey, passphraseKey, prfSalt, sas, sealField, subkey, unwrap, verifyCheck, wrap,
} from './crypto'
import { E2eeError } from './errors'
import { buildPrfWrap, addWrapToKeyring, unlockKeyring, type Keyring } from './keyring'
import { getSodium } from './sodium'

/* eslint-disable @typescript-eslint/no-explicit-any */
// jsdom rewrites import.meta.url to http://, so resolve from the web/ working directory (vitest root).
const path = resolve(process.cwd(), '../api/vectors/e2ee.json')
const v: any = JSON.parse(readFileSync(path, 'utf8'))
const h = hexDecode
const dec = new TextDecoder()

beforeAll(async () => {
  await getSodium()
})

const amk = () => h(v.inputs.amkHex)
const rk = () => h(v.inputs.recoveryKeyHex)

describe('e2ee vectors', () => {
  it('subkeys and derived keys', () => {
    for (const c of v.subkeys) expect(hexEncode(subkey(h(c.keyHex), c.ctx, c.id)), c.name).toBe(c.outHex)
    expect(hexEncode(subkey(amk(), 'field', 1))).toBe(v.derived.kFieldHex)
    expect(hexEncode(subkey(amk(), 'index', 1))).toBe(v.derived.kIndexHex)
    expect(hexEncode(subkey(amk(), 'check', 1))).toBe(v.derived.kCheckHex)
    expect(hexEncode(subkey(rk(), 'recovery', 1))).toBe(v.derived.kRecHex)
  })

  it('blind keys', () => {
    for (const c of v.blindKeys) {
      expect(blindKey(h(v.derived.kIndexHex), c.kind, c.standardKey), c.name).toBe(c.key)
      expect(c.key).toMatch(/^b[0-9a-f]{64}$/)
    }
  })

  it('envelopes: seal with fixed nonce and open', () => {
    const kField = h(v.derived.kFieldHex)
    for (const c of v.envelopes) {
      const sealed = sealField(kField, c.epoch, v.inputs.userId, c.kind, c.key, c.field, c.clock, c.plaintext, h(c.nonceHex))
      expect(sealed, c.name).toBe(c.envelope)
      expect(dec.decode(openField(kField, c.epoch, v.inputs.userId, c.kind, c.key, c.field, c.clock, c.envelope)), c.name).toBe(c.plaintext)
      expect(ENVELOPE_RE.test(c.envelope)).toBe(true)
    }
  })

  it('check', () => {
    expect(computeCheck(h(v.derived.kCheckHex), v.check.userId, v.check.epoch)).toBe(v.check.check)
    expect(verifyCheck(amk(), v.check.userId, v.check.epoch, v.check.check)).toBe(true)
    expect(verifyCheck(amk(), v.check.userId, v.check.epoch + 1, v.check.check)).toBe(false)
  })

  it('wraps: deterministic wrap and unwrap (passphrase is NFD input)', () => {
    for (const w of v.wraps) {
      let key = h(w.wrapKeyHex)
      if (w.type === 'passphrase') {
        expect(w.passphrase).not.toBe(v.inputs.passphraseNFC)
        expect(w.passphrase.normalize('NFC')).toBe(v.inputs.passphraseNFC)
        key = passphraseKey(w.passphrase, b64uDecode(w.kdf.salt), w.kdf.t, w.kdf.m)
        expect(hexEncode(key), w.name).toBe(w.wrapKeyHex)
      }
      const nonce = b64uDecode(w.nonce)
      const ct = b64uDecode(w.ct)
      const got = wrap(key, amk(), v.inputs.userId, w.epoch, w.type, w.id, nonce)
      expect(b64uEncode(got.ct), w.name).toBe(w.ct)
      expect(unwrap(key, nonce, ct, v.inputs.userId, w.epoch, w.type, w.id), w.name).toEqual(amk())
    }
  }, 120_000)

  it('recovery key display and parse', () => {
    expect(formatRecoveryKey(rk())).toBe(v.recovery.display)
    for (const c of v.recovery.parse) {
      if (c.valid) expect(parseRecoveryKey(c.input), c.name).toEqual(rk())
      else expect(() => parseRecoveryKey(c.input), c.name).toThrow(E2eeError)
    }
  })

  it('recovery key error codes', () => {
    const flipped = v.recovery.parse.find((c: any) => c.name.startsWith('檢查碼'))
    expect(() => parseRecoveryKey(flipped.input)).toThrow(expect.objectContaining({ code: 'checksum' }))
    expect(() => parseRecoveryKey('abc')).toThrow(expect.objectContaining({ code: 'bad_recovery_key' }))
  })

  it('prf salt, K_prf and sealedPrf', () => {
    expect(hexEncode(prfSalt(h(v.prf.userHandleHex)))).toBe(v.prf.saltHex)
    expect(hexEncode(kPrfFromOutput(h(v.prf.prfOutputHex)))).toBe(v.prf.kPrfHex)
    const out = openPrf(v.prf.sealedPrf, h(v.inputs.recipientPublicKeyHex), h(v.inputs.recipientSecretKeyHex))
    expect(b64uEncode(out.credentialId)).toBe(v.prf.credentialId)
    expect(hexEncode(out.kPrf)).toBe(v.prf.kPrfHex)
    expect(() => openPrf(v.prf.sealedPrf, h(v.inputs.newDevicePublicKeyHex), h(v.inputs.newDeviceSecretKeyHex))).toThrow(E2eeError)
  })

  it('sas', () => {
    const s = sas(b64uDecode(v.sas.npk))
    expect(s).toBe(v.sas.sas)
    expect(s).toHaveLength(6)
  })

  it('handoff', () => {
    const npk = b64uDecode(v.handoff.npk)
    const out = openHandoff(v.handoff.sealed, npk, h(v.inputs.newDeviceSecretKeyHex))
    expect(out.userId).toBe(v.handoff.userId)
    expect(out.epoch).toBe(v.handoff.epoch)
    expect(out.amk).toEqual(amk())
    expect(() => openHandoff(v.handoff.sealed, h(v.inputs.recipientPublicKeyHex), h(v.inputs.recipientSecretKeyHex))).toThrow(E2eeError)
  })

  it('negative: openFieldFail, malformedEnvelopes, unwrapFail', () => {
    const kField = h(v.derived.kFieldHex)
    for (const c of v.negative.openFieldFail) {
      expect(() => openField(kField, c.epoch, c.userId, c.kind, c.key, c.field, c.clock, c.envelope), c.name).toThrow(E2eeError)
    }
    for (const s of v.negative.malformedEnvelopes) {
      if (ENVELOPE_RE.test(s)) expect(() => parseEnvelope(s), JSON.stringify(s)).toThrow(E2eeError)
      expect(() => openField(kField, 3, v.inputs.userId, 'library', 'k', 'f', 'c', s), JSON.stringify(s)).toThrow(E2eeError)
    }
    const kRec = h(v.derived.kRecHex)
    for (const c of v.negative.unwrapFail) {
      expect(() => unwrap(kRec, b64uDecode(c.nonce), b64uDecode(c.ct), c.userId, c.epoch, c.type, c.id), c.name).toThrow(E2eeError)
    }
  })
})

describe('b64u strictness', () => {
  it.each(['AA==', 'AA\n', ' AA', 'A', 'AB', 'A+A', 'A/A', 'ééé'])('rejects %j', (s) => {
    expect(() => b64uDecode(s)).toThrow(E2eeError)
  })
  it('round-trips', () => {
    for (let n = 0; n < 20; n++) {
      const b = Uint8Array.from({ length: n }, (_, i) => (i * 37 + 11) & 255)
      expect(b64uDecode(b64uEncode(b))).toEqual(b)
    }
  })
})

describe('keyring unlock with vector wraps', () => {
  const wraps = (): Keyring['wraps'] =>
    v.wraps.map((w: any) => ({
      type: w.type, id: w.id, nonce: w.nonce, ct: w.ct, createdAt: '2026-01-01T00:00:00Z',
      ...(w.kdf ? { kdf: w.kdf } : {}),
    }))
  const keyring = (): Keyring => ({
    v: 1, epoch: v.inputs.epoch, mode: 'e2ee_blinded', check: v.check.check, wraps: wraps(),
  })

  it('unlocks by recovery key, passphrase and prf', async () => {
    expect(await unlockKeyring(keyring(), v.inputs.userId, { type: 'recovery', recoveryKey: v.recovery.display })).toEqual(amk())
    expect(
      await unlockKeyring(keyring(), v.inputs.userId, { type: 'passphrase', passphrase: v.inputs.passphraseNFC }),
    ).toEqual(amk())
    const prfWrap = v.wraps.find((w: any) => w.type === 'prf')
    expect(
      await unlockKeyring(keyring(), v.inputs.userId, {
        type: 'prf', credentialId: prfWrap.id, prfOutput: h(v.inputs.prfOutputHex),
      }),
    ).toEqual(amk())
  }, 120_000)

  it('wrong secrets and wrong user fail with wrong_key', async () => {
    const other = Uint8Array.from(h(v.inputs.prfOutputHex)).reverse()
    const prfWrap = v.wraps.find((w: any) => w.type === 'prf')
    await expect(
      unlockKeyring(keyring(), v.inputs.userId, { type: 'prf', credentialId: prfWrap.id, prfOutput: other }),
    ).rejects.toMatchObject({ code: 'wrong_key' })
    await expect(
      unlockKeyring(keyring(), 'ffffffff-3d4e-4f60-8a9b-c1d2e3f40516', { type: 'recovery', recoveryKey: v.recovery.display }),
    ).rejects.toMatchObject({ code: 'wrong_key' })
    await expect(
      unlockKeyring({ ...keyring(), check: 'AAAAAAAAAAAAAAAAAAAAAA' }, v.inputs.userId, {
        type: 'recovery', recoveryKey: v.recovery.display,
      }),
    ).rejects.toMatchObject({ code: 'wrong_key' })
    await expect(
      unlockKeyring(keyring(), v.inputs.userId, { type: 'recovery', recoveryKey: 'nope' }),
    ).rejects.toMatchObject({ code: 'bad_recovery_key' })
  }, 120_000)

  it('buildPrfWrap reproduces the vector wrap and addWrapToKeyring appends', async () => {
    const prfWrap = v.wraps.find((w: any) => w.type === 'prf')
    const built = await buildPrfWrap({
      amk: amk(), userId: v.inputs.userId, epoch: v.inputs.epoch, credentialId: prfWrap.id,
      prfOutput: h(v.inputs.prfOutputHex), label: 'key', createdAt: '2026-01-01T00:00:00Z', nonce: b64uDecode(prfWrap.nonce),
    })
    expect(built.ct).toBe(prfWrap.ct)
    const base: Keyring = { ...keyring(), wraps: keyring().wraps.filter((w) => w.type !== 'prf') }
    const next = addWrapToKeyring(base, built)
    expect(next).not.toBe(base)
    expect(next.wraps).toHaveLength(base.wraps.length + 1)
    expect(base.wraps.some((w) => w.type === 'prf')).toBe(false)
    expect({ ...next, wraps: [] }).toEqual({ ...base, wraps: [] })
    expect(() => addWrapToKeyring(next, built)).toThrow(expect.objectContaining({ code: 'duplicate_wrap' }))
    expect(await unlockKeyring(next, v.inputs.userId, { type: 'prf', credentialId: built.id, prfOutput: h(v.inputs.prfOutputHex) })).toEqual(amk())
  })
})
