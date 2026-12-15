import { describe, expect, test } from 'bun:test'
import * as fs from 'node:fs'
import {
  generateDevBindArgs,
  wrapCommandWithSandboxLinux,
} from '../../src/sandbox/linux-sandbox-utils.js'
import { isLinux } from '../helpers/platform.js'
import { spawnAsync } from '../helpers/spawn.js'

describe('generateDevBindArgs', () => {
  test('returns empty array when allowDevices is undefined or empty', () => {
    expect(generateDevBindArgs(undefined)).toEqual([])
    expect(generateDevBindArgs([])).toEqual([])
  })

  test('skips missing devices without throwing', () => {
    expect(
      generateDevBindArgs(['/dev/definitely-nonexistent-srt-device-999']),
    ).toEqual([])
  })

  test('skips unmatched globs without throwing', () => {
    expect(
      generateDevBindArgs(['/dev/definitely-nonexistent-srt-glob-*']),
    ).toEqual([])
  })

  test('emits --dev-bind for existing devices and deduplicates', () => {
    // /dev/null and /dev/zero exist on Linux and macOS
    const args = generateDevBindArgs([
      '/dev/null',
      '/dev/zero',
      '/dev/null',
      '/dev/null/',
    ])
    expect(args).toEqual([
      '--dev-bind',
      '/dev/null',
      '/dev/null',
      '--dev-bind',
      '/dev/zero',
      '/dev/zero',
    ])
  })

  test('expands globs against /dev', () => {
    const args = generateDevBindArgs(['/dev/zer*'])
    expect(args).toEqual(['--dev-bind', '/dev/zero', '/dev/zero'])
  })

  test('ignores invalid paths defensively', () => {
    expect(generateDevBindArgs(['/dev', '/dev/', '/etc/passwd'])).toEqual([])
  })

  test('rejects .. traversal and deduplicates normalized paths', () => {
    expect(
      generateDevBindArgs([
        '/dev/../etc/passwd',
        '/dev/dri/../../etc/passwd',
        '/dev/../etc/pass*',
      ]),
    ).toEqual([])
    expect(generateDevBindArgs(['/dev/./null', '/dev/null'])).toEqual([
      '--dev-bind',
      '/dev/null',
      '/dev/null',
    ])
  })
})

describe.if(isLinux)('Linux --dev-bind integration', () => {
  test('places --dev-bind after --dev /dev and executes under bwrap', async () => {
    const wrapped = await wrapCommandWithSandboxLinux({
      command: 'test -e /dev/urandom && echo dev-ok',
      needsNetworkRestriction: false,
      readConfig: { denyOnly: [] },
      writeConfig: { allowOnly: ['/tmp'], denyWithinAllow: [] },
      allowDevices: ['/dev/urandom'],
      allowAllUnixSockets: true,
    })

    const devIdx = wrapped.indexOf('--dev /dev')
    const devBindIdx = wrapped.indexOf('--dev-bind /dev/urandom /dev/urandom')
    expect(devIdx).toBeGreaterThan(-1)
    expect(devBindIdx).toBeGreaterThan(devIdx)

    if (fs.existsSync('/dev/urandom')) {
      const res = await spawnAsync(wrapped, {
        shell: true,
        encoding: 'utf8',
        timeout: 5000,
      })
      expect(res.status).toBe(0)
      expect(res.stdout.trim()).toBe('dev-ok')
    }
  })
})
