import { describe, test, expect, afterEach, spyOn } from 'bun:test'
import * as fs from 'node:fs'
import {
  getPlatform,
  getWslVersion,
  parseWslVersion,
} from '../../src/utils/platform.js'

const realPlatform = process.platform

function stubPlatform(platform: string): void {
  Object.defineProperty(process, 'platform', {
    value: platform,
    configurable: true,
  })
}

describe('platform utilities', () => {
  describe('getWslVersion', () => {
    test('returns undefined on non-linux platforms', () => {
      if (process.platform === 'linux') {
        // On Linux, it might be WSL or not - skip this test
        return
      }
      expect(getWslVersion()).toBeUndefined()
    })
  })

  describe('getPlatform', () => {
    test('returns macos on darwin', () => {
      if (process.platform === 'darwin') {
        expect(getPlatform()).toBe('macos')
      }
    })

    test('returns linux on linux', () => {
      if (process.platform === 'linux') {
        expect(getPlatform()).toBe('linux')
      }
    })
  })

  describe('getPlatform (stubbed)', () => {
    afterEach(() => {
      stubPlatform(realPlatform)
    })

    test('maps darwin to macos', () => {
      stubPlatform('darwin')
      expect(getPlatform()).toBe('macos')
    })

    test('maps android to linux (Termux uses the Linux backend)', () => {
      stubPlatform('android')
      expect(getPlatform()).toBe('linux')
    })

    test('maps unknown platforms to unknown', () => {
      stubPlatform('freebsd')
      expect(getPlatform()).toBe('unknown')
    })
  })

  describe('getWslVersion (stubbed)', () => {
    afterEach(() => {
      stubPlatform(realPlatform)
    })

    test('returns undefined on non-linux without reading /proc/version', () => {
      stubPlatform('darwin')
      const readSpy = spyOn(fs, 'readFileSync').mockImplementation(
        (() => 'Linux version 5.10 WSLSOMETHING') as never,
      )
      try {
        expect(getWslVersion()).toBeUndefined()
        expect(readSpy).not.toHaveBeenCalled()
      } finally {
        readSpy.mockRestore()
      }
    })

    test('extracts an explicit WSL2 marker', () => {
      stubPlatform('linux')
      const readSpy = spyOn(fs, 'readFileSync').mockImplementation(
        (() =>
          'Linux version 5.10.16.3-microsoft-standard-WSL2 (gcc 8.3.0) #1 SMP') as never,
      )
      try {
        expect(getWslVersion()).toBe('2')
      } finally {
        readSpy.mockRestore()
      }
    })

    test('falls back to WSL1 when Microsoft appears without a version marker', () => {
      stubPlatform('linux')
      const prevInterop = process.env.WSL_INTEROP
      delete process.env.WSL_INTEROP
      const readSpy = spyOn(fs, 'readFileSync').mockImplementation(
        (() => 'Linux version 4.4.0-19041-Microsoft Standard BS') as never,
      )
      try {
        expect(getWslVersion()).toBe('1')
      } finally {
        readSpy.mockRestore()
        if (prevInterop !== undefined) process.env.WSL_INTEROP = prevInterop
      }
    })

    test('parseWslVersion distinguishes WSL2 microsoft-standard / WSL_INTEROP from WSL1', () => {
      expect(
        parseWslVersion(
          'Linux version 5.15.153.1-microsoft-standard-WSL2 (gcc)',
          false,
        ),
      ).toBe('2')
      expect(
        parseWslVersion(
          'Linux version 4.19.128-microsoft-standard (gcc)',
          false,
        ),
      ).toBe('2')
      expect(
        parseWslVersion('Linux version 6.1.0-custom-microsoft (gcc)', true),
      ).toBe('2')
      expect(
        parseWslVersion('Linux version 4.4.0-19041-Microsoft (gcc)', false),
      ).toBe('1')
      expect(
        parseWslVersion('Linux version 6.12.0-arch1-1 (gcc)', false),
      ).toBeUndefined()
    })

    test('returns undefined on a plain (non-WSL) kernel', () => {
      stubPlatform('linux')
      const readSpy = spyOn(fs, 'readFileSync').mockImplementation(
        (() => 'Linux version 6.8.0-45-generic (buildd) #1 SMP') as never,
      )
      try {
        expect(getWslVersion()).toBeUndefined()
      } finally {
        readSpy.mockRestore()
      }
    })

    test('returns undefined when /proc/version cannot be read', () => {
      stubPlatform('linux')
      const readSpy = spyOn(fs, 'readFileSync').mockImplementation((() => {
        throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
      }) as never)
      try {
        expect(getWslVersion()).toBeUndefined()
      } finally {
        readSpy.mockRestore()
      }
    })
  })
})
