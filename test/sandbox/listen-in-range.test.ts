import { describe, test, expect } from 'bun:test'
import { createServer, type AddressInfo } from 'node:net'
import { listenInRange } from '../../src/sandbox/listen-in-range.js'

describe('listenInRange', () => {
  const bindOnce = (
    server: ReturnType<typeof createServer>,
    port: number,
  ): Promise<void> =>
    new Promise((resolve, reject) => {
      server.once('error', reject)
      server.listen(port, '127.0.0.1', () => resolve())
    })

  test('picks an available port within the range and skips occupied and excluded ports', async () => {
    const blocker = createServer()
    await bindOnce(blocker, 0)
    const occupied = (blocker.address() as AddressInfo).port
    const excluded = occupied + 1
    const server = createServer()
    try {
      await listenInRange(
        server,
        port => {
          server.listen(port, '127.0.0.1')
        },
        [occupied, occupied + 20],
        new Set([excluded]),
      )
      const chosen = (server.address() as AddressInfo).port
      expect(chosen).toBeGreaterThanOrEqual(occupied)
      expect(chosen).toBeLessThanOrEqual(occupied + 20)
      expect(chosen).not.toBe(occupied)
      expect(chosen).not.toBe(excluded)
    } finally {
      blocker.close()
      server.close()
    }
  })

  test('rejects cleanly when every port in the range is unavailable', async () => {
    const blocker = createServer()
    await bindOnce(blocker, 0)
    const occupied = (blocker.address() as AddressInfo).port
    const server = createServer()
    try {
      // eslint-disable-next-line @typescript-eslint/await-thenable -- bun:test types .rejects.toThrow() as void; the await is required at runtime
      await expect(
        listenInRange(
          server,
          port => {
            server.listen(port, '127.0.0.1')
          },
          [occupied, occupied + 1],
          new Set([occupied + 1]),
        ),
      ).rejects.toThrow(/No free port in range/)
    } finally {
      blocker.close()
      server.close()
    }
  })

  test('rejects with a synthetic error when "error" fires without an Error', async () => {
    // A fake server lets us drive the error callback directly with `undefined`,
    // which a real net.Server never does. That exercises the `err ?? new
    // Error('listen error')` fallback on the non-EADDRINUSE reject path.
    let errorCb: ((e?: Error) => void) | undefined
    const fakeServer = {
      once(ev: 'error' | 'listening', cb: (e?: Error) => void): void {
        if (ev === 'error') errorCb = cb
      },
      removeListener(): void {},
    }
    const pending = listenInRange(
      fakeServer,
      () => {},
      [50000, 50001],
      new Set(),
    )
    // Fire BEFORE building the matcher: bun's `.rejects` blocks synchronously
    // until the promise settles, so a trigger scheduled after it would deadlock.
    errorCb?.(undefined)
    // eslint-disable-next-line @typescript-eslint/await-thenable -- bun:test types .rejects.toThrow() as void; the await is required at runtime
    await expect(pending).rejects.toThrow('listen error')
  })
})
