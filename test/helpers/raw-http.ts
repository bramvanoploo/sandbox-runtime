import { connect } from 'node:net'

/**
 * Send raw bytes to a local proxy and resolve with the response text.
 *
 * Resolves as soon as the header/body split arrives by default; pass
 * `untilClose: true` when the body must be inspected (the split arrives before
 * the body has). Callers that need the response before the connection ends use
 * the default — a keep-alive response never closes on its own.
 */
export function rawResponse(
  proxyPort: number,
  request: string,
  opts: { untilClose?: boolean } = {},
): Promise<string> {
  return new Promise((resolve, reject) => {
    const sock = connect(proxyPort, '127.0.0.1', () => sock.write(request))
    const timer = setTimeout(() => reject(new Error('no response')), 5_000)
    let buf = ''
    const done = (): void => {
      clearTimeout(timer)
      sock.destroy()
      resolve(buf)
    }
    sock.on('data', (c: Buffer) => {
      buf += c.toString()
      if (!opts.untilClose && buf.includes('\r\n\r\n')) done()
    })
    sock.once('close', done)
    sock.once('error', reject)
  })
}

/**
 * Send raw bytes and resolve with whatever arrived once the socket ends.
 * For servers that refuse silently without an HTTP response; both a clean
 * close and a reset count as "no response".
 */
export function rawResponseOrEnd(
  proxyPort: number,
  request: string,
): Promise<string> {
  return new Promise((resolve, reject) => {
    const sock = connect(proxyPort, '127.0.0.1', () => sock.write(request))
    let buf = ''
    const done = (): void => {
      clearTimeout(timer)
      sock.destroy()
      resolve(buf)
    }
    // A hang is a broken proxy, not a silent refusal: fail loudly.
    const timer = setTimeout(() => reject(new Error('no response')), 5_000)
    sock.on('data', (c: Buffer) => {
      buf += c.toString()
    })
    sock.once('close', done)
    sock.once('error', done)
  })
}
