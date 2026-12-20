import { spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

if (process.platform !== 'linux') {
  console.error(
    `seccomp-src build: linux only (running on ${process.platform})`,
  )
  process.exit(1)
}
const nodeArchToDir: Record<string, string> = { x64: 'x64', arm64: 'arm64' }
const arch = nodeArchToDir[process.arch]
if (!arch) {
  console.error(`seccomp-src build: unsupported arch ${process.arch}`)
  process.exit(1)
}

const here = dirname(fileURLToPath(import.meta.url))
const SRC = join(here, '..', 'seccomp-src')
const OUT = join(here, arch)
mkdirSync(OUT, { recursive: true })

function run(argv: string[]): void {
  const [cmd, ...args] = argv
  const r = spawnSync(cmd, args, { stdio: 'inherit' })
  if (r.error) {
    console.error(`${argv.join(' ')} failed to spawn: ${r.error.message}`)
    process.exit(1)
  }
  if (r.status !== 0) {
    console.error(`${argv.join(' ')} exited ${r.status ?? r.signal}`)
    process.exit(1)
  }
}

function toCArray(bytes: Buffer): string {
  const hex = Array.from(bytes, b => '0x' + b.toString(16).padStart(2, '0'))
  const lines: string[] = []
  for (let i = 0; i < hex.length; i += 8) {
    lines.push('    ' + hex.slice(i, i + 8).join(', ') + ',')
  }
  return lines.join('\n')
}

const workDir = mkdtempSync(join(tmpdir(), 'srt-seccomp-build-'))
try {
  // seccomp-unix-block is a build-host-only generator deleted immediately
  // after emitting the BPF byte arrays; linking -lseccomp dynamically avoids
  // requiring static libseccomp.a on distros (e.g. Arch) that only ship .so.
  const gen = join(workDir, 'seccomp-unix-block')
  run([
    'gcc',
    '-O2',
    '-Wall',
    '-Wextra',
    '-o',
    gen,
    join(SRC, 'seccomp-unix-block.c'),
    '-lseccomp',
  ])

  const bpf: Record<string, Buffer> = {}
  const vsockBpf: Record<string, Buffer> = {}
  for (const target of ['x86_64', 'aarch64']) {
    const tmp = join(workDir, target + '.bpf')
    run([gen, tmp, target])
    bpf[target] = readFileSync(tmp)
    const vsockTmp = join(workDir, target + '-vsock.bpf')
    run([gen, '--allow-unix', vsockTmp, target])
    vsockBpf[target] = readFileSync(vsockTmp)
  }

  const header = join(workDir, 'unix-block-bpf.h')
  writeFileSync(
    header,
    '#if defined(__x86_64__)\n' +
      'static const unsigned char unix_block_bpf[] = {\n' +
      toCArray(bpf.x86_64) +
      '\n};\n' +
      'static const unsigned char vsock_block_bpf[] = {\n' +
      toCArray(vsockBpf.x86_64) +
      '\n};\n' +
      '#elif defined(__aarch64__)\n' +
      'static const unsigned char unix_block_bpf[] = {\n' +
      toCArray(bpf.aarch64) +
      '\n};\n' +
      'static const unsigned char vsock_block_bpf[] = {\n' +
      toCArray(vsockBpf.aarch64) +
      '\n};\n' +
      '#else\n' +
      '#error "unsupported architecture for unix-block BPF filter"\n' +
      '#endif\n',
  )

  run([
    'gcc',
    '-static',
    '-O2',
    '-Wall',
    '-Wextra',
    '-Wformat=2',
    '-Werror=format-security',
    '-fstack-protector-strong',
    '-D_FORTIFY_SOURCE=2',
    '-Wl,-z,relro,-z,now',
    '-I',
    workDir,
    '-o',
    join(OUT, 'apply-seccomp'),
    join(SRC, 'apply-seccomp.c'),
  ])
  run(['strip', join(OUT, 'apply-seccomp')])
} finally {
  rmSync(workDir, { recursive: true, force: true })
}

console.log('built ' + join(OUT, 'apply-seccomp'))
