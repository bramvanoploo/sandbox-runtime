import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { run, setup } from '../build-common.js'

const { SRC, OUT } = setup({
  importMetaUrl: import.meta.url,
  requirePlatform: 'linux',
  srcDirName: 'seccomp-src',
})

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
  for (const target of ['x86_64', 'aarch64']) {
    const tmp = join(workDir, target + '.bpf')
    run([gen, tmp, target])
    bpf[target] = readFileSync(tmp)
  }

  const header = join(workDir, 'unix-block-bpf.h')
  writeFileSync(
    header,
    '#if defined(__x86_64__)\n' +
      'static const unsigned char unix_block_bpf[] = {\n' +
      toCArray(bpf.x86_64) +
      '\n};\n' +
      '#elif defined(__aarch64__)\n' +
      'static const unsigned char unix_block_bpf[] = {\n' +
      toCArray(bpf.aarch64) +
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
