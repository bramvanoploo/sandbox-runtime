/**
 * Shell-escape an array of arguments into a single string that, when parsed
 * by a POSIX shell (`sh -c`, `bash -c`, `zsh -c`), yields exactly the
 * original argument list.
 *
 * This intentionally replaces the npm `shell-quote` package. Its quote()
 * switches to a double-quote + backslash strategy whenever an argument
 * contains a single quote, and in that mode it backslash-escapes `!` — a
 * guard against history expansion that only applies to *interactive*
 * shells. Every string this library produces is executed through a
 * non-interactive `<shell> -c`, where bash treats `\!` inside double quotes
 * as two literal characters (the backslash is NOT removed). The wrapped
 * user command almost always contains a single quote, so every `!` in it
 * reached the program corrupted to `\!`: heredoc-written source like
 * `if (!x)` became unparseable, and `jq 'a != b'`, `awk '!seen[$0]++'`,
 * and `find ! -name` filters were silently rewritten.
 *
 * Single-quoting never has that problem. Inside POSIX single quotes every
 * byte is literal, so nothing needs escaping; the only character that
 * needs handling is the single quote itself, emitted as the standard
 * `'"'"'` sequence (close the quote, a double-quoted `'`, reopen).
 *
 * @param args - The argument list to escape
 * @returns A single space-joined string safe to pass to `<shell> -c`
 */
const SHELL_RESERVED_WORDS = new Set([
  'if',
  'then',
  'else',
  'elif',
  'fi',
  'do',
  'done',
  'case',
  'esac',
  'while',
  'until',
  'for',
  'in',
  'time',
  'coproc',
  'select',
])

export function quote(args: readonly string[]): string {
  return args
    .map((arg, index) => {
      if (arg === '') {
        return "''"
      }
      // Bare fast path: nothing in this character set is special to a
      // POSIX shell (no whitespace, globs, expansions, quotes, or
      // operators), so the bare word re-parses to exactly itself.
      // Position-sensitive cases that must still be quoted:
      // 1. Leading "=": zsh performs "equals expansion" (`=ls` -> /bin/ls).
      // 2. Command position (index === 0) containing "=" (`PATH=/evil id`)
      //    or a shell reserved word (`if`, `for`, ...) — left bare, the shell
      //    treats them as env assignments or syntax keywords instead of a
      //    command name.
      if (
        /^[A-Za-z0-9_./:@+,-][A-Za-z0-9_./:=@+,-]*$/.test(arg) &&
        (index > 0 || (!arg.includes('=') && !SHELL_RESERVED_WORDS.has(arg)))
      ) {
        return arg
      }
      return "'" + arg.replace(/'/g, `'"'"'`) + "'"
    })
    .join(' ')
}
