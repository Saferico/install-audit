#!/usr/bin/env python3
"""Record a real install-audit run and render it as an animated GIF.

Nothing in the output is scripted. The command runs in a pty, the bytes it
writes are captured with timestamps, and the frames are drawn from that
capture. Re-run this after changing the tool's output:

    python3 scripts/record-demo.py

Writes docs/demo.cast (replayable with asciinema) and docs/demo.gif.
Needs ImageMagick and DejaVu Sans Mono. Development only: the npm package does
not ship this file.
"""

import fcntl
import json
import os
import pty
import re
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import termios
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Two commands, both short enough to be read in one screen: the report on a
# package that hides its payload behind a require chain, then the allowlist
# this tool writes for the same project.
COMMANDS = [
    'node bin/install-audit.js test/fixtures/chain',
    'node bin/install-audit.js test/fixtures/app --emit pnpm',
]
COLS, ROWS = 122, 60
POINTSIZE = 10.5
TYPE_DELAY = 0.06
HOLD_SECONDS = 4.0

PALETTE = {
    'default': '#c9d1d9',
    'bold': '#f0f6fc',
    'dim': '#6e7681',
    'red': '#ff7b72',
    'yellow': '#d29922',
    'green': '#3fb950',
    'cyan': '#79c0ff',
}
SGR = {
    '0': 'default', '1': 'bold', '2': 'dim',
    '31': 'red', '32': 'green', '33': 'yellow', '36': 'cyan',
    '91': 'red', '92': 'green', '93': 'yellow', '96': 'cyan',
}
PROMPT = '\x1b[32m$ \x1b[0m'


def strip_ansi(text):
    """Plain text, for the transcript file."""
    return re.sub(r'\x1b\[[0-9;?]*[A-Za-z]', '', text)


def clean(text):
    """Drop escape sequences the renderer does not draw (cursor, paste mode)."""
    text = re.sub(r'\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)', '', text)
    return re.sub(r'\x1b\[[0-9;?]*[ -/]*[@-~]', lambda m: m.group(0) if m.group(0).endswith('m') else '', text)


def record():
    """Run the command in a pty. Returns (events, index of the last useful one)."""
    # Warm the page cache first: the recording should show the tool, not the
    # first cold read of a large node_modules.
    for command in COMMANDS:
        subprocess.run(command.split(), cwd=ROOT, capture_output=True)

    rc_path = os.path.join(tempfile.mkdtemp(), 'rc')
    with open(rc_path, 'w') as handle:
        handle.write(f"PS1='\\[\\e[32m\\]$ \\[\\e[0m\\]'\ncd {ROOT}\n")

    pid, fd = pty.fork()
    if pid == 0:  # child
        os.environ['TERM'] = 'xterm-256color'
        os.execvpe('bash', ['bash', '--noprofile', '--init-file', rc_path, '-i'], os.environ)

    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', ROWS, COLS, 0, 0))

    events = []
    started = time.time()

    def pump(timeout):
        ready, _, _ = select.select([fd], [], [], timeout)
        if not ready:
            return None
        try:
            data = os.read(fd, 65536)
        except OSError:
            return b''
        if not data:
            return b''
        events.append((round(time.time() - started, 3), data.decode('utf-8', 'replace')))
        return data

    time.sleep(0.4)
    pump(0.2)

    deadline = time.time() + 90
    for index, command in enumerate(COMMANDS):
        for char in command:
            os.write(fd, char.encode())
            pump(0.03)
            time.sleep(TYPE_DELAY)
        os.write(fd, b'\r')

        # Wait for the shell prompt to come back, which is the real signal that
        # the command finished. A cold machine gets a slower recording, not a
        # cut one.
        prompts = ''.join(text for _, text in events).count(PROMPT)
        while prompts < index + 2 and time.time() < deadline:
            if pump(0.2):
                prompts = ''.join(text for _, text in events).count(PROMPT)
        time.sleep(0.3)
        pump(0.2)

    last_useful = len(events)
    os.write(fd, b'exit\r')
    time.sleep(0.2)
    pump(0.2)
    os.close(fd)
    os.waitpid(pid, 0)
    return events[:last_useful]


def write_cast(events, path):
    header = {
        'version': 2,
        'width': COLS,
        'height': ROWS,
        'timestamp': int(time.time()),
        'env': {'SHELL': '/bin/bash', 'TERM': 'xterm-256color'},
    }
    with open(path, 'w') as handle:
        handle.write(json.dumps(header) + '\n')
        for offset, text in events:
            handle.write(json.dumps([offset, 'o', text]) + '\n')


def wrap(line, width):
    return [line[i:i + width] for i in range(0, max(len(line), 1), width)] or ['']


def screen_of(events, upto):
    """What the terminal shows after the first `upto` events, as a terminal
    would show it: wrapped at the pty width, scrolled to the last ROWS lines."""
    rows = ['']
    for _, chunk in events[:upto]:
        text = clean(chunk).replace('\r\n', '\n').replace('\r', '\n')
        for char in text:
            if char == '\n':
                current = rows.pop()
                rows.extend(wrap(current, COLS))
                rows.append('')
            elif char == '\x08':
                rows[-1] = rows[-1][:-1]
            else:
                rows[-1] += char
    current = rows.pop()
    rows.extend(wrap(current, COLS))
    return [row.rstrip() for row in rows][-ROWS:]


TOKEN = re.compile(r'(\x1b\[[0-9;]*m)')


def runs_of(line):
    """Split a line into (text, colour) runs by applying its SGR codes."""
    colour = 'default'
    out = []
    for part in TOKEN.split(line):
        if not part:
            continue
        if part.startswith('\x1b['):
            for code in part[2:-1].split(';'):
                colour = SGR.get(code, colour)
            continue
        out.append((part, colour))
    return out


def char_width(font, pointsize):
    out = subprocess.run(
        ['magick', '-font', font, '-pointsize', str(pointsize), 'label:' + 'M' * 10, '-format', '%w', 'info:'],
        capture_output=True, text=True, check=True,
    )
    return int(out.stdout) / 10.0


def render(screens, workdir, font):
    advance = char_width(font, POINTSIZE)
    line_height = round(POINTSIZE * 1.5)
    # Leave slack on the right: a full-width row ends exactly at the last
    # column, and annotate's metrics are a hair wider than the label: measure.
    width = int(advance * COLS) + 52
    height = line_height * ROWS + 30
    paths = []

    for index, screen in enumerate(screens):
        args = ['magick', '-size', f'{width}x{height}', 'xc:#0d1117', '-font', font, '-pointsize', str(POINTSIZE)]
        for row, line in enumerate(screen):
            y = 22 + row * line_height
            column = 0
            for text, colour in runs_of(line):
                # ImageMagick drops leading spaces from annotate text, so place
                # each run by its character column instead of trusting it.
                core = text.strip()
                lead = len(text) - len(text.lstrip())
                if core:
                    x = 18 + round(advance * (column + lead))
                    args += ['-fill', PALETTE.get(colour, PALETTE['default']), '-annotate', f'+{x}+{y}', core]
                column += len(text)
        path = os.path.join(workdir, f'frame-{index:03d}.png')
        subprocess.run(args + [path], check=True, capture_output=True)
        paths.append(path)
    return paths


# ImageMagick's default pixel cache cannot hold a hundred full-screen frames at
# once, so identical neighbours are merged and the GIF is assembled in chunks.
LIMITS = ['-limit', 'memory', '256MiB', '-limit', 'map', '512MiB', '-limit', 'disk', '4GiB']


def merge_identical(screens, delays):
    out_screens, out_delays = [], []
    for screen, delay in zip(screens, delays):
        if out_screens and screen == out_screens[-1]:
            out_delays[-1] = min(500, out_delays[-1] + delay)
            continue
        out_screens.append(screen)
        out_delays.append(delay)
    return out_screens, out_delays


def assemble(paths, delays, gif, chunk=20):
    workdir = tempfile.mkdtemp()
    parts = []
    for start in range(0, len(paths), chunk):
        part = os.path.join(workdir, f'part-{start // chunk:03d}.gif')
        args = ['magick', *LIMITS, '-loop', '0']
        for path, delay in zip(paths[start:start + chunk], delays[start:start + chunk]):
            args += ['-delay', str(delay), path]
        args += ['-layers', 'optimize', part]
        subprocess.run(args, check=True, capture_output=True)
        parts.append(part)

    current = parts[0]
    for part in parts[1:]:
        merged = os.path.join(workdir, f'merged-{len(parts)}-{os.path.basename(part)}')
        subprocess.run(['magick', *LIMITS, '-loop', '0', current, part, merged], check=True, capture_output=True)
        current = merged
    shutil.copy(current, gif)
    shutil.rmtree(workdir, ignore_errors=True)


def main():
    docs = os.path.join(ROOT, 'docs')
    os.makedirs(docs, exist_ok=True)
    events = record()
    write_cast(events, os.path.join(docs, 'demo.cast'))

    transcript = ''.join(strip_ansi(text) for _, text in events).replace('\r', '')
    lines = transcript.rstrip().split('\n')
    while lines and lines[-1].strip() in ('', '$'):
        lines.pop()
    with open(os.path.join(docs, 'demo-output.txt'), 'w') as handle:
        handle.write('\n'.join(lines) + '\n')

    # One frame per captured chunk. Typing gets real gaps; the report lands as
    # one burst, so give its first frame time to be read before the hold.
    screens, delays = [], []
    previous = 0.0
    for index, (offset, _) in enumerate(events):
        gap = offset - previous
        previous = offset
        screens.append(screen_of(events, index + 1))
        delays.append(max(6, min(120, round(gap * 100))))
    if screens:
        delays[-1] = 90
        screens.append(screens[-1])
        delays.append(round(HOLD_SECONDS * 100))

    screens, delays = merge_identical(screens, delays)

    workdir = tempfile.mkdtemp()
    paths = render(screens, workdir, 'DejaVu-Sans-Mono')

    gif = os.path.join(docs, 'demo.gif')
    assemble(paths, delays, gif)
    shutil.rmtree(workdir, ignore_errors=True)

    print(f'{len(paths)} frames, {os.path.getsize(gif) / 1024:.0f} KB -> {gif}')
    print(f'cast -> {os.path.join(docs, "demo.cast")}')
    print(f'transcript -> {os.path.join(docs, "demo-output.txt")}')


if __name__ == '__main__':
    sys.exit(main())
