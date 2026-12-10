# P25 Installation

P25 is a Bun application distributed either as a single compiled binary or run
from source. Linux is the primary platform; macOS is supported.

## Prerequisites

- **Bun 1.3+.** The repo pins `bun@1.3.14` (`/home/user/P25/package.json`,
  `"packageManager": "bun@1.3.14"`); 1.4.x also works. Install from
  <https://bun.sh>.
- **Git**, to clone the repository for a source build.
- **Optional external security tools** (nmap, nuclei, gobuster, netexec,
  sqlmap, and others). P25 does not require these at install time - they are
  detected (and optionally installed) at runtime by the `ensure_tools` tool. See
  `docs/TOOL-INTEGRATIONS.md`.

## Option A: run / build from source (reliable)

Clone the repo and install dependencies from the workspace root:

```bash
git clone https://github.com/stan-ley-tech/P25.git
cd P25
bun install
```

`bun install` runs a `postinstall` that executes `fix-node-pty` in
`packages/core` (`package.json:12`).

### Run the TUI directly from source

```bash
bun run dev
```

The root `dev` script launches the app's entry point
(`package.json:9` → `bun run --cwd packages/opencode --conditions=browser
src/index.ts`), which with no subcommand starts the interactive TUI.

### Build a single self-contained binary

```bash
cd packages/opencode
bun run build --single --skip-embed-web-ui
```

This runs `script/build.ts` (`packages/opencode/package.json:14`). `--single`
builds only the current platform (`build.ts:20`, `:131`); `--skip-embed-web-ui`
skips embedding the web UI bundle (`build.ts:25`). The compiler emits the binary
at:

```
packages/opencode/dist/p25-<os>-<arch>/bin/p25
```

(`build.ts:198`, `outfile: dist/<name>/bin/p25`). Skills are inlined and seeded
to `~/.p25/skills/bundled` on first run, so the binary is self-contained. Copy or
symlink that `p25` binary onto your `PATH`.

## Option B: install script

An installer is provided at the repo root (`install.sh`):

```bash
curl -fsSL https://raw.githubusercontent.com/stan-ley-tech/P25/main/install.sh | bash
```

The script detects OS, architecture, libc (including musl) and AVX2
(`install.sh`), resolves the latest release tag from the GitHub API, downloads
the matching archive (`p25-<os>-<arch>[...].tar.gz` on Linux, `.zip` on macOS)
from the `stan-ley-tech/P25` repo, extracts `./<asset>/bin/p25`, and installs it
to `~/.local/bin` by default.

Environment overrides: `P25_VERSION` (specific version), `P25_INSTALL` (install
directory, default `~/.local/bin`), `P25_REPO` (default `stan-ley-tech/P25`).

> **Note:** the install script requires published GitHub Releases. If no release
> has been published yet, the script will fail to resolve a version or download -
> in that case use the source build (Option A), which is the reliable path.

## First run

1. Configure an LLM provider / API key:

   ```bash
   p25 auth login
   ```

   (The auth/login flow is the `console` command; `p25 providers` manages
   providers and `p25 models` lists available models. See
   `docs/CONFIGURATION.md`.)

2. Start interactively, or run a one-shot engagement headlessly:

   ```bash
   p25                 # interactive TUI
   p25 run "..."       # headless / one-shot run
   ```

From source, substitute `bun run dev -- <args>` for `p25 <args>`.

## Platform notes

- **Linux** is the primary target; release archives are `.tar.gz` and support
  glibc and musl, with AVX2 / baseline variants.
- **macOS** is supported; release archives are `.zip`.
- The installer treats Windows (`MINGW/MSYS/CYGWIN`) as a recognized OS for
  detection, but Linux/macOS are the documented, supported platforms.
