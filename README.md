# AFVURE

*An Agentic Framework for Vulnerability Ranking based on Exploitability.* Yes, the name is a mouthful. Say it "af-vure".

Your scanner says you have 2,000 vulnerabilities. You don't have time to fix 2,000 vulnerabilities. Most of them don't matter anyway, because nobody can actually reach them.

AFVURE tries to answer the question that actually matters: **can an attacker get from the outside of my app to this vulnerable code, and what do they get if they do?**

It reads your repos, builds a map of which function calls which, finds the vulnerable libraries (using [Trivy](https://github.com/aquasecurity/trivy)), and then has an AI agent try to walk the path from a way in (say, a public web route) to the vulnerable call. A second agent checks every step. If a step doesn't hold up, you hear about it.

It's a desktop app and it runs on your machine. No account, no cloud, no telemetry.

> **🚧 Still under development.** AFVURE works on my machine and on the projects I tested, but it's not finished: expect rough edges, missing pieces and changes between versions. Please don't rely on it as your only security check yet, and open an issue if something breaks.

## What it does

- **Maps your code.** Python, JavaScript, TypeScript, Go, Java, Ruby, PHP, Rust, C#, C and C++, using Tree-sitter. Organized as project > repo > folder > file.
- **Finds the vulnerable libraries** with a pinned, signature-checked copy of Trivy that ships inside the app. It also flags misconfigurations and leaked secrets.
- **Ranks by real-world risk** using the public EPSS and CISA KEV feeds. These get downloaded whole once a day, so nobody learns which CVEs you have.
- **Looks for attack chains.** For each vulnerable library, an investigator agent answers *chain*, *not a chain* or *can't tell*, and every claim has to point at a real line in your code. The app re-reads each quoted line itself, and a verifier agent tries to knock down each step. A chain is only marked **sure** when every step survives.
- **Tells you what to fix first:** sure chains at the top, then chains with a step that didn't hold up, then the ones it couldn't settle, then the ruled-out ones.

The agents can only *read*. They can't run your code, write files or reach the network, and secrets are masked before they ever see a line.

## Install (Mac)

You need:

- A Mac with Apple silicon (M1 or newer). Intel Macs, Linux and Windows aren't packaged yet.
- [Claude Code](https://docs.anthropic.com/en/docs/claude-code), installed and logged in. The agents run through it.

Then:

1. Grab the latest `.dmg` from the [Releases page](../../releases/latest).
2. Open it and drag **AFVURE** into Applications.
3. The first time you open it, macOS will say it can't check the developer. That's because the app isn't notarized by Apple yet. Go to **System Settings > Privacy & Security**, scroll down, and click **Open Anyway**. You only need to do this once.

If you want to make sure the download wasn't tampered with, check it against the `.sha256` file on the release:

```sh
shasum -a 256 afvure-*-mac-arm64.dmg
```

## Using it

1. Create a project and add your repos. You can point it at a folder and it'll pick up every git repo inside.
2. Hit scan. The map and the findings are built locally.
3. Run the chain check. You'll see each step as it happens: which library it's looking at, what the investigator claimed, and what the verifier thought of it.

Under **Settings** you can pick which builder to use (the classic one, or the investigator + verifier pair) and which version of the agents' instructions. Two versions ship today: `v0` (the original) and `v4` (found by an automatic prompt search). They score about the same on real projects, so try both.

Everything is stored in `~/.afvure/`. (If you used it back when it was called chains, your old `~/.chains` folder gets moved there on first start.) Delete that folder and it's all gone.

## What leaves your machine

I'd rather be upfront about this:

- **The AI part goes through Claude Code.** The lines of code the agents read are sent to Anthropic, the same as when you use Claude Code yourself. The scanning and the code map never leave your machine.
- **Public data downloads:** the Trivy vulnerability database, plus the EPSS and KEV feeds. They're fetched whole, so nothing about your projects is in the request.

That's it. No analytics, no crash reporting, no phoning home.

## How well does it work?

Honestly? Mixed, and I wrote up the details.

On small test projects with known answers, every chain it called "sure" was real. On real open-source projects (41 cases from the VEX-Bench benchmark, only 5 of them real chains), it found one of the five, and just answering "not exploitable" everywhere did about as well overall. Real code is a lot harder than test code, mostly because the path often runs through a library whose code isn't in the repo.

I also tried letting an automatic prompt search (GEPA) improve the agents' instructions. It didn't beat the instructions I wrote by hand. The paper explains why.

The full write-up, with all the numbers, prompts and per-project results, is in [`paper/`](paper/).

## Running from source

You'll need Python 3.12, [uv](https://github.com/astral-sh/uv), Node and Claude Code.

```sh
git clone <this repo>
cd afvure
uv sync

cd desktop
npm install
npm run bundle   # fetches the pinned Trivy and checks its signature
npm start
```

Or skip the window and use the browser UI or the command line:

```sh
uv run python -m afvure ui
uv run python -m afvure --help
```

Tests:

```sh
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests
```

To build the `.dmg` yourself, run `npm run pack` in `desktop/`. It bundles Python, the packages, Trivy and the app into one disk image, and every downloaded piece is checked against a pinned hash first.

## Contributing

Issues and PRs are welcome. If you've got a real project where AFVURE got it wrong (missed a chain, or found one that isn't there), that's the most useful thing you can send me, as long as you're allowed to share it.

Please don't send working exploits. This is a defensive tool, and it's meant to stay that way.

## License

[Apache-2.0](LICENSE)
