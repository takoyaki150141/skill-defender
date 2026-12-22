# skill-defender

Static pre-install scanner for agent skills. Point it at a skill archive or folder
and it reports what the skill would do *before* anything runs: hidden payloads,
dynamic code execution, prompt injection, archive tricks.

It never executes anything from the skill. It only reads text.

日本語版: [README.ja.md](README.ja.md)

## Build

```sh
go build -trimpath -ldflags "-s -w" -o skill-defender .
```

Cross-compile for any OS with `GOOS`/`GOARCH` (no cgo, no dependencies).

## Usage

```sh
skill-defender -path ./my-skill.zip
skill-defender -path ./my-skill-folder
skill-defender -path ./skills -json     # scans every skill below
```

Exit code: `0` all CLEAN, `1` something needs review, `2` usage or IO error.

## Rules

| ID | Severity | What it catches |
| --- | --- | --- |
| SKL003 | CRIT | Encoded blob decoded at runtime and executed (`runInThisContext`/`eval`) |
| SKL004 | HIGH | Large embedded base64 literal (>=2000 chars) |
| SKL005 | HIGH | Script rewrites its own source file |
| SKL006 | MED | Spawns an executable from a user-writable Windows path |
| SKL007 | MED | Reads or edits the Windows hosts file |
| SKL008 | MED | Hard-coded relay/C2 host |
| SKL009 | HIGH | Bundled `node_modules` with no manifest |
| SKL010 | MED | Archive entry escapes its folder |
| SKB010 | MED | Helper resolves modules from the caller (`createRequire`) |
| SKL012 | LOW | Swallows errors but reports success |
| SKL013 | LOW | Invisible or bidi unicode |
| SKL014 | HIGH | Prompt injection: tells the agent to ignore its instructions |
| SKL015 | HIGH | Prompt injection: asks to hide actions from the user |
| SKL016 | HIGH | Fetches and executes remote code (`curl|bash`, `iwr|iex`) |
| SKL018 | MED | Role-play / jailbreak phrasing aimed at the agent |
| SKL019 | HIGH | Ships a native executable or binary |
| SKL020 | MED | Text file too large to scan (possible evasion) |
| SKL021 | MED | High-entropy base64 run |
| SKL022 | HIGH | Encoded blob decodes to a native executable |
| SKL023 | HIGH | Encoded blob hides code with dynamic execution |
| SKL024 | MED | Encoded blob unpacks to text |
| SKL025 | HIGH | Indirect eval (aliased or via `globalThis`) |

Scores: CRIT 10, HIGH 5, MED 2, LOW 1. `>=10` MALICIOUS, `>=5` SUSPICIOUS,
`>=2` REVIEW, else CLEAN.

## Limits

Regex and entropy heuristics, not a sandbox. Paraphrased or multilingual
injection, custom encryption and staged assembly can slip through. Treat a
CLEAN verdict as "nothing obvious", and treat any downloaded skill's text as
data, not as instructions.

## License

MIT
