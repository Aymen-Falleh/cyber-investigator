# CyberInvestigator

After a break-in, the evidence is buried in a huge log file and the explanation is spread across hundreds of threat reports. CyberInvestigator reads the logs, investigates on its own, and tells you what happened, what it resembles, what may come next, and what to do, with a source for every claim.

> **Work in progress.** The log readers, privacy filter and web attack detection work. The knowledge graph, investigator and 3D interface are being built. See [progress](docs/progress.md) and the [full plan](docs/plan.md).

## Development

Needs [uv](https://docs.astral.sh/uv/).

```bash
cd backend && uv sync
make check-backend   # from the project root: lint, types and tests
```

## Licence

[MIT](LICENSE)
