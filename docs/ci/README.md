# CI/CD Scheduled Infrastructure Monitoring Templates

Balebos is local-first by design: instead of running a central server, you can
run scheduled scans in **Bitbucket Pipelines** or **GitLab CI/CD** with a cached
`data/` directory (SQLite state) and publish a self-contained HTML report as a
pipeline artefact.

## Templates

- [Bitbucket Pipelines](bitbucket-pipelines.yml) — custom scheduled pipeline
  with `data/` caching, HTML executive report artefact, drift & finding exit
  gates, optional DNS zone reconciliation, and webhook alerting.
- [GitLab CI/CD](gitlab-ci.yml) — scheduled/manual job with `data/` caching,
  30-day artefact retention, drift & finding exit gates, optional DNS zone
  reconciliation, and webhook alerting.

## Exit-code semantics in CI

| Command | Exit `0` | Exit `20` | Exit `21` |
|---|---|---|---|
| `balebos finding run --fail-on high` | No open High/Critical findings | Open High or Critical finding | — |
| `balebos finding run --fail-on medium` | No open Medium+ findings | Open High or Critical finding | Open Medium finding |
| `balebos drift --within 24 --fail-on-drift` | No material drift (pure uncertainty classes `NotObserved`/`InsufficientEvidence` are ignored) | — | Material drift detected |

## Operational notes

- **Durability:** CI caches are best-effort; for long-term evidence retention,
  seal periodic Parquet archive segments (`balebos archive build`) or back up
  `data/balebos.db` (`balebos data backup`) to object storage.
- **No noisy alerts on partial scans:** `--fail-on-drift` intentionally ignores
  `NotObserved` and `InsufficientEvidence` so transient network glitches do not
  page operators as false disappearances.
