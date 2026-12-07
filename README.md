# Secure

This repository is the central, auditable inventory of security evidence for
the `uug-ai` organization. It gives security officers and engineering teams one
place to review software composition, known vulnerabilities, security-control
coverage, and trends across projects.

This repository is **public by design** so customers, users, security officers,
and engineering teams can inspect the available evidence. A missing or stale
record is a coverage gap, not proof that a project has no vulnerabilities.
Everything committed here is public information and must be approved for
external disclosure.

## Security guidance

The [container image hardening guide](containers/image-hardening.md) documents
image build, release, and customer runtime expectations, imported from
[UUG Learn](https://learn.uug.ai/guides/security/image-hardening/) for further
development here. This guidance describes required practices; it is not evidence
that a particular image implements them or a claim of CIS compliance.

## Evidence inventory

| Area | Location | State |
| --- | --- | --- |
| SPDX SBOMs | [`sboms/`](sboms/) | Automated daily |
| SBOM coverage | [`sboms/index.json`](sboms/index.json) | Automated daily |
| Container vulnerability scans | [`containers/`](containers/) | Automated daily |
| Container scan coverage | [`containers/index.json`](containers/index.json) | Awaiting first scan |
| Critical/high vulnerability aggregate | [`cves/`](cves/) | Automated with container scans |
| Critical/high occurrence data | [`cves/index.json`](cves/index.json) | Awaiting first scan |
| Security metrics | [`metrics/`](metrics/) | Planned |
| Protection controls | [`controls/control-register.md`](controls/control-register.md) | Initial assessment register |

<!-- CONTAINER_SCAN_START -->
## Container image security overview

Generated at `2026-12-06T03:48:26Z` from the newest tagged GHCR image available for each approved project. Scores use the highest detected severity: 100 clean, 80 low, 60 medium, 30 high, and 0 critical. An unavailable image is a coverage gap, not a clean result.

| Repository | Scan | Risk | Score | Tag | Critical | High | Medium | Low | Fixable C/H | Report |
| --- | --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | --- |
| [factory](https://github.com/uug-ai/factory) | stale | Unknown | 40/100 | latest | 0 | 0 | 0 | 0 | 0/0 | [Trivy](containers/factory/trivy.json) |
| [hub-anpr](https://github.com/uug-ai/hub-anpr) | scanned | Unknown | 40/100 | latest | 0 | 0 | 0 | 0 | 0/0 | [Trivy](containers/hub-anpr/trivy.json) |
| [hub-api](https://github.com/uug-ai/hub-api) | stale | Clean | 100/100 | v1.11.82-debug | 0 | 0 | 0 | 0 | 0/0 | [Trivy](containers/hub-api/trivy.json) |
| [hub-audit](https://github.com/uug-ai/hub-audit) | stale | Unknown | 40/100 | latest | 0 | 0 | 0 | 0 | 0/0 | [Trivy](containers/hub-audit/trivy.json) |
| [hub-cleanup](https://github.com/uug-ai/hub-cleanup) | stale | Unknown | 40/100 | latest | 0 | 0 | 0 | 0 | 0/0 | [Trivy](containers/hub-cleanup/trivy.json) |
| [hub-frontend](https://github.com/uug-ai/hub-frontend) | stale | Clean | 100/100 | latest | 0 | 0 | 0 | 0 | 0/0 | [Trivy](containers/hub-frontend/trivy.json) |
| [hub-loitering](https://github.com/uug-ai/hub-loitering) | stale | Unknown | 40/100 | latest | 0 | 0 | 0 | 0 | 0/0 | [Trivy](containers/hub-loitering/trivy.json) |
| [hub-monitor-device](https://github.com/uug-ai/hub-monitor-device) | stale | Clean | 100/100 | staging-45420744253-1 | 0 | 0 | 0 | 0 | 0/0 | [Trivy](containers/hub-monitor-device/trivy.json) |
| [hub-objecttracking](https://github.com/uug-ai/hub-objecttracking) | stale | High | 30/100 | latest-gpu | 0 | 19 | 901 | 126 | 0/19 | [Trivy](containers/hub-objecttracking/trivy.json) |
| [hub-pipeline-analysis](https://github.com/uug-ai/hub-pipeline-analysis) | stale | Unknown | 40/100 | latest | 0 | 0 | 0 | 0 | 0/0 | [Trivy](containers/hub-pipeline-analysis/trivy.json) |
| [hub-pipeline-classifier](https://github.com/uug-ai/hub-pipeline-classifier) | scanned | Critical | 0/100 | latest | 47 | 1140 | 5197 | 2137 | 24/324 | [Trivy](containers/hub-pipeline-classifier/trivy.json) |
| [hub-pipeline-counting](https://github.com/uug-ai/hub-pipeline-counting) | stale | Unknown | 40/100 | latest | 0 | 0 | 0 | 0 | 0/0 | [Trivy](containers/hub-pipeline-counting/trivy.json) |
| [hub-pipeline-dominantcolors](https://github.com/uug-ai/hub-pipeline-dominantcolors) | stale | High | 30/100 | latest | 0 | 5 | 2 | 0 | 0/5 | [Trivy](containers/hub-pipeline-dominantcolors/trivy.json) |
| [hub-pipeline-event](https://github.com/uug-ai/hub-pipeline-event) | stale | Unknown | 40/100 | latest | 0 | 0 | 0 | 0 | 0/0 | [Trivy](containers/hub-pipeline-event/trivy.json) |
| [hub-pipeline-export](https://github.com/uug-ai/hub-pipeline-export) | stale | High | 30/100 | latest | 0 | 1 | 2 | 0 | 0/1 | [Trivy](containers/hub-pipeline-export/trivy.json) |
| [hub-pipeline-monitor](https://github.com/uug-ai/hub-pipeline-monitor) | stale | High | 30/100 | latest | 0 | 22 | 15 | 3 | 0/22 | [Trivy](containers/hub-pipeline-monitor/trivy.json) |
| [hub-pipeline-notification](https://github.com/uug-ai/hub-pipeline-notification) | stale | High | 30/100 | latest | 0 | 1 | 2 | 0 | 0/1 | [Trivy](containers/hub-pipeline-notification/trivy.json) |
| [hub-pipeline-notification-test](https://github.com/uug-ai/hub-pipeline-notification-test) | stale | High | 30/100 | latest | 0 | 1 | 2 | 0 | 0/1 | [Trivy](containers/hub-pipeline-notification-test/trivy.json) |
| [hub-pipeline-redaction](https://github.com/uug-ai/hub-pipeline-redaction) | stale | Critical | 0/100 | latest | 8 | 100 | 706 | 248 | 8/100 | [Trivy](containers/hub-pipeline-redaction/trivy.json) |
| [hub-pipeline-sequence](https://github.com/uug-ai/hub-pipeline-sequence) | stale | Unknown | 40/100 | latest | 0 | 0 | 0 | 0 | 0/0 | [Trivy](containers/hub-pipeline-sequence/trivy.json) |
| [hub-pipeline-sprite](https://github.com/uug-ai/hub-pipeline-sprite) | stale | High | 30/100 | latest | 0 | 5 | 2 | 0 | 0/5 | [Trivy](containers/hub-pipeline-sprite/trivy.json) |
| [hub-pipeline-throttler](https://github.com/uug-ai/hub-pipeline-throttler) | stale | Unknown | 40/100 | latest | 0 | 0 | 0 | 0 | 0/0 | [Trivy](containers/hub-pipeline-throttler/trivy.json) |
| [hub-pipeline-thumbnail](https://github.com/uug-ai/hub-pipeline-thumbnail) | stale | Unknown | 40/100 | latest | 0 | 0 | 0 | 0 | 0/0 | [Trivy](containers/hub-pipeline-thumbnail/trivy.json) |
| [hub-proxy](https://github.com/uug-ai/hub-proxy) | unavailable | Unavailable | - | - | 0 | 0 | 0 | 0 | 0/0 | - |
| [hub-reactivatesubscriptions](https://github.com/uug-ai/hub-reactivatesubscriptions) | unavailable | Unavailable | - | - | 0 | 0 | 0 | 0 | 0/0 | - |
| [hub-stitching](https://github.com/uug-ai/hub-stitching) | unavailable | Unavailable | - | - | 0 | 0 | 0 | 0 | 0/0 | - |
| [hub-vault-forwarder](https://github.com/uug-ai/hub-vault-forwarder) | unavailable | Unavailable | - | - | 0 | 0 | 0 | 0 | 0/0 | - |
| [hub-vlm](https://github.com/uug-ai/hub-vlm) | stale | High | 30/100 | latest | 0 | 5 | 2 | 0 | 0/5 | [Trivy](containers/hub-vlm/trivy.json) |
| [hub-workflows](https://github.com/uug-ai/hub-workflows) | stale | Unknown | 40/100 | latest | 0 | 0 | 0 | 0 | 0/0 | [Trivy](containers/hub-workflows/trivy.json) |
| [hub-workflows-forwarder](https://github.com/uug-ai/hub-workflows-forwarder) | stale | Unknown | 40/100 | latest | 0 | 0 | 0 | 0 | 0/0 | [Trivy](containers/hub-workflows-forwarder/trivy.json) |
| [vault](https://github.com/uug-ai/vault) | stale | Unknown | 40/100 | latest | 0 | 0 | 0 | 0 | 0/0 | [Trivy](containers/vault/trivy.json) |
<!-- CONTAINER_SCAN_END -->

<!-- SBOM_QUALITY_START -->
## SBOM quality overview

Generated at `2026-12-07T02:27:55Z`. Quality combines document metadata (20%), package identity (30%), licensing (20%), provenance (15%), and relationships (15%).

Legend: 🟢 85-100, 🟡 70-84, 🟠 50-69, 🔴 0-49 or unavailable. This measures SBOM completeness, not vulnerability severity.

| Repository | Collection | Quality | Score | Packages | Versioned | Licensed | PURL | Details |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| [factory](https://github.com/uug-ai/factory) | collected | 🟢 Excellent | 91/100 | 1008 | 100% | 99% | 100% | [Breakdown](sboms/factory/README.md) · [SPDX](sboms/factory/sbom.spdx.json) |
| [hub-anpr](https://github.com/uug-ai/hub-anpr) | collected | 🟢 Excellent | 89/100 | 75 | 100% | 83% | 100% | [Breakdown](sboms/hub-anpr/README.md) · [SPDX](sboms/hub-anpr/sbom.spdx.json) |
| [hub-api](https://github.com/uug-ai/hub-api) | collected | 🟢 Excellent | 90/100 | 199 | 100% | 90% | 100% | [Breakdown](sboms/hub-api/README.md) · [SPDX](sboms/hub-api/sbom.spdx.json) |
| [hub-audit](https://github.com/uug-ai/hub-audit) | unavailable | 🔴 Unavailable | 0/100 | 0 | 0% | 0% | 0% | [Breakdown](sboms/hub-audit/README.md) |
| [hub-cleanup](https://github.com/uug-ai/hub-cleanup) | collected | 🟢 Excellent | 89/100 | 74 | 100% | 86% | 100% | [Breakdown](sboms/hub-cleanup/README.md) · [SPDX](sboms/hub-cleanup/sbom.spdx.json) |
| [hub-frontend](https://github.com/uug-ai/hub-frontend) | collected | 🟢 Excellent | 91/100 | 1334 | 100% | 99% | 100% | [Breakdown](sboms/hub-frontend/README.md) · [SPDX](sboms/hub-frontend/sbom.spdx.json) |
| [hub-loitering](https://github.com/uug-ai/hub-loitering) | collected | 🟢 Excellent | 89/100 | 64 | 100% | 89% | 100% | [Breakdown](sboms/hub-loitering/README.md) · [SPDX](sboms/hub-loitering/sbom.spdx.json) |
| [hub-monitor-device](https://github.com/uug-ai/hub-monitor-device) | collected | 🟢 Excellent | 91/100 | 65 | 100% | 92% | 100% | [Breakdown](sboms/hub-monitor-device/README.md) · [SPDX](sboms/hub-monitor-device/sbom.spdx.json) |
| [hub-objecttracking](https://github.com/uug-ai/hub-objecttracking) | collected | 🟢 Excellent | 89/100 | 69 | 100% | 86% | 100% | [Breakdown](sboms/hub-objecttracking/README.md) · [SPDX](sboms/hub-objecttracking/sbom.spdx.json) |
| [hub-pipeline-analysis](https://github.com/uug-ai/hub-pipeline-analysis) | collected | 🟢 Excellent | 89/100 | 82 | 100% | 88% | 100% | [Breakdown](sboms/hub-pipeline-analysis/README.md) · [SPDX](sboms/hub-pipeline-analysis/sbom.spdx.json) |
| [hub-pipeline-classifier](https://github.com/uug-ai/hub-pipeline-classifier) | collected | 🟢 Excellent | 86/100 | 62 | 100% | 89% | 100% | [Breakdown](sboms/hub-pipeline-classifier/README.md) · [SPDX](sboms/hub-pipeline-classifier/sbom.spdx.json) |
| [hub-pipeline-counting](https://github.com/uug-ai/hub-pipeline-counting) | collected | 🟢 Excellent | 89/100 | 63 | 100% | 87% | 100% | [Breakdown](sboms/hub-pipeline-counting/README.md) · [SPDX](sboms/hub-pipeline-counting/sbom.spdx.json) |
| [hub-pipeline-dominantcolors](https://github.com/uug-ai/hub-pipeline-dominantcolors) | collected | 🟢 Excellent | 91/100 | 80 | 100% | 91% | 100% | [Breakdown](sboms/hub-pipeline-dominantcolors/README.md) · [SPDX](sboms/hub-pipeline-dominantcolors/sbom.spdx.json) |
| [hub-pipeline-event](https://github.com/uug-ai/hub-pipeline-event) | collected | 🟢 Excellent | 89/100 | 48 | 100% | 85% | 100% | [Breakdown](sboms/hub-pipeline-event/README.md) · [SPDX](sboms/hub-pipeline-event/sbom.spdx.json) |
| [hub-pipeline-export](https://github.com/uug-ai/hub-pipeline-export) | collected | 🟢 Excellent | 91/100 | 98 | 100% | 91% | 100% | [Breakdown](sboms/hub-pipeline-export/README.md) · [SPDX](sboms/hub-pipeline-export/sbom.spdx.json) |
| [hub-pipeline-monitor](https://github.com/uug-ai/hub-pipeline-monitor) | collected | 🟢 Excellent | 91/100 | 80 | 100% | 90% | 100% | [Breakdown](sboms/hub-pipeline-monitor/README.md) · [SPDX](sboms/hub-pipeline-monitor/sbom.spdx.json) |
| [hub-pipeline-notification](https://github.com/uug-ai/hub-pipeline-notification) | collected | 🟢 Excellent | 90/100 | 102 | 100% | 90% | 100% | [Breakdown](sboms/hub-pipeline-notification/README.md) · [SPDX](sboms/hub-pipeline-notification/sbom.spdx.json) |
| [hub-pipeline-notification-test](https://github.com/uug-ai/hub-pipeline-notification-test) | collected | 🟢 Excellent | 89/100 | 84 | 100% | 89% | 100% | [Breakdown](sboms/hub-pipeline-notification-test/README.md) · [SPDX](sboms/hub-pipeline-notification-test/sbom.spdx.json) |
| [hub-pipeline-redaction](https://github.com/uug-ai/hub-pipeline-redaction) | collected | 🟢 Excellent | 89/100 | 76 | 100% | 82% | 100% | [Breakdown](sboms/hub-pipeline-redaction/README.md) · [SPDX](sboms/hub-pipeline-redaction/sbom.spdx.json) |
| [hub-pipeline-sequence](https://github.com/uug-ai/hub-pipeline-sequence) | collected | 🟢 Excellent | 89/100 | 85 | 100% | 84% | 100% | [Breakdown](sboms/hub-pipeline-sequence/README.md) · [SPDX](sboms/hub-pipeline-sequence/sbom.spdx.json) |
| [hub-pipeline-sprite](https://github.com/uug-ai/hub-pipeline-sprite) | collected | 🟢 Excellent | 89/100 | 77 | 100% | 88% | 100% | [Breakdown](sboms/hub-pipeline-sprite/README.md) · [SPDX](sboms/hub-pipeline-sprite/sbom.spdx.json) |
| [hub-pipeline-throttler](https://github.com/uug-ai/hub-pipeline-throttler) | collected | 🟢 Excellent | 89/100 | 76 | 100% | 89% | 100% | [Breakdown](sboms/hub-pipeline-throttler/README.md) · [SPDX](sboms/hub-pipeline-throttler/sbom.spdx.json) |
| [hub-pipeline-thumbnail](https://github.com/uug-ai/hub-pipeline-thumbnail) | collected | 🟢 Excellent | 90/100 | 81 | 100% | 90% | 100% | [Breakdown](sboms/hub-pipeline-thumbnail/README.md) · [SPDX](sboms/hub-pipeline-thumbnail/sbom.spdx.json) |
| [hub-proxy](https://github.com/uug-ai/hub-proxy) | collected | 🟢 Excellent | 87/100 | 27 | 100% | 74% | 100% | [Breakdown](sboms/hub-proxy/README.md) · [SPDX](sboms/hub-proxy/sbom.spdx.json) |
| [hub-reactivatesubscriptions](https://github.com/uug-ai/hub-reactivatesubscriptions) | collected | 🟢 Excellent | 89/100 | 60 | 100% | 87% | 100% | [Breakdown](sboms/hub-reactivatesubscriptions/README.md) · [SPDX](sboms/hub-reactivatesubscriptions/sbom.spdx.json) |
| [hub-stitching](https://github.com/uug-ai/hub-stitching) | unavailable | 🔴 Unavailable | 0/100 | 0 | 0% | 0% | 0% | [Breakdown](sboms/hub-stitching/README.md) |
| [hub-vault-forwarder](https://github.com/uug-ai/hub-vault-forwarder) | collected | 🟢 Excellent | 88/100 | 8 | 100% | 88% | 100% | [Breakdown](sboms/hub-vault-forwarder/README.md) · [SPDX](sboms/hub-vault-forwarder/sbom.spdx.json) |
| [hub-vlm](https://github.com/uug-ai/hub-vlm) | unavailable | 🔴 Unavailable | 0/100 | 0 | 0% | 0% | 0% | [Breakdown](sboms/hub-vlm/README.md) |
| [hub-workflows](https://github.com/uug-ai/hub-workflows) | collected | 🟢 Excellent | 91/100 | 141 | 100% | 91% | 100% | [Breakdown](sboms/hub-workflows/README.md) · [SPDX](sboms/hub-workflows/sbom.spdx.json) |
| [hub-workflows-forwarder](https://github.com/uug-ai/hub-workflows-forwarder) | unavailable | 🔴 Unavailable | 0/100 | 0 | 0% | 0% | 0% | [Breakdown](sboms/hub-workflows-forwarder/README.md) |
| [vault](https://github.com/uug-ai/vault) | collected | 🟢 Excellent | 91/100 | 1216 | 100% | 99% | 100% | [Breakdown](sboms/vault/README.md) · [SPDX](sboms/vault/sbom.spdx.json) |
<!-- SBOM_QUALITY_END -->

## SBOM collection

The [Collect product SBOMs](.github/workflows/collect-sboms.yml) workflow
runs daily at 02:17 UTC and can also be started manually. It:

1. Lists repositories visible to the read-only organization token and selects
   names beginning with `hub` plus the exact `factory` and `vault` repositories,
   except repositories explicitly excluded after retirement.
2. Downloads each selected repository's SPDX SBOM from GitHub's Dependency
   Graph API.
3. Fills download locations and declared licenses that GitHub leaves
   unasserted, using package URLs, deps.dev, and the PyPI JSON API, as
   described in [`sboms/README.md`](sboms/README.md#enrichment). Then writes
   collection metadata to `sboms/<repository>/status.json` and, when
   available, the document to `sboms/<repository>/sbom.spdx.json`.
4. Scores document metadata, package identity, licensing, provenance, and SPDX
   relationships, then updates the quality table above.
5. Updates `sboms/index.json` with collection status, quality metrics, and
   coverage totals.
6. Preserves the last successful document and marks it `stale` when a refresh
   fails.
7. Commits changed evidence with the repository-scoped GitHub Actions token.
   Rejected non-fast-forward pushes are rebased onto the latest `main` and
   retried up to three times.

The collector ignores every repository outside `hub*`, `factory`, and `vault`.
It also excludes the retired `hub-background-notifcation-digest`, `hub-license`,
`hub-mobile`, `hub-pipeline`, `hub-pipeline-classifier-yolov3`, and
`hub-pipeline-licenseplate` repositories. When the scope changes, generated
directories and index entries that are no longer selected are removed during
the next successful collection. Archived or private target repositories are
included when visible to the token, so grant private access only when the
repository name and SBOM are approved for public disclosure.

## Container image scanning

The [Scan product container images](.github/workflows/scan-containers.yml)
workflow runs separately each day at 03:47 UTC and can be started manually. It
uses the approved repositories in `sboms/index.json`, discovers the newest
tagged `ghcr.io/uug-ai/<repository>` package version, scans its immutable digest
with Trivy, and writes raw reports plus summary metadata under `containers/`.
It also groups critical and high findings by advisory identifier under `cves/`,
counting each affected package record as one occurrence and listing the unique
affected repositories and package versions. Medium and lower findings remain
available in the raw reports but are not included in the CVE aggregate.

Projects without a matching tagged image remain visible as `unavailable`.
Transient package or scanner failures preserve the last successful report as
`stale`. The root overview scores the highest detected severity as 100 clean,
80 low, 60 medium, 30 high, or 0 critical and shows vulnerability and fixable
critical/high counts. This is a triage score, not a guarantee that an image is
secure.

### Required setup

Grant the existing `TOKEN` organization secret to this repository. The workflow
uses it only to read organization repositories and their SBOMs. The token should
ideally be owned by a dedicated automation account and limited to:

- Repository access to the `hub*`, `factory`, and `vault` repositories whose
   SBOMs are approved for public disclosure.
- `Contents: read` repository permission; metadata read access is implicit.
- `read:packages` scope and access to each GHCR package approved for public
   vulnerability reporting.
- No write permissions.

An existing token with broader permissions will work, but reducing it to these
permissions limits the impact of accidental exposure or workflow compromise.

The repository's Actions settings must allow `GITHUB_TOKEN` to write contents so
the workflow can push refreshed evidence. If `main` is protected against direct
pushes, grant the security bot an appropriate bypass or change the final step to
open a pull request.

GitHub Dependency Graph must be enabled for each target repository. Target
repositories where it is disabled or inaccessible remain visible in the index
as `unavailable` rather than silently disappearing.

## Trust model

- The evidence repository is public to provide transparent, reviewable security
   information.
- Cross-repository credentials are read-only and scoped to collection.
- Generated records retain their source repository and API endpoint.
- Workflow actions are pinned to immutable commit SHAs.
- Collection errors are evidence and remain visible in the coverage index.
- Changes to controls and manually maintained assessments require review.

Do not store credentials, private repository evidence that has not been approved
for disclosure, exploit details, customer data, or confidential incident
material in this repository. Use the approved private incident process for
sensitive operational information.

## Development

The collector uses only the Go standard library.

```bash
GOWORK=off go test ./...
GH_TOKEN=<read-only-token> GOWORK=off go run ./cmd/collect-sboms
GOWORK=off go run ./cmd/collect-sboms -refresh-existing
export GH_TOKEN=<read-only-token>
export TRIVY_USERNAME=<token-owner>
export TRIVY_PASSWORD="$GH_TOKEN"
GOWORK=off go run ./cmd/scan-containers
```
