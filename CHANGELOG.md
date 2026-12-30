# Changelog

## Unreleased

- Compare JSON exports locally in docs/review.html.
- Install the ai extra for Gemini support. Development installs retain the SDK.
- Add package smoke checks on three operating systems, separate Linux line and branch coverage checks.
- Run Build release evidence manually on main after CI passes and the package version is updated. Review the distributions, SHA256SUMS, provenance and Linux Python 3.12 base environment SBOM before tagging. The workflow does not publish a release.
