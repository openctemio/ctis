# Changelog: the SARIF adapter

Module `github.com/openctemio/ctis/v2/interop/sarif`, released with tags `v2/interop/sarif/vX.Y.Z`. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/). An upstream SARIF release changes this adapter only ([docs/interop.md](../../../docs/interop.md)).

## [Unreleased]

### Added

- The code around a location travels as SARIF `contextRegion` (section 3.29.5), both ways: a finding location and every code flow step write `context_snippet` / `context_start_line` as `physicalLocation.contextRegion` (start line, end line, text), and the importer reads it back (credentials masked). Requires core v2 with data flow `context_snippet`.

## [0.1.0] - 2026-11-03

First release: the SARIF code moved out of the CTIS core module (CTIS 2.0).

- Upstream SARIF 2.1.0: import and export; the rule catalog (rules[] and rule_ref).
- One mapping directory per upstream version, run by `interop/engine`; vendored upstream schema under `schemas/` (sha256 in `interop/upstreams.json`); vectors in `conformance/interop/sarif/`.
- Lossless passthrough under `extensions["org.ctis.interop.sarif"]` where the format has an importer.
