# Axisore ASA Studio

Version: **0.1.0** (experimental source edition).

Unified desktop interface for ASA 1, 2 (2.0.1), 3.0 and 3.1 archives, including event records.

## Getting started

Run Axisore_ASA_Studio_Install.bat and Axisore_ASA_Studio_Launch.bat; Python 3.12–3.14 x64 with Tk and cryptography.

## Dependencies

CPython/Tcl/Tk; cryptography. Use the included ASA dependency installer. No cryptographic library wheels are bundled.

## Status and limitations

Experimental archive formats; no independent security audit. The unverified pre-generated archive/key/checkpoint fixtures are omitted. Reference-vector tests depending on those files will not run until fixtures are regenerated from synthetic data. Historical documentation refers to the original distribution.

This repository contains a reconstructed, privacy-screened source distribution. It is not a preinstalled runtime or a certified release. Historical test results in retained original documents are not current acceptance results. Build and test on disposable inputs before practical use.

The included reference tests may need omitted synthetic archive/key fixtures regenerated. Do not use any test keys with real archives. The historical documentation describes the original full package.

## Licence and AI assistance

See LICENSE, THIRD_PARTY_NOTICES.md and AI_DISCLOSURE.md.
