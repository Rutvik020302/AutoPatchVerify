# Research plan

## Proposed title
AutoPatchVerify: A Multi-Stage Verification Framework for AI-Generated Security Patches

## Problem
AI coding assistants can propose repairs that look plausible but leave a vulnerability, break expected behavior, or introduce regressions. Generation alone does not establish correctness.

## Research question
Does combining security checks with functional-contract and regression checks reduce false acceptance of flawed patches compared with LLM-only and scanner-only baselines?

## Objectives
1. Build a reproducible benchmark of vulnerable programs and candidate patches.
2. Define security and behavior contracts for each task.
3. Compare LLM-only, scanner-only, and combined verification.
4. Measure security outcomes, behavior preservation, regression detection, false acceptance, and latency.
5. Analyse failure cases and limitations.

## Baselines
- LLM-only: an LLM judges a patch without independent tests. Current UI has only a labelled simulation; implement a real fixed-model/prompt baseline before reporting an LLM experiment.
- Scanner-only: security pattern checks without behavior checks.
- Proposed pipeline: security + functional contract + regression checks.

## Metrics
- Vulnerability-removal rate: fixed vulnerabilities correctly recognized / all vulnerable cases evaluated.
- Functional pass rate: patches passing required behavior tests / patches expected to preserve behavior.
- False-acceptance rate: unsafe or behavior-breaking patches accepted / all unsafe or behavior-breaking patches.
- Regression detection rate: introduced regressions rejected / all regression cases.
- Patch acceptance rate and verification latency (report median and spread).

## Dataset protocol
Expand beyond the included nine curated examples. Include multiple code styles and patch sources, separate development and held-out test sets, and have reviewers independently label security and behavior outcomes. Resolve disagreements and document the process. Do not evaluate only on examples used to write rules.

## Limitations
This starter uses hand-authored static heuristics and a tiny curated set. It does not prove exploitability or semantic equivalence. A future dynamic-testing extension must run only inside disposable isolated containers/VMs with no network, resource limits, non-root users, read-only base images, and controlled mounts. Never execute untrusted code directly on a developer machine.
