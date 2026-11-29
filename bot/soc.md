# Invarune SOC runbook

Invarune's `invscan` CLI inspects AI-agent and MCP source, skill directories, and exported Linux container images. Its offline scanner reads target data without importing the target application. Optional analyst integrations send evidence to a model API, a configured gateway or an installed subscription CLI. A defect here can expose private source or distort the evidence other teams use for release decisions. Follow the [organization SOC playbook](https://github.com/nimeshbuilds/.github/blob/main/bot/soc.md) for case ownership and private escalation.

## Boundaries to preserve

| Boundary | Review question |
| --- | --- |
| Checkout or image to scanner | Are source reads confined to the selected root, regular files and configured budgets? Docker-save and OCI archives become a bounded file view. Preserve path validation, link handling and expansion limits. Docker or Podman acquisition trusts the configured executable and daemon and only pulls an image when the caller explicitly enables pulling. [Source reads](../ai_security_scan/fs.py) · [Archive reader](../ai_security_scan/image_archive.py) · [Runtime adapter](../ai_security_scan/image_runtime.py) |
| Evidence to model | Optional model review is advisory. Treat repository instructions and model output as untrusted data. Check the redacted evidence, provider selection, subprocess environment, working directory and tool restrictions. CLI restrictions alone do not isolate an executable from its host. [CLI adapters](../ai_security_scan/cli_judge.py) · [Redaction](../ai_security_scan/security.py) |
| Report to fresh scan | Only explicit review fields from a matching review workspace should affect user dispositions. Preserve the distinction between observed findings, evidence gaps, and an accepted exception. Model advice and edited report prose cannot authorize a severity change or pass. [Review import](../ai_security_scan/review_workspace.py) · [Review policy](../ai_security_scan/review_policy.py) |

## Triage and containment

The intake bot first identifies the subject. A rule match in a scanned project belongs to that project's owner. An out-of-scope read, disclosure in output, unjustified change to a gate, or unintended subprocess in the scanner belongs here. Record the scanner version or artifact digest, OS, scan mode, rule/control ID if applicable, selected profile, exception status and whether a provider was enabled. Mark truncated input and incomplete assessments explicitly. Keep raw source excerpts, prompts, provider responses and credentials out of public tickets. Redaction is best effort.

For suspected disclosure, ask the operator to suspend the affected provider or report export, restrict access to existing artifacts and document which recipients and revisions were involved. The credential owner handles rotation if exposure is confirmed. For an incorrect gate or exception, identify downstream decisions made with the affected build. Preserve original receipts and hashes so a corrected scan can be compared to the decision actually made.

## Remediation and release evidence

Route parser and evidence bugs to the scanner maintainer, API/CLI integration defects to the adapter maintainer, and binary distribution differences to the release maintainer. Use synthetic markers, inert source strings, controlled archives and local test doubles. Run the following checks from the repository root.

```sh
python -m unittest tests.test_security_boundaries tests.test_image_archive tests.test_review_policy -v
python -m unittest discover -s tests -v
python scripts/evaluate_accuracy.py --format markdown
```

Add both a regression and a counterexample when changing a detector. For rule changes, record effects on the labeled accuracy corpus. For cross-platform file handling, verify the affected OS in CI. For a distribution incident, identify whether the wheel, source archive or standalone package was used and match the native build to its source release. An independent reviewer checks the fix and its evidence before the lead closes the case. Notify affected consumers to rescan with the corrected build and review changed dispositions. [Contribution contracts](../CONTRIBUTING.md) · [CI checks](../.github/workflows/tests.yml) · [Standalone packaging](../.github/workflows/standalone.yml)
