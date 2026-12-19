"""Validate the Sigma rules with pySigma's validators, using the pinned local
ATT&CK v20 dataset (vendor/attack) instead of downloading one."""
import os
import sys

from sigma.data import mitre_attack

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
mitre_attack.set_url(os.path.join(ROOT, "vendor/attack/enterprise-attack/enterprise-attack.json"))

from sigma.collection import SigmaCollection  # noqa: E402
from sigma.plugins import InstalledSigmaPlugins  # noqa: E402
from sigma.validation import SigmaValidator  # noqa: E402

validators = InstalledSigmaPlugins.autodiscover().validators
validator = SigmaValidator(validators.values())
rules = SigmaCollection.load_ruleset([os.path.join(ROOT, "rules/sigma")], collect_errors=True)
issues = validator.validate_rules(rules)
errors = [r for r in rules if r.errors]
for r in errors:
    for e in r.errors:
        print(f"PARSE ERROR {r.source}: {e}")
for i in issues:
    print(f"{i.severity.name:<8} {type(i).__name__}: {[str(r.title) for r in i.rules]} {i.description}")
print(f"{len(list(rules))} rules, {len(errors)} with parse errors, {len(issues)} validator findings")
sys.exit(1 if errors else 0)
