"""Owner-facing diffs; do not send these to the model."""
import difflib
import json

from .canonical import normalize
from .scan import visible


def definition_diff(approved, observed):
    def lines(definition):
        if definition is None:
            return []
        pretty = json.dumps(normalize(definition), ensure_ascii=False, sort_keys=True, indent=2)
        return visible(pretty.replace("<U+", r"\u003cU+")).split("\n")

    return "\n".join(difflib.unified_diff(lines(approved), lines(observed),
                                         fromfile="approved", tofile="observed", lineterm=""))
