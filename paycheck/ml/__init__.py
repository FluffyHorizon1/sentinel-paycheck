"""Model serving: the signed PCTREE/1 format, Python and native scorers, bundle loading and explanations.

Serving entry points (no scikit-learn import, no pickle):

* :func:`paycheck.ml.serving.load_model_bundle` / :func:`paycheck.ml.serving.load_current_model`
* :func:`paycheck.ml.model_format.parse_pctree` / :func:`paycheck.ml.model_format.write_pctree`

Training-side export (imports scikit-learn lazily): ``from paycheck.ml.export import export_bundle``.
Training, evaluation and datasets (``train``, ``evaluate``, ``unsupervised``, ``datasets``, ``report``)
are separate modules owned by the training workstream.
"""

from paycheck.ml.model_format import ModelFormatError, Tree, TreeModel, parse_pctree, write_pctree
from paycheck.ml.serving import BundleModel, load_current_model, load_model_bundle

__all__ = [
    "BundleModel",
    "ModelFormatError",
    "Tree",
    "TreeModel",
    "load_current_model",
    "load_model_bundle",
    "parse_pctree",
    "write_pctree",
]
