"""Persistable SVM pipeline with fold-local preprocessing and sample weights."""
from sklearn.pipeline import Pipeline


class WeightedSVMPipeline(Pipeline):
    def fit(self, X, y=None, sample_weight=None, **params):
        if sample_weight is not None:
            params['svm__sample_weight'] = sample_weight
        return super().fit(X, y, **params)
