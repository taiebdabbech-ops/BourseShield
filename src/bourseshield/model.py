"""Unsupervised anomaly detector: Isolation Forest + statistical baseline profile.

The detector is trained on *normal* traffic only (novelty detection): it learns
what a regular minute of activity looks like for an entity of the exchange and
flags windows that deviate from it. Two complementary models are combined:

* **Isolation Forest** finds unusual *combinations* of features (e.g. many
  distinct destinations together with a high deny ratio).
* A **baseline profile** stores, for each feature, the largest value seen in
  normal traffic. An Isolation Forest never splits on a feature that is constant
  in its training sample, so it is blind to behaviours that never occur in
  normal traffic (failed logins, Port-Security events, ...). The profile covers
  exactly that blind spot: any feature exceeding its normal maximum by more than
  ``profile_margin`` standard deviations is anomalous.

A window is anomalous when either model flags it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest

from . import __version__
from .features import FEATURES, feature_matrix


@dataclass
class AnomalyDetector:
    """Serialisable detector. Scores are > 0 for anomalies, <= 0 for normal windows."""

    n_estimators: int = 300
    max_samples: int = 1024
    quantile: float = 0.999
    profile_margin: float = 1.0
    random_state: int = 42
    window: str = "1min"
    features: list[str] = field(default_factory=lambda: list(FEATURES))
    forest: IsolationForest | None = None
    threshold: float = 0.0
    profile_max: np.ndarray | None = None
    profile_scale: np.ndarray | None = None
    metadata: dict = field(default_factory=dict)

    # ------------------------------------------------------------------ fit
    def fit(self, feats: pd.DataFrame) -> AnomalyDetector:
        if feats.empty:
            raise ValueError("Cannot train on an empty feature set.")
        X = feature_matrix(feats, self.features)
        # Isolation Forest splits are invariant to monotonic per-feature
        # transforms, so the raw counts are used without scaling.
        self.forest = IsolationForest(
            n_estimators=self.n_estimators,
            max_samples=min(self.max_samples, len(X)),
            random_state=self.random_state,
            n_jobs=-1,
        ).fit(X)
        # Calibrate the decision threshold on the training data: only the most
        # isolated (1 - quantile) share of *normal* windows would be flagged.
        self.threshold = float(np.quantile(-self.forest.score_samples(X), self.quantile))
        self.profile_max = X.max(axis=0)
        self.profile_scale = np.maximum(X.std(axis=0), 1.0)
        self.metadata = {
            "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "n_windows": int(len(X)),
            "features": list(self.features),
            "window": self.window,
            "threshold": round(self.threshold, 6),
            "bourseshield_version": __version__,
            "sklearn_version": sklearn.__version__,
        }
        return self

    # -------------------------------------------------------------- predict
    def _check(self) -> IsolationForest:
        if self.forest is None or self.profile_max is None:
            raise RuntimeError("The detector is not trained. Call fit() or load() first.")
        return self.forest

    def forest_score(self, X: np.ndarray) -> np.ndarray:
        """Isolation Forest score relative to the calibrated threshold (> 0: anomaly)."""
        return -self._check().score_samples(X) - self.threshold

    def profile_score(self, X: np.ndarray) -> np.ndarray:
        """Largest excess over the normal maximum, in standard deviations."""
        self._check()
        excess = (X - self.profile_max) / self.profile_scale
        return np.clip(excess.max(axis=1), 0.0, None)

    def predict(self, feats: pd.DataFrame) -> pd.DataFrame:
        """Return ``feats`` with ``anomaly_score``, ``profile_score`` and ``is_anomaly``."""
        out = feats.copy()
        if feats.empty:
            for col in ("anomaly_score", "profile_score", "is_anomaly"):
                out[col] = pd.Series(dtype=float)
            return out
        X = feature_matrix(feats, self.features)
        f_score, p_score = self.forest_score(X), self.profile_score(X)
        out["anomaly_score"] = np.round(f_score, 4)
        out["profile_score"] = np.round(p_score, 2)
        out["is_anomaly"] = ((f_score > 0) | (p_score > self.profile_margin)).astype(int)
        return out

    # ---------------------------------------------------------- persistence
    _STATE = ("forest", "threshold", "profile_max", "profile_scale", "metadata")
    _PARAMS = (
        "n_estimators",
        "max_samples",
        "quantile",
        "profile_margin",
        "random_state",
        "window",
        "features",
    )

    def save(self, path: str | Path) -> Path:
        self._check()
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        bundle = {k: getattr(self, k) for k in self._PARAMS + self._STATE}
        joblib.dump(bundle, path)
        return path

    @classmethod
    def load(cls, path: str | Path, features: list[str] | None = FEATURES) -> AnomalyDetector:
        """Load a saved detector.

        ``features`` is the feature set the caller will feed to the model (the
        Syslog features by default); pass ``None`` to skip the check.
        """
        bundle = joblib.load(path)
        bundle.setdefault("features", bundle.get("metadata", {}).get("features"))
        if features is not None and bundle["features"] != features:
            raise ValueError(
                f"Model {path} was trained with a different feature set; retrain it "
                "with `bourseshield train`."
            )
        return cls(**bundle)


@dataclass
class PerEntityDetector:
    """Contextual detector: one :class:`AnomalyDetector` per entity.

    What is normal depends on the entity: 2,000 flows a minute is routine for a
    DNS server and an attack on an SSH server. Entities with at least
    ``min_windows`` training windows get their own baseline; the others share a
    global one.
    """

    features: list[str] = field(default_factory=lambda: list(FEATURES))
    min_windows: int = 50
    params: dict = field(default_factory=dict)
    models: dict[str, AnomalyDetector] = field(default_factory=dict)
    fallback: AnomalyDetector | None = None

    def _new(self) -> AnomalyDetector:
        return AnomalyDetector(features=self.features, **self.params)

    def fit(self, feats: pd.DataFrame) -> PerEntityDetector:
        self.fallback = self._new().fit(feats)
        self.models = {
            str(entity): self._new().fit(group)
            for entity, group in feats.groupby("entity")
            if len(group) >= self.min_windows
        }
        return self

    def predict(self, feats: pd.DataFrame) -> pd.DataFrame:
        if self.fallback is None:
            raise RuntimeError("The detector is not trained. Call fit() first.")
        parts = [
            self.models.get(str(entity), self.fallback).predict(group)
            for entity, group in feats.groupby("entity", sort=False)
        ]
        return pd.concat(parts).loc[feats.index] if parts else self.fallback.predict(feats)
