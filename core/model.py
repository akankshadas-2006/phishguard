import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import cross_val_predict

class HybridModel:
    """Text model (TF-IDF + LR) stacked with a Random Forest over engineered features."""
    def fit(self, texts, X, y):
        self.tfidf = TfidfVectorizer(max_features=20000, ngram_range=(1, 2), sublinear_tf=True, stop_words="english")
        T = self.tfidf.fit_transform(texts)
        self.lr = LogisticRegression(max_iter=1000, class_weight="balanced")
        oof = cross_val_predict(self.lr, T, y, cv=5, method="predict_proba")[:, 1]
        self.lr.fit(T, y)
        self.rf = RandomForestClassifier(300, class_weight="balanced", random_state=42, n_jobs=-1)
        self.rf.fit(np.column_stack([X, oof]), y)
        return self

    def proba(self, texts, X):
        t = self.lr.predict_proba(self.tfidf.transform(texts))[:, 1]
        return self.rf.predict_proba(np.column_stack([X, t]))[:, 1], t
