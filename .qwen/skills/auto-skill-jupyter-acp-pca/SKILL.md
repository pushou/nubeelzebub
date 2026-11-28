---
name: jupyter-acp-pca
description: Analyse en Composantes Principales dans notebooks Jupyter avec sklearn et visualisation Biplot/Scree plot (project)
source: auto-skill
extracted_at: '2026-07-16T19:47:12.935Z'
---

## Overview

When a user wants to add dimensionality reduction analysis (ACP/PCA) to a Jupyter notebook analyzing Beelzebub honeypot logs, follow this structured approach for feature extraction, scaling, fitting, and visualization.

## Prerequisites

- `sklearn` installed (`pip install scikit-learn`)
- `polars` for data manipulation
- `matplotlib` + `seaborn` for visualization
- Notebook with `matplotlib.use('Agg')` backend configured

## Procedure

### 1. Prepare features from polars DataFrame

Extract numeric features per source IP (aggregating SSH attempts, HTTP requests, ports used, command types):

```python
from sklearn.decomposition import PCA
from sklearn.preprocessing import StandardScaler
import numpy as np

# Features par IP (aggrégation des événements SSH et HTTP)
features = df_with_scores.select([
    "count_ssh",
    "count_http",
    "score_download",
    "count_commands",
    "ssh_http_ratio"
])

# Renommer les colonnes pour clarté
features = features.rename({
    "count_ssh": "ssh_attempts",
    "count_http": "http_requests",
    "score_download": "download_score",
    "count_commands": "command_count",
    "ssh_http_ratio": "ssh_http_ratio"
})
```

### 2. Scale and fit PCA

```python
# Normalisation obligatoire avant PCA
scaler = StandardScaler()
X_scaled = scaler.fit_transform(features)

# Calcul ACP (2 composantes pour visualisation 2D)
pca = PCA(n_components=2)
proj = pca.fit_transform(X_scaled)

# Récupérer les ratios de variance expliquée
pc1_ratio = pca.explained_variance_ratio_[0]
pc2_ratio = pca.explained_variance_ratio_[1]
```

### 3. Create scatter plot colored by category

```python
import matplotlib.pyplot as plt
import pandas as pd

# Créer DataFrame pour visualisation
pca_df = pd.DataFrame({
    "PC1": proj[:, 0],
    "PC2": proj[:, 1],
    "SourceIp": features.get_column("SourceIp").to_list(),
    "ssh_attempts": features.get_column("ssh_attempts").to_list(),
    "http_requests": features.get_column("http_requests").to_list()
})

fig, ax = plt.subplots(figsize=(12, 10))

# Scatter plot coloré par tentatives SSH
scatter = ax.scatter(
    pca_df["PC1"], pca_df["PC2"],
    c=pca_df["ssh_attempts"],
    cmap='viridis',
    alpha=0.7,
    edgecolors='black',
    s=100
)
plt.colorbar(scatter, label='Tentatives SSH', ax=ax)

# Annoter les top 10 IPs
top_ips = pca_df.sort_values("ssh_attempts", ascending=False).head(10)
for i, row in enumerate(top_ips.iterrows()):
    _, ip_row = row
    ax.annotate(
        ip_row["SourceIp"][:12] + '...',
        (ip_row["PC1"], ip_row["PC2"]),
        fontsize=8,
        alpha=0.7,
        xytext=(5, 5),
        textcoords='offset points'
    )

ax.set_xlabel(f'PC1 ({pc1_ratio:.1%} variance)', fontsize=12)
ax.set_ylabel(f'PC2 ({pc2_ratio:.1%} variance)', fontsize=12)
ax.set_title('ACP — Flux SSH/HTTP des attaquants Beelzebub', fontsize=14, fontweight='bold')
ax.axhline(y=0, color='k', linewidth=0.5, linestyle='--', alpha=0.5)
ax.axvline(x=0, color='k', linewidth=0.5, linestyle='--', alpha=0.5)
plt.tight_layout()
show_plot(fig, "Scatter plot ACP")
```

**Important:** Utiliser `iterrows()` (pandas) ou `iter_rows(named=True)` (polars) pour accéder aux valeurs nommées.

### 4. Create biplot with feature loadings

```python
fig, ax = plt.subplots(figsize=(12, 10))

# Scatter plot des points
ax.scatter(
    pca_df["PC1"], pca_df["PC2"],
    c='steelblue',
    alpha=0.5,
    edgecolors='black',
    s=80,
    label='Attaquants'
)

# Vecteurs de features (loadings)
feature_names = ["ssh_attempts", "http_requests", "ssh_http_ratio"]
coeffs = pca.components_.T * np.sqrt(pca.explained_variance_ratio_ * len(X_scaled))

for i, (x, y) in enumerate(coeffs):
    ax.arrow(0, 0, x, y, head_width=0.05, head_length=0.05, fc='red', ec='red', linewidth=2)
    ax.text(x*1.1, y*1.1, feature_names[i], color='red', ha='center', va='center', fontsize=11, fontweight='bold')

ax.axhline(y=0, color='k', linewidth=0.5)
ax.axvline(x=0, color='k', linewidth=0.5)
ax.set_xlabel('PC1', fontsize=12)
ax.set_ylabel('PC2', fontsize=12)
ax.set_title('Biplot ACP — Vecteurs de features', fontsize=14, fontweight='bold')
ax.grid(True, alpha=0.3)
ax.legend()
plt.tight_layout()
show_plot(fig, "Biplot ACP")
```

### 5. Create scree plot (variance explained)

```python
fig, ax = plt.subplots(figsize=(10, 6))

# Barres pour variance individuelle
ax.bar(
    range(1, len(pca.explained_variance_ratio_) + 1),
    pca.explained_variance_ratio_,
    alpha=0.6,
    label='Variance individuelle',
    color='steelblue'
)

# Ligne cumulative
cumulative = np.cumsum(pca.explained_variance_ratio_)
ax.plot(
    range(1, len(cumulative) + 1),
    cumulative,
    'o-',
    linewidth=2,
    markersize=8,
    label='Variance cumulée',
    color='red'
)

# Annotations des ratios
for i, (ratio, cum) in enumerate(zip(pca.explained_variance_ratio_, cumulative)):
    ax.annotate(
        f'{ratio:.1%}',
        (i + 1, ratio),
        textcoords="offset points",
        xytext=(0, 10),
        ha='center',
        fontsize=9
    )

ax.set_xlabel('Composante principale', fontsize=12)
ax.set_ylabel('Variance expliquée', fontsize=12)
ax.set_title('Scree plot — ACP des flux SSH/HTTP', fontsize=14, fontweight='bold')
ax.set_xticks(range(1, len(cumulative) + 1))
ax.legend(loc='best')
ax.grid(True, alpha=0.3, axis='y')
ax.set_ylim(0, 1.1)
plt.tight_layout()
show_plot(fig, "Scree plot ACP")
```

### 6. Interpret results

After generating the plots, interpret:

```python
print(f"=== Résumé ACP ===")
print(f"PC1 explique {pc1_ratio:.1%} de la variance")
print(f"PC2 explique {pc2_ratio:.1%} de la variance")
print(f"Total cumulé : {(pc1_ratio + pc2_ratio):.1%}")
print()

# Interpretation des composantes
print("=== Loadings PC1 ===")
for name, loading in zip(feature_names, pca.components_[0]):
    print(f"  {name}: {loading:+.3f}")

print()
print("=== Loadings PC2 ===")
for name, loading in zip(feature_names, pca.components_[1]):
    print(f"  {name}: {loading:+.3f}")
```

## Common pitfalls

1. **Missing StandardScaler**: PCA without scaling gives biased results — features with larger ranges dominate
2. **Type errors with polars**: Never divide a polars column directly by int — use list comprehension
3. **iter_rows() without named=True**: Returns tuples, not dicts — use `iter_rows(named=True)` for named access
4. **Empty feature sets**: Check `if features.height > 0:` before running PCA to avoid sklearn errors
5. **Backend configuration**: Ensure `matplotlib.use('Agg')` is set BEFORE importing matplotlib.pyplot
6. **Display issues**: Use `show_plot(fig)` not `plt.show()` for Jupyter compatibility
7. **Notebook validation**: All code cells must have `outputs: []` and `execution_count: null` in nbformat

## Output structure

A complete PCA analysis notebook should have:
1. Markdown intro with PCA explanation
2. Data preparation cell (feature extraction from polars)
3. Scaling + PCA fitting cell
4. Scatter plot cell (colored by category)
5. Biplot cell (feature loadings)
6. Scree plot cell (variance explained)
7. Summary cell (interpretation of components)