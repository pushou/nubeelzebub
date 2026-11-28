---
name: python-polars-to-jupyter
description: Convert Python/Polars analysis scripts to Jupyter notebooks with matplotlib/seaborn visualizations (project)
source: auto-skill
extracted_at: '2026-07-16T19:27:13.450Z'
---

## Overview

When a user has a working Python/Polars analysis script and wants a Jupyter notebook with interactive DataFrames and visualizations, follow this structured approach. The notebook preserves all detection logic while adding matplotlib/seaborn charts for each analytical section.

## Procedure

### 1. Understand the Python script structure

Identify the major analytical sections (data loading, filtering, aggregation, scoring, export). Each section becomes:
- A markdown cell (heading + description)
- One code cell for data operations (displaying the resulting DataFrame)
- One code cell for a visualization (when data is suitable for charts)

### 2. Load .gz NDJSON files (Beelzebub logs)

Don't use `read_database_uri("sqlite:///{path}")` — use polars native NDJSON reader:

```python
# Load all .gz files (auto-decompress)
df_all = pl.read_ndjson('log/beelzebub.json.*.gz', infer_schema_length=5000)

# Unnest the 'event' column (contains Protocol, Command, SourceIp, etc.)
df_event = df_all.select(pl.col('event').alias('event')).unnest('event')

# Filter by protocol
df_ssh = df_event.filter(pl.col('Protocol') == 'SSH')
df_http = df_event.filter(pl.col('Protocol') == 'HTTP')
```

### 3. Notebook skeleton

Every notebook needs:
```python
import matplotlib
matplotlib.use('Agg')  # Backend non-interactif obligatoire pour nbconvert
import base64, gzip, json, re
from pathlib import Path
import polars as pl
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
import seaborn as sns
from IPython.display import display, Image

# Graphique config
plt.style.use('seaborn-v0_8-whitegrid')
plt.rcParams['figure.figsize'] = [12, 6]
plt.rcParams['figure.dpi'] = 100
plt.rcParams['font.size'] = 10
sns.set_palette('husl')

# Fonction helper pour afficher les graphiques dans Jupyter
def show_plot(fig, name=""):
    """Save figure to temp file and display as PNG in Jupyter"""
    import tempfile
    with tempfile.NamedTemporaryFile(suffix='.png', delete=False) as f:
        path = f.name
    fig.savefig(path, bbox_inches='tight')
    plt.close(fig)
    if name:
        print(f"** {name} **")
    display(Image(filename=path))

# Chemins de config
LOGDIR = Path("log")
JSONDIR = Path("json")
```

**Important:** Toujours utiliser `matplotlib.use('Agg')` AVANT `import matplotlib.pyplot` pour éviter les erreurs d'affichage dans les environnements non-interactifs. Utiliser `show_plot(fig)` au lieu de `plt.show()` pour garantir l'affichage dans Jupyter.

### 3. Map sections to notebook cells

| Python section | Notebook cells |
|----------------|---------------|
| Load .gz NDJSON | Markdown heading + Code (display df_all.group_by) |
| SSH/HTTP extraction | Markdown + Code (display DataFrames) + Code (bar/pie chart) |
| Command filtering (wget/curl/etc) | Markdown + Code (display filtered df) |
| URL extraction | Markdown + Code (display) + Code (horizontal bar chart, top 15) |
| Persistence detection | Markdown + Code (display all categories) + Code (horizontal bar chart) |
| Password analysis | Markdown + Code (display) + Code (horizontal bar chart with color gradient) |
| Attack scoring | Markdown + Code (display scores) + Code (horizontal bar chart) + Code (pie/bar of categories) |
| DNS anomalies | Markdown + Code (display anomalies) + Code (pie/bar chart of types) |
| HTTP payloads | Markdown + Code (display) |
| Base64 decoding | Markdown + Code (display decoded df) |
| IP cross-reference | Markdown + Code (display IPs) + Code (pie/bar chart) |
| First seen timestamps | Markdown + Code (display) + Code (horizontal bar chart) |
| Summary | Markdown + Code (print summary) |

### 4. Visualization patterns

**Bar charts (counts per category):**
```python
fig, ax = plt.subplots(figsize=(14, 6))
ax.barh(categories, counts, color=colors, edgecolor='black')
ax.set_title('Titre du graphique', fontsize=14, fontweight='bold')
ax.invert_yaxis()
plt.tight_layout()
show_plot(fig)  # TOUJOURS show_plot() au lieu de plt.show()
```

**Pie charts (distribution):**
```python
fig, axes = plt.subplots(1, 2, figsize=(14, 5))
axes[0].pie(counts, labels=labels, autopct='%1.1f%%', colors=colors, startangle=90)
axes[0].set_title('Titre', fontsize=14, fontweight='bold')
# + second panel: bar chart for comparison
plt.tight_layout()
show_plot(fig, "Titre du graphique")
```

**Horizontal bar charts (top N items):**
```python
fig, ax = plt.subplots(figsize=(14, 8))
top_data = df.head(20)
ax.barh(range(len(top_data)), values, color=colors, edgecolor='black')
ax.set_yticks(range(len(top_data)))
ax.set_yticklabels(labels, fontsize=9)
ax.invert_yaxis()
plt.tight_layout()
show_plot(fig)
```

**Color mapping (gradient for severity/intensity):**
```python
# IMPORTANT: Ne pas diviser directement une colonne polars par un int
# Mauvais: top_passwords.get_column("count") / 100
# Bon: list comprehension
max_count = top_passwords.get_column("count").max()
colors = plt.cm.RdYlGn_r([c / max_count for c in top_passwords.get_column("count").to_list()])
```

**Important:** Remplacer systématiquement `plt.show()` par `show_plot(fig)` ou `show_plot(fig, "Nom")` dans toutes les cellules de graphiques.

### 5. Key patterns

- **Defensive checks:** Wrap visualizations with `if df.height > 0:` or `if list: ...` to handle empty data gracefully.
- **String truncation for readability:** When labels are long (URLs, passwords, IPs), add a truncation step:
  ```python
  top_df = top_df.with_columns(
      pl.when(pl.col("field").str.len_bytes() > N)
      .then(pl.col("field").str.slice(0, N-3) + "...")
      .otherwise(pl.col("field")).alias("field_short")
  )
  ```
- **Interactive DataFrames:** Keep the final expression on each code cell as the implicit output so Polars renders a table in Jupyter.
- **Number labels on bars:** Use `ax.text()` with a small offset for readability.
- **Use `display()` for multiple DataFrames** in the same cell if you want to show several tables.

### 6. Critical fixes for notebook execution

When converting Python scripts to notebooks, you MUST fix these issues:

**Empty `else:` / `if:` blocks at end of cells:**
When a cell ends with `else:` or `if condition:` without any body, Python compilation fails during `nbconvert --execute`. Add `    pass` after these blocks:

```python
# MAUVAIS (échec de compilation)
if all_scores:
    all_scores_df = pl.concat(all_scores)
    # ... code ...
else:
    # Ligne vide -> Erreur!

# BON (compilation réussie)
if all_scores:
    all_scores_df = pl.concat(all_scores)
    # ... code ...
else:
    pass
```

**Type confusion (list vs DataFrame polars):**
When a variable is a Python list that gets concatenated into a polars DataFrame, use the DataFrame variable in subsequent cells, not the original list:

```python
# Cellule N: Définir la liste et créer le DataFrame
all_scores = []
for rule in SCORE_RULES:
    all_scores.append(...)
if all_scores:
    all_scores_df = pl.concat(all_scores)  # DataFrame polars

# Cellule N+1: Utiliser all_scores_df, PAS all_scores
if all_scores_df.height > 0:  # VRAI
    category_counts = all_scores_df.group_by(...)  # VRAI - c'est un DataFrame
```

**Polars column division:**
Never divide a polars column directly by an integer:
```python
# MAUVAIS - TypeError: unsupported operand type(s) for /: 'list' and 'int'
colors = plt.cm.Reds(top_scores.get_column("score") / 10)

# BON - Utiliser list comprehension
max_score = top_scores.get_column("score").max()
colors = plt.cm.Reds([s / max_score for s in top_scores.get_column("score").to_list()])
```

### 6. Writing the .ipynb file

`.ipynb` files are JSON — do NOT use `write_file` (Qwen Code blocks mutation). Instead:

- Use `notebook_edit` for cell-by-cell editing (specify `cell_type`, `source`, `metadata`).
- For complete rewrites, use `shell` with `cat > file << 'EOF'` heredoc (the content goes to stdout, not the notebook).
- Always validate with a quick `cat file | python -m json.tool` after writing.

### 7. Common pitfalls

- **Markdown cells are required** between code cells to organize sections. Use `## N. Section title` headers.
- **`plt.style.use('seaborn-v0_8-whitegrid')`** may not exist on older matplotlib. Fallback to `plt.style.use('seaborn-v0_8')` or `default`.
- **Chinese/Japanese characters in labels:** Ensure the notebook uses UTF-8 encoding when writing the file.
- **Empty data branches:** Every visualization must guard against empty DataFrames to avoid matplotlib errors.
- **Notebook kernel info:** Include `kernelspec` and `language_info` in the notebook metadata so Jupyter recognizes it correctly.
- **Missing `matplotlib.use('Agg')`:** Always set the Agg backend BEFORE importing matplotlib.pyplot, otherwise nbconvert fails with display errors.
- **Using `plt.show()` instead of `show_plot(fig)`:** `plt.show()` doesn't work in headless environments. Always use the helper function `show_plot(fig)` which saves to a temp file and displays via `IPython.display.Image`.
- **Empty `else:` / `if:` blocks:** When a cell ends with `else:` or `if condition:` without a body, Python compilation fails during `nbconvert --execute`. Add `    pass` after these blocks.
- **List vs DataFrame confusion:** When converting a Python list to a polars DataFrame with `pl.concat()`, use the DataFrame variable in subsequent cells, not the original list.

### 8. PCA addition (when user asks for dimensionality reduction)

For a PCA analysis section, add a code cell that:
1. Extracts numeric features (scores, event counts, etc.)
2. Scales them with `StandardScaler`
3. Fits `PCA(n_components=2)`
4. Plots a scatter of PC1 vs PC2 colored by category
5. Optionally adds a biplot of feature loadings

```python
from sklearn.decomposition import PCA
from sklearn.preprocessing import StandardScaler

# Features for PCA
features = df_with_scores.select(["count_ssh", "count_http", "score_download", ...])
scaled = StandardScaler().fit_transform(features)
pca = PCA(n_components=2)
proj = pca.fit_transform(scaled)

fig, ax = plt.subplots(figsize=(10, 8))
ax.scatter(proj[:, 0], proj[:, 1], c='steelblue', alpha=0.7, edgecolors='black')
for i, label in enumerate(df.get_column("SourceIp").to_list()):
    ax.annotate(label[:8], (proj[i, 0], proj[i, 1]), fontsize=8)
ax.set_xlabel(f"PC1 ({pca.explained_variance_ratio_[0]:.1%})")
ax.set_ylabel(f"PC2 ({pca.explained_variance_ratio_[1]:.1%})")
ax.set_title("PCA — Attaquants Beelzebub")
plt.tight_layout()
plt.show()
```

## Output structure

A complete notebook should have:
1. Markdown intro with description and config notes
2. Imports cell
3. Helper functions cell
4. Data loading cell (with validation)
5. Section code cells (analysis + visualization pairs)
6. Summary/final cell
7. Proper notebook metadata (kernelspec, language_info)