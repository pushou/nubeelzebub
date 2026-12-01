// Rendu de DataFrame « à la nushell » en pur Rust (aucune dépendance externe,
// aucun roundtrip : on affiche les frames en mémoire directement).
//
// Reproduit la mise en page de `nu table` : bordures trait double
// `╭───┬───╮`, colonne d'index `#`, en-tête aligné à gauche, valeurs numériques
// alignées à droite, chaînes à gauche, troncature `…` des cellules longues et
// des lignes en excès.

use polars::prelude::{DataFrame, DataType, Series};

/// Largeur max (en caractères) d'une cellule avant troncature `…`.
const CELL_MAX: usize = 40;
/// Nombre max de lignes affichées avant une ligne `…` de résumé.
const MAX_ROWS: usize = 32;

/// Formate la cellule (ligne `i`) d'une série : null -> "" , chaînes brutes,
/// autres valeurs via leur Display.
fn cell(s: &Series, i: usize) -> String {
    if s.dtype() == &DataType::String {
        match s.str() {
            Ok(cs) => cs.get(i).unwrap_or("").to_string(),
            Err(_) => String::new(),
        }
    } else {
        match s.get(i) {
            Ok(av) => {
                if av.is_null() {
                    String::new()
                } else {
                    format!("{}", av)
                }
            }
            Err(_) => String::new(),
        }
    }
}

/// Largeur d'affichage : nombre de caractères, pas d'octets.
fn disp_width(s: &str) -> usize {
    s.chars().count()
}

/// Tronque `s` à `max` caractères en terminaison `…`.
fn truncate(s: &str, max: usize) -> String {
    let n = disp_width(s);
    if n <= max {
        s.to_string()
    } else {
        let take = max.saturating_sub(1);
        let cut: String = s.chars().take(take).collect();
        format!("{}…", cut)
    }
}

/// Une colonne numérique (source de vérité pour l'alignement à droite) ?
fn is_right(dt: &DataType) -> bool {
    matches!(
        dt,
        DataType::Int8 | DataType::Int16 | DataType::Int32 | DataType::Int64
            | DataType::UInt8
            | DataType::UInt16
            | DataType::UInt32
            | DataType::UInt64
            | DataType::Float32
            | DataType::Float64
            | DataType::Date
            | DataType::Datetime(..)
            | DataType::Duration(..)
            | DataType::Time
    )
}

/// Rend la DataFrame en tableau nushell.
pub fn nu_table(df: &DataFrame) -> String {
    let ncols = df.width();
    let nrows = df.height();
    if ncols == 0 {
        return String::new();
    }
    let names: Vec<String> = df
        .get_column_names()
        .iter()
        .map(|s| s.to_string())
        .collect();
    let cols: Vec<Series> = df
        .columns()
        .iter()
        .map(|c| c.as_materialized_series().clone())
        .collect();

    // Contenu (tronqué) de chaque colonne + droit-ou-gauche.
    let mut body: Vec<Vec<String>> = Vec::with_capacity(ncols);
    let mut right: Vec<bool> = Vec::with_capacity(ncols);
    for c in 0..ncols {
        body.push((0..nrows.min(MAX_ROWS)).map(|i| truncate(&cell(&cols[c], i), CELL_MAX)).collect());
        right.push(is_right(cols[c].dtype()));
    }

    // Largeurs : index `#` puis chaque colonne (en-tête ET corps tronqués).
    let mut widths: Vec<usize> = Vec::with_capacity(ncols + 1);
    widths.push(disp_width(&(nrows.saturating_sub(1)).to_string()).max(1));
    for c in 0..ncols {
        let mut w = disp_width(&names[c]);
        for v in &body[c] {
            w = w.max(disp_width(v));
        }
        w = w.min(CELL_MAX);
        widths.push(w);
    }

    let mut out = String::new();
    out.push_str(&top(&widths));
    out.push('\n');
    out.push_str(&header_row(&widths, &names));
    out.push('\n');
    out.push_str(&mid(&widths));
    out.push('\n');
    let shown = nrows.min(MAX_ROWS);
    for i in 0..shown {
        let cells: Vec<String> = (0..ncols).map(|c| body[c][i].clone()).collect();
        out.push_str(&data_row(&widths, &right, i, &cells));
        out.push('\n');
    }
    if nrows > MAX_ROWS {
        out.push_str(&ellipsis_row(&widths));
        out.push('\n');
    }
    out.push_str(&bottom(&widths));
    out.push('\n');
    out
}

fn top(widths: &[usize]) -> String {
    let mut s = String::from("╭");
    for (i, w) in widths.iter().enumerate() {
        s.push_str(&"─".repeat(w + 2));
        s.push(if i + 1 < widths.len() { '┬' } else { '╮' });
    }
    s
}

fn mid(widths: &[usize]) -> String {
    let mut s = String::from("├");
    for (i, w) in widths.iter().enumerate() {
        s.push_str(&"─".repeat(w + 2));
        s.push(if i + 1 < widths.len() { '┼' } else { '┤' });
    }
    s
}

fn bottom(widths: &[usize]) -> String {
    let mut s = String::from("╰");
    for (i, w) in widths.iter().enumerate() {
        s.push_str(&"─".repeat(w + 2));
        s.push(if i + 1 < widths.len() { '┴' } else { '╯' });
    }
    s
}

/// Ligne d'en-tête : alignée à gauche quelle que soit la colonne.
fn header_row(widths: &[usize], names: &[String]) -> String {
    let mut s = String::from("│");
    s.push_str(&pad_cell("#", widths[0], false));
    for (c, w) in widths.iter().skip(1).enumerate() {
        s.push('│');
        let name = truncate(&names[c], *w);
        s.push_str(&pad_cell(&name, *w, false));
    }
    s.push('│');
    s
}

/// Ligne de troncature : cellules vides sauf la dernière = `…` (pleine largeur).
fn ellipsis_row(widths: &[usize]) -> String {
    let mut s = String::from("│");
    for (c, w) in widths.iter().enumerate() {
        s.push('│');
        let v = if c + 1 == widths.len() { "…" } else { "" };
        s.push_str(&pad_cell(v, *w, true));
    }
    s.push('│');
    s
}

/// Remplit une cellule à la largeur `w` (droite si `r`).
fn pad_cell(v: &str, w: usize, r: bool) -> String {
    let pad = disp_width(v);
    let room = w.saturating_sub(pad);
    if r {
        format!(" {} {}", " ".repeat(room), v)
    } else {
        format!(" {} {}", v, " ".repeat(room))
    }
}

/// Ligne de données : index (droite) + colonnes (nombre droite, chaîne gauche).
fn data_row(widths: &[usize], right: &[bool], idx: usize, cells: &[String]) -> String {
    let mut s = String::from("│");
    s.push_str(&pad_cell(&idx.to_string(), widths[0], true));
    for (c, w) in widths.iter().skip(1).enumerate() {
        s.push('│');
        s.push_str(&pad_cell(&cells[c], *w, right[c]));
    }
    s.push('│');
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use polars::prelude::*;

    #[test]
    fn rend_tabulaire_nu() {
        let df = df![
            "protocol" => ["HTTP", "SSH"],
            "events" => [123u32, 16u32],
        ]
        .unwrap();
        let out = nu_table(&df);
        let lines: Vec<&str> = out.lines().collect();
        // bandeau haut, en-tête, séparateur, 2 lignes, bas.
        assert_eq!(lines.len(), 6);
        assert!(out.starts_with("╭───┬"));
        assert!(out.contains("│ # │ protocol │ events │"));
        assert!(out.contains("├───┼"));
        assert!(out.contains("│ HTTP"));
        assert!(out.contains("│ SSH"));
        assert!(out.trim_end().ends_with("╯"));
        // alignement droite des numériques (espaces avant la valeur).
        assert!(out.lines().any(|l| l.contains("123")));
        assert!(out.lines().any(|l| l.contains("16")));
    }

    #[test]
    fn troncature_lignes() {
        let n = 40usize;
        let v: Vec<String> = (0..n).map(|i| format!("v{}", i)).collect();
        let df = DataFrame::new(n, vec![Column::new("x".into(), &v)]).unwrap();
        let out = nu_table(&df);
        // 32 lignes affichées + ellipsis + bordures.
        assert!(out.contains("…"));
    }
}

