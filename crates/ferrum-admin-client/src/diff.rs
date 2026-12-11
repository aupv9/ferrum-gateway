//! Line diff (Myers' O(ND) algorithm) and unified output for `ferrum admin diff` and `apply`.
//!
//! Configuration documents are small and their changes usually smaller: common leading and trailing lines are set
//! aside first, and past `MAX_EDIT_DISTANCE` the diff degrades to "replace everything in between", which is still
//! correct, only less minimal.

/// One line of an edit script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edit<'a> {
    Keep(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

/// Beyond this many inserted plus deleted lines the middle part is shown as replaced wholesale.
const MAX_EDIT_DISTANCE: usize = 2_000;

/// The edit script that turns `old` into `new`.
pub fn diff_lines<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<Edit<'a>> {
    let prefix = old.iter().zip(new).take_while(|(a, b)| a == b).count();
    let suffix = old[prefix..]
        .iter()
        .rev()
        .zip(new[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let (a, b) = (
        &old[prefix..old.len() - suffix],
        &new[prefix..new.len() - suffix],
    );
    let mut edits: Vec<Edit<'a>> = old[..prefix].iter().map(|line| Edit::Keep(line)).collect();
    match myers(a, b) {
        Some(middle) => edits.extend(middle),
        None => {
            edits.extend(a.iter().map(|line| Edit::Delete(line)));
            edits.extend(b.iter().map(|line| Edit::Insert(line)));
        }
    }
    edits.extend(
        old[old.len() - suffix..]
            .iter()
            .map(|line| Edit::Keep(line)),
    );
    edits
}

fn myers<'a>(a: &[&'a str], b: &[&'a str]) -> Option<Vec<Edit<'a>>> {
    let (n, m) = (a.len() as isize, b.len() as isize);
    let limit = (a.len() + b.len()).min(MAX_EDIT_DISTANCE) as isize;
    let offset = limit + 1;
    let mut v = vec![0isize; (2 * limit + 3) as usize];
    // trace[d] holds v for k in -(d+1)..=(d+1) as it was before step d.
    let mut trace: Vec<Vec<isize>> = Vec::new();
    for d in 0..=limit {
        trace.push(v[(offset - d - 1) as usize..=(offset + d + 1) as usize].to_vec());
        let mut k = -d;
        while k <= d {
            let index = (k + offset) as usize;
            let mut x = if k == -d || (k != d && v[index - 1] < v[index + 1]) {
                v[index + 1]
            } else {
                v[index - 1] + 1
            };
            let mut y = x - k;
            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            v[index] = x;
            if x >= n && y >= m {
                return Some(backtrack(&trace, a, b, d));
            }
            k += 2;
        }
    }
    None
}

fn backtrack<'a>(trace: &[Vec<isize>], a: &[&'a str], b: &[&'a str], last: isize) -> Vec<Edit<'a>> {
    let (mut x, mut y) = (a.len() as isize, b.len() as isize);
    let mut edits = Vec::new();
    for d in (0..=last).rev() {
        let v = &trace[d as usize];
        let at = |k: isize| v[(k + d + 1) as usize];
        let k = x - y;
        let previous_k = if k == -d || (k != d && at(k - 1) < at(k + 1)) {
            k + 1
        } else {
            k - 1
        };
        let previous_x = at(previous_k);
        let previous_y = previous_x - previous_k;
        while x > previous_x && y > previous_y {
            edits.push(Edit::Keep(a[(x - 1) as usize]));
            x -= 1;
            y -= 1;
        }
        if d > 0 {
            if x == previous_x {
                edits.push(Edit::Insert(b[(y - 1) as usize]));
                y -= 1;
            } else {
                edits.push(Edit::Delete(a[(x - 1) as usize]));
                x -= 1;
            }
        }
    }
    edits.reverse();
    edits
}

/// A unified diff of two texts, or `None` when they are equal.
pub fn unified(
    old_label: &str,
    new_label: &str,
    old: &str,
    new: &str,
    context: usize,
    color: bool,
) -> Option<String> {
    if old == new {
        return None;
    }
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let edits = diff_lines(&old_lines, &new_lines);
    let paint = |code: &str, text: String| {
        if color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text
        }
    };
    let mut out = String::new();
    out.push_str(&paint("1", format!("--- {old_label}\n")));
    out.push_str(&paint("1", format!("+++ {new_label}\n")));
    for hunk in hunks(&edits, context) {
        let (mut old_start, mut new_start, mut old_count, mut new_count) = (0, 0, 0, 0);
        let (mut old_line, mut new_line) = (1, 1);
        for edit in &edits[..hunk.start] {
            match edit {
                Edit::Keep(_) => {
                    old_line += 1;
                    new_line += 1;
                }
                Edit::Delete(_) => old_line += 1,
                Edit::Insert(_) => new_line += 1,
            }
        }
        let mut body = String::new();
        for edit in &edits[hunk.clone()] {
            match edit {
                Edit::Keep(line) => {
                    body.push_str(&format!(" {line}\n"));
                    old_count += 1;
                    new_count += 1;
                }
                Edit::Delete(line) => {
                    body.push_str(&paint("31", format!("-{line}")));
                    body.push('\n');
                    old_count += 1;
                }
                Edit::Insert(line) => {
                    body.push_str(&paint("32", format!("+{line}")));
                    body.push('\n');
                    new_count += 1;
                }
            }
        }
        if old_count > 0 {
            old_start = old_line;
        } else if old_line > 1 {
            old_start = old_line - 1;
        }
        if new_count > 0 {
            new_start = new_line;
        } else if new_line > 1 {
            new_start = new_line - 1;
        }
        out.push_str(&paint(
            "36",
            format!("@@ -{old_start},{old_count} +{new_start},{new_count} @@"),
        ));
        out.push('\n');
        out.push_str(&body);
    }
    Some(out)
}

/// Ranges of `edits` to print: each change with up to `context` unchanged lines around it, overlapping ranges merged.
fn hunks(edits: &[Edit<'_>], context: usize) -> Vec<std::ops::Range<usize>> {
    let mut ranges: Vec<std::ops::Range<usize>> = Vec::new();
    for (index, edit) in edits.iter().enumerate() {
        if matches!(edit, Edit::Keep(_)) {
            continue;
        }
        let start = index.saturating_sub(context);
        let end = (index + 1 + context).min(edits.len());
        match ranges.last_mut() {
            Some(last) if start <= last.end => last.end = last.end.max(end),
            _ => ranges.push(start..end),
        }
    }
    ranges
}

/// How many lines a script inserts and deletes.
pub fn counts(edits: &[Edit<'_>]) -> (usize, usize) {
    edits
        .iter()
        .fold((0, 0), |(inserted, deleted), edit| match edit {
            Edit::Insert(_) => (inserted + 1, deleted),
            Edit::Delete(_) => (inserted, deleted + 1),
            Edit::Keep(_) => (inserted, deleted),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn apply_old<'a>(edits: &[Edit<'a>]) -> Vec<&'a str> {
        edits
            .iter()
            .filter_map(|e| match e {
                Edit::Keep(l) | Edit::Delete(l) => Some(*l),
                Edit::Insert(_) => None,
            })
            .collect()
    }

    fn apply_new<'a>(edits: &[Edit<'a>]) -> Vec<&'a str> {
        edits
            .iter()
            .filter_map(|e| match e {
                Edit::Keep(l) | Edit::Insert(l) => Some(*l),
                Edit::Delete(_) => None,
            })
            .collect()
    }

    /// Length of a longest common subsequence, by dynamic programming (the reference for minimality).
    fn lcs(a: &[&str], b: &[&str]) -> usize {
        let mut table = vec![vec![0usize; b.len() + 1]; a.len() + 1];
        for i in (0..a.len()).rev() {
            for j in (0..b.len()).rev() {
                table[i][j] = if a[i] == b[j] {
                    table[i + 1][j + 1] + 1
                } else {
                    table[i + 1][j].max(table[i][j + 1])
                };
            }
        }
        table[0][0]
    }

    proptest! {
        #[test]
        fn the_script_rebuilds_both_sides_minimally(
            old in prop::collection::vec(prop::sample::select(vec!["a", "b", "c", "d"]), 0..40),
            new in prop::collection::vec(prop::sample::select(vec!["a", "b", "c", "d"]), 0..40),
        ) {
            let edits = diff_lines(&old, &new);
            prop_assert_eq!(apply_old(&edits), old.clone());
            prop_assert_eq!(apply_new(&edits), new.clone());
            let kept = edits.iter().filter(|e| matches!(e, Edit::Keep(_))).count();
            prop_assert_eq!(kept, lcs(&old, &new));
        }
    }

    #[test]
    fn unified_output() {
        let old = "a\nb\nc\nd\ne\nf\ng\nh\ni\n";
        let new = "a\nb\nc\nD\ne\nf\ng\nh\ni\nj\n";
        let text = unified("live", "file", old, new, 1, false).unwrap();
        assert_eq!(
            text,
            "--- live\n+++ file\n@@ -3,3 +3,3 @@\n c\n-d\n+D\n e\n@@ -9,1 +9,2 @@\n i\n+j\n"
        );
        assert_eq!(unified("a", "b", old, old, 3, false), None);
    }

    #[test]
    fn from_or_to_empty() {
        assert_eq!(
            unified("a", "b", "", "x\n", 3, false).unwrap(),
            "--- a\n+++ b\n@@ -0,0 +1,1 @@\n+x\n"
        );
        assert_eq!(
            unified("a", "b", "x\n", "", 3, false).unwrap(),
            "--- a\n+++ b\n@@ -1,1 +0,0 @@\n-x\n"
        );
    }

    #[test]
    fn very_different_inputs_still_produce_a_correct_script() {
        let old: Vec<String> = (0..3000).map(|i| format!("old {i}")).collect();
        let new: Vec<String> = (0..3000).map(|i| format!("new {i}")).collect();
        let old: Vec<&str> = old.iter().map(String::as_str).collect();
        let new: Vec<&str> = new.iter().map(String::as_str).collect();
        let edits = diff_lines(&old, &new);
        assert_eq!(apply_old(&edits), old);
        assert_eq!(apply_new(&edits), new);
        assert_eq!(counts(&edits), (3000, 3000));
    }
}
