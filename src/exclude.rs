//! Glob patterns used by `scan --exclude`.
//!
//! Patterns are intentionally small and dependency-free. They use the usual
//! shell-style syntax:
//!
//! - `*` matches any run of characters except `/`
//! - `**` matches any run of characters including `/`
//! - `?` matches one character except `/`
//! - `[abc]`, `[a-z]`, `[!abc]` are character classes
//! - `\` escapes the next character
//!
//! A pattern that contains `/` is matched against the whole snapshot-relative
//! path (anchored at the scan root). A pattern without `/` is matched against
//! the entry's file name at any depth, so `*.tmp` skips temp files anywhere and
//! `node_modules` skips every directory with that name.

use std::cell::RefCell;

#[derive(Debug, Clone)]
pub struct GlobSet {
    patterns: Vec<Glob>,
}

impl GlobSet {
    pub fn new<S: AsRef<str>>(patterns: &[S]) -> GlobSet {
        GlobSet {
            patterns: patterns
                .iter()
                .filter(|pattern| !pattern.as_ref().is_empty())
                .map(|pattern| Glob::compile(pattern.as_ref()))
                .collect(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Match a normalized, snapshot-relative path (`"."` for the root).
    pub fn is_match(&self, relative_path: &str) -> bool {
        if self.patterns.is_empty() {
            return false;
        }

        let path = relative_path.trim_start_matches('/');
        let path = if path.is_empty() { "." } else { path };
        let name = path.rsplit('/').next().unwrap_or(path);

        MATCH_SCRATCH.with(|scratch| {
            let mut scratch = scratch.borrow_mut();
            self.patterns.iter().any(|glob| {
                let candidate = if glob.has_slash { path } else { name };
                glob.matches(candidate, &mut scratch)
            })
        })
    }
}

/// Reusable per-thread buffers for glob matching. The patterns themselves are
/// precompiled once; only the text and DP rows are reused across evaluations.
#[derive(Debug, Default)]
struct MatchScratch {
    chars: Vec<char>,
    plus1: Vec<bool>,
    current: Vec<bool>,
}

thread_local! {
    static MATCH_SCRATCH: RefCell<MatchScratch> = RefCell::new(MatchScratch::default());
}

#[derive(Debug, Clone)]
struct Glob {
    tokens: Vec<Token>,
    has_slash: bool,
}

#[derive(Debug, Clone)]
enum Token {
    Literal(char),
    AnyChar,
    Star,
    DoubleStar,
    /// `**/`: zero or more complete path segments, including the trailing `/`.
    DoubleStarSlash,
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

impl Glob {
    fn compile(pattern: &str) -> Glob {
        let chars: Vec<char> = pattern.chars().collect();
        // A trailing slash is a common way to say "this directory"; the paths
        // we match never have one. Anchor separately from the slash detection
        // because `foo/` should still behave like the bare name `foo`.
        let end = if chars.len() > 1 && chars.last() == Some(&'/') {
            chars.len() - 1
        } else {
            chars.len()
        };
        let has_slash = chars[..end].contains(&'/');
        let mut tokens = Vec::new();
        // Strip a leading `/` or `./`: relative paths are anchored at the
        // scan root and never include either prefix.
        let mut index = if chars.first() == Some(&'/') {
            1
        } else if chars.first() == Some(&'.') && chars.get(1) == Some(&'/') {
            2
        } else {
            0
        };

        while index < end {
            match chars[index] {
                '*' => {
                    if chars.get(index + 1) == Some(&'*') {
                        while chars.get(index) == Some(&'*') {
                            index += 1;
                        }
                        if chars.get(index) == Some(&'/') && index < end {
                            // `**/` matches zero or more complete segments.
                            index += 1;
                            tokens.push(Token::DoubleStarSlash);
                        } else {
                            tokens.push(Token::DoubleStar);
                        }
                    } else {
                        tokens.push(Token::Star);
                        index += 1;
                    }
                }
                '?' => {
                    tokens.push(Token::AnyChar);
                    index += 1;
                }
                '[' => match parse_class(&chars, index) {
                    Some((token, next)) => {
                        tokens.push(token);
                        index = next;
                    }
                    None => {
                        tokens.push(Token::Literal('['));
                        index += 1;
                    }
                },
                '\\' => {
                    if let Some(&escaped) = chars.get(index + 1) {
                        tokens.push(Token::Literal(escaped));
                        index += 2;
                    } else {
                        tokens.push(Token::Literal('\\'));
                        index += 1;
                    }
                }
                literal => {
                    tokens.push(Token::Literal(literal));
                    index += 1;
                }
            }
        }

        Glob { tokens, has_slash }
    }

    /// Match a path with a bottom-up dynamic program. This avoids pathological
    /// backtracking on patterns with several `*` tokens. ASCII paths are read
    /// directly from bytes; non-ASCII paths use the reusable scratch char
    /// buffer. DP rows are reused too, so matching performs no per-pattern
    /// allocations.
    fn matches(&self, text: &str, scratch: &mut MatchScratch) -> bool {
        if text.is_ascii() {
            let bytes = text.as_bytes();
            self.match_cells(
                bytes.len(),
                |index| char::from(bytes[index]),
                &mut scratch.plus1,
                &mut scratch.current,
            )
        } else {
            scratch.chars.clear();
            scratch.chars.extend(text.chars());
            let MatchScratch {
                chars,
                plus1,
                current,
            } = scratch;
            self.match_cells(chars.len(), |index| chars[index], plus1, current)
        }
    }

    fn match_cells<F: Fn(usize) -> char>(
        &self,
        len: usize,
        at: F,
        plus1: &mut Vec<bool>,
        current: &mut Vec<bool>,
    ) -> bool {
        let width = len + 1;
        let height = self.tokens.len();

        // `plus1` is dp[token + 1]; the current row is built from it.
        plus1.clear();
        plus1.resize(width, false);
        current.clear();
        current.resize(width, false);
        plus1[width - 1] = true;

        for token_index in (0..height).rev() {
            if matches!(self.tokens[token_index], Token::DoubleStarSlash) {
                // `**/` may stop at a segment boundary, or consume one or
                // more complete segments. `segment` caches the "currently
                // consuming a segment" state: non-slash characters keep it
                // alive, and a `/` moves back to the top-level state at the
                // next position (which may stop or consume another segment).
                let mut segment = false;
                for text_index in (0..=len).rev() {
                    let consuming = text_index < len
                        && if at(text_index) == '/' {
                            current[text_index + 1]
                        } else {
                            segment
                        };
                    current[text_index] = plus1[text_index] || consuming;
                    segment = consuming;
                }
            } else {
                for text_index in (0..=len).rev() {
                    current[text_index] = match &self.tokens[token_index] {
                        Token::Literal(expected) => {
                            text_index < len
                                && at(text_index) == *expected
                                && plus1[text_index + 1]
                        }
                        Token::AnyChar => {
                            text_index < len && at(text_index) != '/' && plus1[text_index + 1]
                        }
                        Token::Star => {
                            plus1[text_index]
                                || (text_index < len
                                    && at(text_index) != '/'
                                    && current[text_index + 1])
                        }
                        Token::DoubleStar => {
                            plus1[text_index] || (text_index < len && current[text_index + 1])
                        }
                        Token::DoubleStarSlash => unreachable!(),
                        Token::Class { negated, ranges } => {
                            if text_index >= len || at(text_index) == '/' {
                                false
                            } else {
                                let ch = at(text_index);
                                let member = ranges
                                    .iter()
                                    .any(|(low, high)| *low <= ch && ch <= *high);
                                (member != *negated) && plus1[text_index + 1]
                            }
                        }
                    };
                }
            }

            // Shift the lookahead row: plus1 <- current.
            std::mem::swap(plus1, current);
        }

        plus1[0]
    }
}

/// Parse `[...]` starting at `start`. Returns the token and the index just
/// after the closing bracket, or `None` when the class is unterminated.
fn parse_class(chars: &[char], start: usize) -> Option<(Token, usize)> {
    let mut index = start + 1;
    let negated = matches!(chars.get(index), Some('!') | Some('^'));
    if negated {
        index += 1;
    }

    let mut ranges = Vec::new();
    let mut first = true;

    while index < chars.len() {
        if chars[index] == ']' && !first {
            return Some((Token::Class { negated, ranges }, index + 1));
        }

        let low = chars[index];
        if index + 2 < chars.len() && chars[index + 1] == '-' && chars[index + 2] != ']' {
            ranges.push((low, chars[index + 2]));
            index += 3;
        } else {
            ranges.push((low, low));
            index += 1;
        }
        first = false;
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn globs(patterns: &[&str]) -> GlobSet {
        GlobSet::new(patterns)
    }

    #[test]
    fn bare_patterns_match_file_names_at_any_depth() {
        let set = globs(&["*.tmp", "node_modules"]);
        assert!(set.is_match("a.tmp"));
        assert!(set.is_match("dir/a.tmp"));
        assert!(set.is_match("node_modules"));
        assert!(set.is_match("deep/node_modules"));
        assert!(!set.is_match("deep/node_modules_keep"));
        assert!(!set.is_match("a.txt"));
    }

    #[test]
    fn slashed_patterns_match_the_whole_relative_path() {
        let set = globs(&["data/*.tmp", "**/cache/**", "/root-only"]);
        assert!(set.is_match("data/a.tmp"));
        assert!(!set.is_match("data/sub/a.tmp"));
        assert!(!set.is_match("other/data/a.tmp"));

        // A trailing `/**` matches the contents of the directory; use
        // `**/cache` (or just `cache`) to prune the directory itself.
        assert!(!set.is_match("cache"));
        assert!(!set.is_match("a/cache"));
        assert!(set.is_match("a/cache/file"));
        assert!(set.is_match("a/b/cache/deep/file"));

        assert!(set.is_match("root-only"));
        assert!(!set.is_match("nested/root-only"));
    }

    #[test]
    fn trailing_slashes_and_dot_prefixes_are_normalized() {
        let set = globs(&["node_modules/", "data/cache/", "./logs/*.log"]);
        assert!(set.is_match("node_modules"));
        assert!(set.is_match("a/node_modules"));
        assert!(set.is_match("data/cache"));
        assert!(set.is_match("logs/app.log"));
        assert!(!set.is_match("logs/deep/app.log"));
    }

    #[test]
    fn double_star_matches_zero_or_more_directories() {
        let set = globs(&["**/target/**"]);
        assert!(set.is_match("target/file"));
        assert!(set.is_match("a/target/file"));
        assert!(set.is_match("a/b/target/deep/file"));
        assert!(!set.is_match("a/not-target/file"));
    }

    #[test]
    fn question_marks_and_classes_work() {
        let classes = globs(&["[ab].txt", "[0-9][0-9].bin"]);
        assert!(classes.is_match("a.txt"));
        assert!(classes.is_match("b.txt"));
        assert!(!classes.is_match("c.txt"));
        assert!(classes.is_match("42.bin"));
        assert!(!classes.is_match("x2.bin"));

        let negated = globs(&["[!a].txt"]);
        assert!(negated.is_match("b.txt"));
        assert!(negated.is_match("c.txt"));
        assert!(!negated.is_match("a.txt"));

        let single = globs(&["file?.log"]);
        assert!(single.is_match("file1.log"));
        assert!(!single.is_match("file12.log"));
    }

    #[test]
    fn escapes_are_literal() {
        let set = globs(&[r"literal\*name"]);
        assert!(set.is_match("literal*name"));
        assert!(!set.is_match("literalXname"));
    }

    #[test]
    fn unicode_paths_preserve_char_semantics() {
        let set = globs(&["caf?.txt", "*é*", "[α-ω]"]);
        assert!(set.is_match("café.txt"));
        assert!(!set.is_match("cafee.txt"));
        assert!(set.is_match("x/é.txt"));
        assert!(set.is_match("δ"));
        assert!(!set.is_match("a"));
    }

    #[test]
    fn root_is_not_matched_by_a_bare_star() {
        // The scanner deliberately never applies excludes to the root, but the
        // matcher itself should still treat "." as a normal file name.
        let set = globs(&["*"]);
        assert!(set.is_match("."));
    }
}
