//! The redaction rules. Each rule finds the byte ranges of one category in the
//! input text.

use std::{ops::Range, sync::LazyLock};

use pinpoint_types::RedactionCategory;
use regex::Regex;

use crate::{Context, Domain};

/// A byte range of the input text that one rule redacts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    /// The byte range in the input text.
    pub range: Range<usize>,
    /// The category of the rule.
    pub category: RedactionCategory,
}

/// A home directory of a common shape, for a user that the context does not
/// name.
static HOME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:/Users/|/home/)[A-Za-z0-9._-]+|\b[A-Za-z]:\\Users\\[A-Za-z0-9._-]+")
        .expect("the home pattern is valid")
});

/// An email address.
static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")
        .expect("the email pattern is valid")
});

/// Keys and tokens with a fixed, documented prefix. The whole match is the
/// secret.
static KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        // OpenAI and Anthropic API keys.
        r"\bsk-[A-Za-z0-9_-]{20,}",
        // GitHub tokens.
        r"|\bgh[pousr]_[A-Za-z0-9]{36,}\b",
        r"|\bgithub_pat_[A-Za-z0-9_]{22,}\b",
        // AWS access key IDs.
        r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        // Slack tokens.
        r"|\bxox[abprs]-[A-Za-z0-9-]{10,}",
        // Google API keys.
        r"|\bAIza[0-9A-Za-z_-]{35}",
        // JSON Web Tokens.
        r"|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
    ))
    .expect("the key pattern is valid")
});

/// A secret that follows a label, such as a bearer token or an `api_key=`
/// value. Group 1 is the secret.
static LABELED_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(?:\bbearer\s+",
        r#"|\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|password|passwd)"#,
        r#"["']?\s*[:=]\s*["']?)"#,
        r"([A-Za-z0-9._~+/-]{16,}=*)",
    ))
    .expect("the labeled key pattern is valid")
});

/// Returns the spans of each rule except the manual and the pointer rules.
pub fn text_spans(text: &str, context: &Context) -> Vec<Span> {
    let mut spans = Vec::new();
    for home in &context.home_dirs {
        let home = home.trim_end_matches(['/', '\\']);
        push_literal(
            &mut spans,
            text,
            home,
            RedactionCategory::HomePath,
            |_, a| !a.is_some_and(is_name_char),
        );
    }
    for found in HOME.find_iter(text) {
        if text[..found.start()]
            .chars()
            .next_back()
            .is_none_or(|c| !is_name_char(c))
        {
            push(&mut spans, found.range(), RedactionCategory::HomePath);
        }
    }
    for user in &context.user_names {
        push_literal(
            &mut spans,
            text,
            user,
            RedactionCategory::UserName,
            |b, a| !b.is_some_and(is_word_char) && !a.is_some_and(is_word_char),
        );
    }
    for found in EMAIL.find_iter(text) {
        push(&mut spans, found.range(), RedactionCategory::Email);
    }
    key_spans(&mut spans, text, context);
    if let Domain::Hidden { terms } = &context.domain {
        for term in terms {
            push_literal(&mut spans, text, term, RedactionCategory::Domain, |b, a| {
                !b.is_some_and(is_label_char) && !a.is_some_and(is_label_char)
            });
        }
    }
    spans
}

/// Adds the spans of the keys, the tokens, and the literal secrets of the
/// context.
fn key_spans(spans: &mut Vec<Span>, text: &str, context: &Context) {
    for found in KEY.find_iter(text) {
        push(spans, found.range(), RedactionCategory::Key);
    }
    for captures in LABELED_KEY.captures_iter(text) {
        let secret = captures
            .get(1)
            .expect("the labeled key pattern has group 1");
        // A secret holds a digit. This keeps ordinary words after a label in
        // the text.
        if secret.as_str().bytes().any(|b| b.is_ascii_digit()) {
            push(spans, secret.range(), RedactionCategory::Key);
        }
    }
    for secret in &context.secrets {
        if !secret.is_empty() {
            for (start, found) in text.match_indices(secret.as_str()) {
                push(spans, start..start + found.len(), RedactionCategory::Key);
            }
        }
    }
}

/// Returns a span for each query value of a pointer.
///
/// The query starts after the first `?` and ends at the next `#` or at the end.
/// Each `&`-separated pair keeps its key. A pair without `=` is a value.
pub fn query_value_spans(pointer: &str) -> Vec<Span> {
    let mut spans = Vec::new();
    let Some(mark) = pointer.find('?') else {
        return spans;
    };
    let start = mark + 1;
    let end = pointer[start..]
        .find('#')
        .map_or(pointer.len(), |i| start + i);
    let mut pair_start = start;
    for pair in pointer[start..end].split('&') {
        let value_start = pair.find('=').map_or(pair_start, |i| pair_start + i + 1);
        push(
            &mut spans,
            value_start..pair_start + pair.len(),
            RedactionCategory::QueryValue,
        );
        pair_start += pair.len() + 1;
    }
    spans
}

/// Adds a span for each match of `needle` in `text`, without regard to ASCII
/// case, where `boundary` accepts the characters before and after the match.
fn push_literal(
    spans: &mut Vec<Span>,
    text: &str,
    needle: &str,
    category: RedactionCategory,
    boundary: impl Fn(Option<char>, Option<char>) -> bool,
) {
    if needle.is_empty() {
        return;
    }
    // ASCII lowercase keeps each byte offset, so the offsets of the folded text
    // hold in `text`.
    let folded = text.to_ascii_lowercase();
    let needle = needle.to_ascii_lowercase();
    for (start, _) in folded.match_indices(&needle) {
        let end = start + needle.len();
        let before = text[..start].chars().next_back();
        let after = text[end..].chars().next();
        if boundary(before, after) {
            push(spans, start..end, category);
        }
    }
}

/// Adds a span, unless it is empty.
fn push(spans: &mut Vec<Span>, range: Range<usize>, category: RedactionCategory) {
    if !range.is_empty() {
        spans.push(Span { range, category });
    }
}

/// Returns whether `c` can be part of a word, such as a user name.
fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Returns whether `c` can be part of a domain label.
fn is_label_char(c: char) -> bool {
    c.is_alphanumeric() || c == '-'
}

/// Returns whether `c` can be part of a file name or a user name in a path.
fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.')
}
