//! The redaction of the text parts of a `pinpoint` bug report.
//!
//! [`redact_text`] and [`redact_pointer`] take a text and a [`Context`], and
//! return new text. They never change the input. Each redaction replaces a byte
//! range with a token, such as `[home]`, and the result holds a [`Mark`] for
//! each token, so that the preview can show each redaction.
//! [`Redacted::counts`] gives the counts for the manifest.
//!
//! The rules:
//!
//! - Home paths: the home directories of the context, and paths of the shapes
//!   `/Users/NAME`, `/home/NAME`, and `C:\Users\NAME`. The rest of the path
//!   stays.
//! - User names: each local user name of the context, as a whole word.
//! - Emails.
//! - Keys: API keys and tokens with a known prefix, JSON Web Tokens, a bearer
//!   token or a labeled value such as `api_key=` that holds a digit, and the
//!   literal secrets of the context.
//! - Domains: each domain term of the context, while the person has not
//!   selected the domain part.
//! - Manual ranges that the person selects.
//! - Pointers only: each query value, while the person has not selected the
//!   domain part.
//!
//! The comparison of home paths, user names, and domain terms ignores ASCII
//! case. When the ranges of two rules overlap, one token replaces their union.
//! Its category is the first of manual, key, email, home path, user name,
//! domain, and query value.

mod error;
mod rules;

use std::{collections::BTreeMap, ops::Range};

pub use error::Error;
use pinpoint_types::RedactionCategory;

use crate::rules::Span;

/// The redaction context: the data about the person and the computer that
/// redaction removes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Context {
    /// The home directories of the computer, such as `/Users/alice`.
    pub home_dirs: Vec<String>,
    /// The names of the local users.
    pub user_names: Vec<String>,
    /// Literal secrets to remove, such as a key that the product knows.
    pub secrets: Vec<String>,
    /// The state of the domain part.
    pub domain: Domain,
}

/// The state of the domain part of a bug report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Domain {
    /// The person selected the domain part, so the domain can stay in the text.
    Shown,
    /// The person has not selected the domain part.
    Hidden {
        /// The domain terms to remove, such as `example.com`.
        terms: Vec<String>,
    },
}

impl Default for Domain {
    fn default() -> Self {
        Self::Hidden { terms: Vec::new() }
    }
}

/// The mark of one redaction in the redacted text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    /// The category of the redaction.
    pub category: RedactionCategory,
    /// The byte range of the token in the redacted text.
    pub range: Range<usize>,
    /// The token that replaced the data.
    pub token: &'static str,
}

/// The result of a redaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redacted {
    /// The redacted text.
    pub text: String,
    /// The mark of each redaction, in text order.
    pub marks: Vec<Mark>,
}

impl Redacted {
    /// Returns the count of the redactions by category, in the form of the
    /// manifest.
    pub fn counts(&self) -> BTreeMap<RedactionCategory, u64> {
        let mut counts = BTreeMap::new();
        for mark in &self.marks {
            *counts.entry(mark.category).or_insert(0) += 1;
        }
        counts
    }
}

/// Returns the token that replaces a redaction of `category`.
pub const fn token(category: RedactionCategory) -> &'static str {
    match category {
        RedactionCategory::HomePath => "[home]",
        RedactionCategory::UserName => "[user]",
        RedactionCategory::Email => "[email]",
        RedactionCategory::Key => "[key]",
        RedactionCategory::Domain => "[domain]",
        RedactionCategory::QueryValue | RedactionCategory::Manual => "[redacted]",
    }
}

/// Redacts a text part.
///
/// `manual` holds the byte ranges of `text` that the person selected. Refuses a
/// manual range that is reversed, ends after the text, or splits a character.
pub fn redact_text(
    text: &str,
    context: &Context,
    manual: &[Range<usize>],
) -> Result<Redacted, Error> {
    let mut spans = rules::text_spans(text, context);
    spans.extend(manual_spans(text, manual)?);
    Ok(apply(text, spans))
}

/// Redacts a pointer, such as the hash route `#/hosts?q=example.com`.
///
/// The text rules apply. While the domain part is hidden, each query value is
/// removed too. The route path and the query keys stay, so the pointer still
/// names the screen. `manual` is as for [`redact_text`].
pub fn redact_pointer(
    pointer: &str,
    context: &Context,
    manual: &[Range<usize>],
) -> Result<Redacted, Error> {
    let mut spans = rules::text_spans(pointer, context);
    if matches!(context.domain, Domain::Hidden { .. }) {
        spans.extend(rules::query_value_spans(pointer));
    }
    spans.extend(manual_spans(pointer, manual)?);
    Ok(apply(pointer, spans))
}

/// Returns a span for each non-empty manual range, after a check of each range.
fn manual_spans(text: &str, manual: &[Range<usize>]) -> Result<Vec<Span>, Error> {
    manual
        .iter()
        .filter(|range| range.start != range.end)
        .map(|range| {
            if range.start > range.end || text.get(range.clone()).is_none() {
                Err(Error::manual_range(range))
            } else {
                Ok(Span {
                    range: range.clone(),
                    category: RedactionCategory::Manual,
                })
            }
        })
        .collect()
}

/// Returns the precedence of a category in an overlap. The lowest value wins.
const fn precedence(category: RedactionCategory) -> u8 {
    match category {
        RedactionCategory::Manual => 0,
        RedactionCategory::Key => 1,
        RedactionCategory::Email => 2,
        RedactionCategory::HomePath => 3,
        RedactionCategory::UserName => 4,
        RedactionCategory::Domain => 5,
        RedactionCategory::QueryValue => 6,
    }
}

/// Merges the overlapping spans, and replaces each merged span with its token.
fn apply(text: &str, mut spans: Vec<Span>) -> Redacted {
    spans.sort_by_key(|span| (span.range.start, precedence(span.category)));
    let mut merged: Vec<Span> = Vec::with_capacity(spans.len());
    for span in spans {
        match merged.last_mut() {
            Some(last) if span.range.start < last.range.end => {
                last.range.end = last.range.end.max(span.range.end);
                if precedence(span.category) < precedence(last.category) {
                    last.category = span.category;
                }
            }
            _ => merged.push(span),
        }
    }
    let mut out = String::with_capacity(text.len());
    let mut marks = Vec::with_capacity(merged.len());
    let mut at = 0;
    for span in merged {
        out.push_str(&text[at..span.range.start]);
        let token = token(span.category);
        let start = out.len();
        out.push_str(token);
        marks.push(Mark {
            category: span.category,
            range: start..out.len(),
            token,
        });
        at = span.range.end;
    }
    out.push_str(&text[at..]);
    Redacted { text: out, marks }
}

#[cfg(test)]
mod tests {
    use std::slice;

    use super::*;

    /// Returns a context for the user `alice` on a computer with the domain
    /// `example.com` hidden.
    fn context() -> Context {
        Context {
            home_dirs: vec!["/Users/alice/".into()],
            user_names: vec!["alice".into()],
            secrets: vec!["hunter2-secret".into()],
            domain: Domain::Hidden {
                terms: vec!["example.com".into()],
            },
        }
    }

    /// Redacts `text` with the test context and no manual range.
    fn text(input: &str) -> Redacted {
        redact_text(input, &context(), &[]).unwrap()
    }

    /// Redacts `pointer` with the test context and no manual range.
    fn pointer(input: &str) -> Redacted {
        redact_pointer(input, &context(), &[]).unwrap()
    }

    /// Asserts that each mark names its token in the output.
    fn assert_marks_hold(redacted: &Redacted) {
        for mark in &redacted.marks {
            assert_eq!(&redacted.text[mark.range.clone()], mark.token);
            assert_eq!(mark.token, token(mark.category));
        }
    }

    #[test]
    fn home_path() {
        let out = text("open /Users/alice/Library/x.db and /Users/ALICE");
        assert_eq!(out.text, "open [home]/Library/x.db and [home]");
        assert_eq!(
            out.counts(),
            BTreeMap::from([(RedactionCategory::HomePath, 2)])
        );
        assert_marks_hold(&out);
    }

    #[test]
    fn home_path_of_other_users() {
        let out = redact_text(
            r"/home/bob/.config and C:\Users\carol\AppData",
            &Context::default(),
            &[],
        )
        .unwrap();
        assert_eq!(out.text, r"[home]/.config and [home]\AppData");
    }

    #[test]
    fn home_path_not_in_url() {
        let input = "see https://example.org/home/page and /Users/alicex/";
        let out = redact_text(input, &Context::default(), &[]).unwrap();
        assert_eq!(out.text, "see https://example.org/home/page and [home]/");
        let out = redact_text(
            "/Users/alicex",
            &Context {
                home_dirs: vec!["/Users/alice".into()],
                ..Context::default()
            },
            &[],
        )
        .unwrap();
        assert_eq!(out.marks.len(), 1, "the generic rule still applies");
    }

    #[test]
    fn user_name() {
        let out = text("Alice ran it as alice, not alicex or malice.");
        assert_eq!(out.text, "[user] ran it as [user], not alicex or malice.");
        assert_eq!(
            out.counts(),
            BTreeMap::from([(RedactionCategory::UserName, 2)])
        );
    }

    #[test]
    fn email() {
        let out = text("mail bob.smith+bugs@mail.co.uk or ops@corp.io.");
        assert_eq!(out.text, "mail [email] or [email].");
        assert_marks_hold(&out);
    }

    #[test]
    fn keys() {
        let cases = [
            "sk-ant-api03-abcdefghijklmnopqrstuvwx",
            "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWX",
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            "github_pat_11ABCDEFG0123456789_abcdefghij",
            "AKIAIOSFODNN7EXAMPLE",
            "xoxb-1234567890-abcdef",
            "AIzaSyA1234567890abcdefghijklmnopqrstuv",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3jVmNHl0w5N",
            "hunter2-secret",
        ];
        for key in cases {
            let out = text(&format!("key {key} end"));
            assert_eq!(out.text, "key [key] end", "{key}");
        }
    }

    #[test]
    fn labeled_keys() {
        let out = text("Authorization: Bearer abc123def456ghi789jkl");
        assert_eq!(out.text, "Authorization: Bearer [key]");
        let out = text(r#"{"api_key": "Zx9-Lmn0pQrsTuvWxyz"} token=0123456789abcdefXYZ"#);
        assert_eq!(out.text, r#"{"api_key": "[key]"} token=[key]"#);
    }

    #[test]
    fn domain() {
        let out = text("fetch www.example.com, Example.COM/a, notexample.com, example.community");
        assert_eq!(
            out.text,
            "fetch www.[domain], [domain]/a, notexample.com, example.community"
        );
        let shown = Context {
            domain: Domain::Shown,
            ..context()
        };
        let out = redact_text("fetch example.com", &shown, &[]).unwrap();
        assert!(out.marks.is_empty());
    }

    #[test]
    fn manual() {
        let input = "the café is closed";
        let out = redact_text(input, &Context::default(), &[4..9, 0..0]).unwrap();
        assert_eq!(out.text, "the [redacted] is closed");
        assert_eq!(
            out.counts(),
            BTreeMap::from([(RedactionCategory::Manual, 1)])
        );
        let reversed = Range { start: 3, end: 2 };
        for range in [4..8, reversed, 10..40] {
            assert_eq!(
                redact_text(input, &Context::default(), slice::from_ref(&range)),
                Err(Error::manual_range(&range)),
            );
        }
    }

    #[test]
    fn pointer_query_values() {
        let out = pointer("#/hosts?q=example.com");
        assert_eq!(out.text, "#/hosts?q=[domain]");
        let out = pointer("#/storage?q=session_id&moment=3&flag");
        assert_eq!(
            out.text,
            "#/storage?q=[redacted]&moment=[redacted]&[redacted]"
        );
        assert_eq!(
            out.counts(),
            BTreeMap::from([(RedactionCategory::QueryValue, 3)])
        );
        let out = pointer("#/jobs/example.com/findings/F1?empty=");
        assert_eq!(out.text, "#/jobs/[domain]/findings/F1?empty=");
        assert_marks_hold(&out);
    }

    #[test]
    fn pointer_with_domain_shown() {
        let shown = Context {
            domain: Domain::Shown,
            ..context()
        };
        let out = redact_pointer("#/hosts?q=example.com", &shown, &[]).unwrap();
        assert_eq!(out.text, "#/hosts?q=example.com");
        let out = redact_pointer("#/storage?q=sk-abcdefghijklmnopqrstuvwxyz", &shown, &[]).unwrap();
        assert_eq!(out.text, "#/storage?q=[key]");
    }

    #[test]
    fn overlap_takes_union_and_precedence() {
        // The user name lies inside the home path.
        let out = text("/Users/alice/x");
        assert_eq!(out.text, "[home]/x");
        assert_eq!(out.marks.len(), 1);
        // The user name and the domain lie inside the email.
        let out = text("alice@example.com");
        assert_eq!(out.text, "[email]");
        assert_eq!(
            out.counts(),
            BTreeMap::from([(RedactionCategory::Email, 1)])
        );
        // A manual range that overlaps a user name gives one manual mark over
        // the union.
        let out = redact_text("hi alice there", &context(), slice::from_ref(&(0..5))).unwrap();
        assert_eq!(out.text, "[redacted] there");
        assert_eq!(
            out.counts(),
            BTreeMap::from([(RedactionCategory::Manual, 1)])
        );
        assert_marks_hold(&out);
    }

    #[test]
    fn no_false_positive_on_prose() {
        let prose = "The bearer of bad news said the token count was high. Users at home \
                     can set a password: they ask for an api key or a secret, at 3 p.m. \
                     on 2026-12-01. See the home page, the /users route, and sk-short. \
                     Mail me at the office; a@b is not an address.";
        let out = text(prose);
        assert!(out.marks.is_empty(), "{:?}", out.marks);
        assert_eq!(out.text, prose);
    }

    #[test]
    fn input_is_unchanged() {
        let input = String::from("/Users/alice/x");
        let out = text(&input);
        assert_eq!(input, "/Users/alice/x");
        assert_ne!(out.text, input);
    }
}
