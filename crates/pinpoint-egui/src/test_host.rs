//! A client for the tests of the crate.

use pinpoint_redact::{Context, Domain};
use pinpoint_types::{KindId, PartId, ReportId};
use uuid::Uuid;

use crate::{
    assistant::AssistantOffer,
    host::{CandidatePart, Kind, PartContent, PartDefault, ReportHost, SubmitAccount},
    image::{Image, ImageWarning, PNG_TYPE, PixelRect, Screenshot},
    machine::Sheet,
    point::{Target, TargetSource},
};

/// The model of the draft assistant of the test client.
pub const MODEL: &str = "test:drafter";

/// A client that returns the data that it holds.
pub struct TestHost {
    /// The kinds.
    pub kinds: Vec<Kind>,
    /// The candidate parts.
    pub parts: Vec<CandidatePart>,
    /// The account line.
    pub account: SubmitAccount,
    /// The targets of point mode.
    pub targets: Vec<Target>,
    /// The offer of the draft assistant.
    pub assistant: AssistantOffer,
}

impl TestHost {
    /// Returns a client with two kinds, a required part, an optional text
    /// part, the domain part, a screenshot, and an optional binary part, and
    /// two targets: a pane, and a row in it.
    pub fn new() -> Self {
        Self {
            kinds: vec![kind("app_bug", "App bug"), kind("idea", "Idea")],
            parts: vec![
                text_candidate("versions", PartDefault::Required, "app 1.2", false),
                text_candidate(
                    "logs",
                    PartDefault::Off,
                    "read /Users/alice/x.db for example.com",
                    false,
                ),
                text_candidate("domain", PartDefault::Off, "example.com", true),
                screenshot_candidate(),
                CandidatePart {
                    id: PartId::new("audit"),
                    title: "Full audit report".into(),
                    media_type: "application/vnd.sqlite3".into(),
                    default: PartDefault::Off,
                    domain: false,
                    content: PartContent::Binary {
                        summary: "3 tables".into(),
                        bytes: vec![0, 1, 2, 3],
                    },
                },
            ],
            account: SubmitAccount::SignedIn("name@example.com".into()),
            targets: vec![
                target("pane", (0.0, 0.0), (400.0, 300.0)),
                target("row", (10.0, 10.0), (200.0, 30.0)),
            ],
            assistant: AssistantOffer::Offered {
                model: MODEL.into(),
            },
        }
    }

    /// Opens a sheet on this client.
    pub fn open(&self) -> Sheet {
        Sheet::open(self, ReportId::from_uuid(Uuid::from_u128(7))).unwrap()
    }
}

impl ReportHost for TestHost {
    fn kinds(&self) -> Vec<Kind> {
        self.kinds.clone()
    }

    fn pointer(&self) -> String {
        "#/findings/F1?q=example.com".into()
    }

    fn parts(&self) -> Vec<CandidatePart> {
        self.parts.clone()
    }

    fn redaction_context(&self) -> Context {
        Context {
            home_dirs: vec!["/Users/alice".into()],
            user_names: vec!["alice".into()],
            secrets: Vec::new(),
            domain: Domain::Hidden {
                terms: vec!["example.com".into()],
            },
        }
    }

    fn account(&self) -> SubmitAccount {
        self.account.clone()
    }

    fn metadata(&self) -> Vec<(String, String)> {
        vec![("rule_id".into(), "R1".into())]
    }

    fn targets(&self) -> Vec<Target> {
        self.targets.clone()
    }

    fn draft_assistant(&self) -> AssistantOffer {
        self.assistant.clone()
    }
}

/// Returns a widget target with the label of its ID.
pub fn target(id: &str, min: (f32, f32), max: (f32, f32)) -> Target {
    Target {
        id: id.into(),
        role: "label".into(),
        label: Some(id.into()),
        rect: egui::Rect::from_min_max(egui::pos2(min.0, min.1), egui::pos2(max.0, max.1)),
        source: TargetSource::Widget,
    }
}

/// Returns a screenshot candidate part of a 40 by 20 image whose pixel
/// `(x, y)` has the red value `x * 6`, cropped to its right half. Its left
/// quarter has a warning.
pub fn screenshot_candidate() -> CandidatePart {
    CandidatePart {
        id: PartId::new("screenshot"),
        title: "Screenshot".into(),
        media_type: PNG_TYPE.into(),
        default: PartDefault::Off,
        domain: false,
        content: PartContent::Image(screenshot(Some(PixelRect::new(20, 0, 20, 20)))),
    }
}

/// Returns the screenshot of [`screenshot_candidate`] with the crop `crop`.
pub fn screenshot(crop: Option<PixelRect>) -> Screenshot {
    let mut rgba = Vec::new();
    for _y in 0..20u8 {
        for x in 0..40u8 {
            rgba.extend_from_slice(&[x * 6, 0, 0, 255]);
        }
    }
    Screenshot {
        image: Image::from_rgba(40, 20, rgba).unwrap(),
        crop,
        warnings: vec![ImageWarning {
            rect: PixelRect::new(0, 0, 10, 20),
            text: "The crop holds the sidebar.".into(),
        }],
    }
}

/// Returns a kind.
fn kind(id: &str, label: &str) -> Kind {
    Kind {
        id: KindId::new(id),
        label: label.into(),
    }
}

/// Returns a text candidate part whose title is the upper-case ID.
pub fn text_candidate(id: &str, default: PartDefault, text: &str, domain: bool) -> CandidatePart {
    CandidatePart {
        id: PartId::new(id),
        title: id.to_uppercase(),
        media_type: "text/plain; charset=utf-8".into(),
        default,
        domain,
        content: PartContent::Text(text.into()),
    }
}
