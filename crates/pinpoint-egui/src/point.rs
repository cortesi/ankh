//! The model of point mode: the targets that the product gives, the pick of
//! the person, and the context that the product captures again for a pick.
//! The module is pure: it draws nothing and does no I/O.

use egui::{Pos2, Rect};

use crate::host::CandidatePart;

/// One item that the person can point at, as the product records it.
#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    /// The stable address of the item, such as a widget ID.
    pub id: String,
    /// The role of the item, such as `button` or `label`.
    pub role: String,
    /// The label of the item, if it has one. A label can name data of the
    /// person, so the overlay shows it only on the screen of the person.
    pub label: Option<String>,
    /// The bounds of the item in the window, in points.
    pub rect: Rect,
    /// Who resolves a pick of the item.
    pub source: TargetSource,
}

/// Who resolves a pick of a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetSource {
    /// A widget of the window. The target is the item.
    Widget,
    /// An embedded page, such as a web view. The page holds its own items, so
    /// the overlay draws no outline over it. The product gets the position of
    /// the pointer over the page on each frame, through
    /// [`PointOutput::hover`](crate::PointOutput::hover), and resolves a pick
    /// to an item of the page when it captures the pick.
    Embedded,
    /// An embedded page that runs a picker of its own, such as the picker of
    /// `pinpoint-picker`. The overlay leaves the bounds of the target to the
    /// page: it neither dims them nor takes their input, so the page gets the
    /// pointer and the keyboard. The picker dims the page, outlines its items,
    /// and replies to the host. The host applies the reply as
    /// [`Event::Pick`](crate::Event::Pick) or
    /// [`Event::CancelPoint`](crate::Event::CancelPoint).
    Picker,
}

/// What the person picked in point mode.
#[derive(Debug, Clone, PartialEq)]
pub enum Pick {
    /// A click on a target.
    Target {
        /// The target under the pointer at the click.
        target: Target,
        /// The position of the click in the window, in points. The product
        /// resolves the item of an embedded page from it.
        pos: Pos2,
    },
    /// A drag over a region of the window, in points. It covers an item that
    /// has no target.
    Region(Rect),
}

/// The context that the product captured again, at a pick or at the press of
/// "Report bug". The sheet replaces the pointer, when the capture gives one,
/// and each part with the ID of a captured part, and adds each other captured
/// part. The other parts keep the capture of the press.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Recapture {
    /// The new pointer, before redaction, or `None` to keep the pointer.
    pub pointer: Option<String>,
    /// The parts that the product captured again, such as the item excerpt
    /// and the screenshot.
    pub parts: Vec<CandidatePart>,
    /// The entries of the metadata map to add or replace, such as the ID of
    /// the picked finding.
    pub metadata: Vec<(String, String)>,
}

/// Returns the target under `pos`: of the targets that hold `pos`, the one
/// with the smallest area, and of those, the last, which the window drew last.
pub fn target_at(targets: &[Target], pos: Pos2) -> Option<&Target> {
    targets
        .iter()
        .enumerate()
        .filter(|(_, target)| target.rect.is_positive() && target.rect.contains(pos))
        .min_by(|(left_index, left), (right_index, right)| {
            left.rect
                .area()
                .total_cmp(&right.rect.area())
                .then(right_index.cmp(left_index))
        })
        .map(|(_, target)| target)
}

#[cfg(test)]
mod tests {
    use egui::pos2;

    use super::*;

    /// Returns a widget target.
    fn target(id: &str, min: (f32, f32), max: (f32, f32)) -> Target {
        Target {
            id: id.into(),
            role: "label".into(),
            label: None,
            rect: Rect::from_min_max(pos2(min.0, min.1), pos2(max.0, max.1)),
            source: TargetSource::Widget,
        }
    }

    #[test]
    fn the_smallest_target_under_the_pointer_wins() {
        let targets = [
            target("pane", (0.0, 0.0), (100.0, 100.0)),
            target("row", (0.0, 10.0), (100.0, 20.0)),
            target("button", (80.0, 10.0), (100.0, 20.0)),
            target("empty", (50.0, 50.0), (50.0, 50.0)),
        ];
        let at = |x, y| target_at(&targets, pos2(x, y)).map(|target| target.id.as_str());
        assert_eq!(at(90.0, 15.0), Some("button"));
        assert_eq!(at(10.0, 15.0), Some("row"));
        assert_eq!(at(10.0, 50.0), Some("pane"));
        assert_eq!(at(50.0, 50.0), Some("pane"));
        assert_eq!(at(200.0, 50.0), None);
    }

    #[test]
    fn of_equal_targets_the_last_drawn_wins() {
        let targets = [
            target("under", (0.0, 0.0), (10.0, 10.0)),
            target("over", (0.0, 0.0), (10.0, 10.0)),
        ];
        assert_eq!(target_at(&targets, pos2(5.0, 5.0)).unwrap().id, "over");
    }
}
