//! The picker of `pinpoint` for web content that a product embeds, such as a
//! page in a browser view.
//!
//! The picker is a script, [`SCRIPT`]. In point mode, the host evaluates it in
//! an isolated world of the page, named [`WORLD`], and gives that world the
//! global reply function [`BINDING`]. The picker outlines the element with an
//! address under the pointer and shows its label. A click picks that element,
//! a drag picks a region, and Escape cancels. Each ends the picker and sends
//! one reply as JSON text, which [`Reply::parse`] reads. The host stops the
//! picker without a reply by the evaluation of [`STOP`] in the world.
//!
//! An element has an address when it is a link to a hash route
//! (`href="#/..."`), or has a `data-ref` or a `data-report-target` attribute,
//! in that order. The pick is the nearest such element at the pointer. A click
//! where no element has an address picks the page, with its hash route.
//!
//! While it runs, the picker dims the page with the black of alpha
//! [`DIM_ALPHA`], as the overlay of point mode in `pinpoint-egui` dims the
//! window around the page.
//!
//! The script uses only what a strict Content Security Policy allows: it
//! styles its overlay through the `style` object of each element, and loads
//! nothing. This crate has no browser code, so it builds for `wasm32`. The
//! host owns the injection and the transport of the reply.

mod error;

use serde::Deserialize;
use serde_json::Value;

pub use crate::error::Error;

/// The picker script, evaluated once as a script in [`WORLD`].
pub const SCRIPT: &str = include_str!("picker.js");

/// The name of the isolated world of the picker.
pub const WORLD: &str = "pinpoint-picker";

/// The name of the global reply function that the host gives the world of the
/// picker. The picker calls it once, with the JSON text of a [`Reply`].
pub const BINDING: &str = "pinpointPick";

/// The alpha of the black that dims the page while the picker runs, and the
/// window around the page in point mode, of 255.
pub const DIM_ALPHA: u8 = 110;

/// The expression that stops the picker without a reply. It does nothing when
/// no picker runs.
pub const STOP: &str = "globalThis.pinpointPicker?.stop()";

/// The one reply of the picker.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reply {
    /// The person picked an element, the page, or a region.
    Picked(Pick),
    /// The person pressed Escape.
    Cancelled,
}

/// What the person picked.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pick {
    /// The address of the pick, and its kind.
    pub target: Target,
    /// The label of the element, from its `aria-label`, its `title`, or its
    /// text. It is empty for a region.
    pub label: String,
    /// The bounds of the pick in the viewport, in CSS pixels.
    pub rect: Rect,
    /// The size of the viewport at the pick, in CSS pixels. The host scales
    /// [`Self::rect`] to its view with it.
    pub viewport: Size,
}

/// The address of a pick, by its kind.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", content = "address", rename_all = "snake_case")]
pub enum Target {
    /// A link to a hash route, such as `#/findings/F1`.
    Route(String),
    /// An element with a `data-ref` attribute, with its value.
    Ref(String),
    /// An element with a `data-report-target` attribute, with its value.
    ReportTarget(String),
    /// A click where no element has an address: the page, with its hash route.
    Page(String),
    /// A region that the person dragged. [`Pick::rect`] holds it.
    Region,
}

/// A rectangle in CSS pixels.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rect {
    /// The left edge.
    pub x: f64,
    /// The top edge.
    pub y: f64,
    /// The width.
    pub width: f64,
    /// The height.
    pub height: f64,
}

/// A size in CSS pixels.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Size {
    /// The width.
    pub width: f64,
    /// The height.
    pub height: f64,
}

impl Reply {
    /// Reads one reply of the picker, as the transport of the host decoded it
    /// from the JSON text.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Shape`] for a value that is not a reply, and
    /// [`Error::Invalid`] for an empty address, or a bound that is not finite
    /// or has a negative size.
    pub fn parse(value: Value) -> Result<Self, Error> {
        let reply: Self =
            serde_json::from_value(value).map_err(|error| Error::Shape(error.to_string()))?;
        if let Self::Picked(pick) = &reply {
            pick.validate()?;
        }
        Ok(reply)
    }
}

impl Pick {
    /// Refuses a pick with an empty address, or with a bound that is not
    /// finite or has a negative size.
    fn validate(&self) -> Result<(), Error> {
        let address = match &self.target {
            Target::Route(address)
            | Target::Ref(address)
            | Target::ReportTarget(address)
            | Target::Page(address) => Some(address),
            Target::Region => None,
        };
        if address.is_some_and(String::is_empty) {
            return Err(Error::Invalid("the address is empty"));
        }
        let Rect {
            x,
            y,
            width,
            height,
        } = self.rect;
        let Size {
            width: view_width,
            height: view_height,
        } = self.viewport;
        if ![x, y, width, height, view_width, view_height]
            .iter()
            .all(|value| value.is_finite())
        {
            return Err(Error::Invalid("a bound is not finite"));
        }
        if width < 0.0 || height < 0.0 || view_width < 0.0 || view_height < 0.0 {
            return Err(Error::Invalid("a bound has a negative size"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{BINDING, DIM_ALPHA, Error, Pick, Rect, Reply, SCRIPT, STOP, Size, Target};

    /// A pick of `target`, as the script sends it.
    fn picked(target: &serde_json::Value) -> serde_json::Value {
        json!({
            "kind": "picked",
            "target": target,
            "label": "Cookie lifetimes",
            "rect": { "x": 10.5, "y": 20.0, "width": 300.0, "height": 40.0 },
            "viewport": { "width": 1024.0, "height": 768.0 },
        })
    }

    #[test]
    fn each_kind_of_target_parses() {
        for (target, expected) in [
            (
                json!({ "kind": "route", "address": "#/findings/F1" }),
                Target::Route("#/findings/F1".to_owned()),
            ),
            (
                json!({ "kind": "ref", "address": "d001@71-113" }),
                Target::Ref("d001@71-113".to_owned()),
            ),
            (
                json!({ "kind": "report_target", "address": "overview.tally" }),
                Target::ReportTarget("overview.tally".to_owned()),
            ),
            (
                json!({ "kind": "page", "address": "#/rules/R1?moment=M2" }),
                Target::Page("#/rules/R1?moment=M2".to_owned()),
            ),
            (json!({ "kind": "region" }), Target::Region),
        ] {
            assert_eq!(
                Reply::parse(picked(&target)),
                Ok(Reply::Picked(Pick {
                    target: expected,
                    label: "Cookie lifetimes".to_owned(),
                    rect: Rect {
                        x: 10.5,
                        y: 20.0,
                        width: 300.0,
                        height: 40.0,
                    },
                    viewport: Size {
                        width: 1024.0,
                        height: 768.0,
                    },
                }))
            );
        }
    }

    #[test]
    fn a_cancel_parses() {
        assert_eq!(
            Reply::parse(json!({ "kind": "cancelled" })),
            Ok(Reply::Cancelled)
        );
    }

    #[test]
    fn an_unknown_shape_is_refused() {
        for value in [
            json!("picked"),
            json!({ "kind": "hovered" }),
            json!({ "kind": "picked" }),
            picked(&json!({ "kind": "selector", "address": "div" })),
        ] {
            assert!(
                matches!(Reply::parse(value.clone()), Err(Error::Shape(_))),
                "{value}"
            );
        }
    }

    #[test]
    fn an_invalid_pick_is_refused() {
        let empty = picked(&json!({ "kind": "ref", "address": "" }));
        assert_eq!(
            Reply::parse(empty),
            Err(Error::Invalid("the address is empty"))
        );
        let mut negative = picked(&json!({ "kind": "region" }));
        negative["rect"]["width"] = json!(-1.0);
        assert_eq!(
            Reply::parse(negative),
            Err(Error::Invalid("a bound has a negative size"))
        );
    }

    #[test]
    fn the_script_names_the_binding_and_the_stop() {
        assert!(SCRIPT.contains(&format!("const BINDING = \"{BINDING}\";")));
        assert!(SCRIPT.contains("globalThis.pinpointPicker = picker;"));
        assert!(STOP.starts_with("globalThis.pinpointPicker"));
    }

    #[test]
    fn the_script_dims_the_page_with_the_dim_alpha() {
        let alpha = f32::from(DIM_ALPHA) / 255.0;
        let dim = format!("const DIM = \"rgba(0, 0, 0, {alpha:.3})\";");
        assert!(SCRIPT.contains(&dim), "{dim}");
    }

    #[test]
    fn the_script_sets_no_inline_style_markup() {
        // A strict policy refuses a `style` attribute and a `<style>` element,
        // but not the `style` object of an element.
        for refused in [
            "setAttribute(\"style\"",
            "innerHTML",
            "createElement(\"style\")",
            "eval(",
            "new Function",
        ] {
            assert!(!SCRIPT.contains(refused), "{refused}");
        }
    }
}
