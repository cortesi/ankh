//! The overlay of point mode, drawn with plain `egui` over the window of the
//! host.
//!
//! [`show_point`] draws nothing unless the sheet is in point mode. In point
//! mode it dims the window, outlines the target under the pointer, labels it,
//! and turns a click into a pick of the target and a drag into a pick of a
//! region. Escape and the cancel button leave point mode. The overlay covers
//! the window, so the widgets below it get no click and no scroll.
//!
//! A target of a page with a picker of its own ([`TargetSource::Picker`]) is a
//! hole in the overlay: the overlay neither dims it nor takes its input, so
//! the page gets the pointer and the keyboard there, and its picker dims the
//! page with the same black. The overlay is a strip of its own around each
//! hole, because egui gives the pointer to the top area under it, and an area
//! has no hole.

use egui::{
    Align2, Area, Color32, Context, CornerRadius, FontId, Id, Key, Order, Pos2, Rect, Sense,
    Stroke, StrokeKind, Ui, Vec2, pos2, vec2,
};

use crate::{
    error::Error,
    host::ReportHost,
    ids,
    machine::{Effect, Event, Sheet, State},
    point::{Pick, Target, TargetSource, target_at},
    view::{SheetWidget, drag_region},
};

/// The shortest drag that selects a region, in points. A shorter drag is a
/// click.
const MIN_REGION: f32 = 6.0;

/// The words of the banner of point mode.
const BANNER: &str = "Point at the bug: click an item, or drag over a region. Escape cancels.";

/// The result of one frame of point mode.
#[derive(Debug, Default)]
pub struct PointOutput {
    /// The effects for the host to run, in order.
    pub effects: Vec<Effect>,
    /// The events that the sheet refused.
    pub refusals: Vec<Error>,
    /// The embedded target under the pointer, if any. The host can forward the
    /// position to the page, so that the page outlines its own item.
    pub hover: Option<Hover>,
    /// The interactive widgets of the overlay.
    pub widgets: Vec<SheetWidget>,
}

/// An embedded target under the pointer.
#[derive(Debug, Clone, PartialEq)]
pub struct Hover {
    /// The target.
    pub target: Target,
    /// The position of the pointer in the window, in points.
    pub pos: Pos2,
}

/// Draws the overlay of point mode over the window, and applies the pick or
/// the cancel of the person.
///
/// The overlay reads the targets from `host` on each frame, and a click uses
/// the targets of its own frame, so a scroll, a resize, or a change of the
/// window while point mode runs moves no stale outline into a pick.
pub fn show_point(ctx: &Context, sheet: &mut Sheet, host: &dyn ReportHost) -> PointOutput {
    let mut output = PointOutput::default();
    if !matches!(sheet.state(), State::Pointing) {
        return output;
    }
    let targets = host.targets();
    let mut events = Vec::new();
    if ctx.input_mut(|input| input.consume_key(egui::Modifiers::NONE, Key::Escape)) {
        events.push(Event::CancelPoint);
    }
    let screen = ctx.content_rect();
    let strips = cover(screen, &holes(screen, &targets));
    let gesture = take_input(ctx, &strips);
    Area::new(Id::unique(ids::POINT_OVERLAY).with("paint"))
        .order(Order::Foreground)
        .interactable(false)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            surface(
                ui,
                screen,
                &strips,
                &targets,
                &gesture,
                &mut events,
                &mut output.hover,
            );
        });
    // The banner has an area of its own above the overlay, so the overlay
    // takes no press of its cancel button.
    let banner_area = Area::new(Id::unique(ids::POINT_BANNER))
        .order(Order::Foreground)
        .anchor(Align2::CENTER_TOP, vec2(0.0, 32.0))
        .constrain(true)
        .show(ctx, |ui| banner(ui, screen, &mut output.widgets));
    ctx.move_to_top(banner_area.response.layer_id);
    if banner_area.inner {
        events.push(Event::CancelPoint);
    }
    for event in events {
        match sheet.apply(event) {
            Ok(Some(effect)) => output.effects.push(effect),
            Ok(None) => {}
            Err(error) => output.refusals.push(error),
        }
    }
    output
}

/// What the person did on the overlay in one frame.
#[derive(Debug, Default)]
struct Gesture {
    /// The position of the pointer over the overlay, while it is there.
    pointer: Option<Pos2>,
    /// Whether the person clicked the overlay.
    clicked: bool,
    /// The region of a drag over the overlay, and whether the drag stopped.
    drag: Option<(Rect, bool)>,
}

/// Returns the bounds of each target with a picker of its own in `screen`:
/// the holes of the overlay.
fn holes(screen: Rect, targets: &[Target]) -> Vec<Rect> {
    targets
        .iter()
        .filter(|target| target.source == TargetSource::Picker)
        .map(|target| target.rect.intersect(screen))
        .filter(Rect::is_positive)
        .collect()
}

/// Returns the strips of `screen` outside `holes`: the parts of the window
/// that the overlay covers.
fn cover(screen: Rect, holes: &[Rect]) -> Vec<Rect> {
    let mut strips = vec![screen];
    for hole in holes {
        strips = strips
            .into_iter()
            .flat_map(|strip| subtract(strip, *hole))
            .collect();
    }
    strips
}

/// Returns the parts of `rect` outside `hole`: at most a strip above it, one
/// below it, and one at each side of it.
fn subtract(rect: Rect, hole: Rect) -> Vec<Rect> {
    let hole = rect.intersect(hole);
    if !hole.is_positive() {
        return vec![rect];
    }
    [
        Rect::from_min_max(rect.min, pos2(rect.max.x, hole.min.y)),
        Rect::from_min_max(pos2(rect.min.x, hole.max.y), rect.max),
        Rect::from_min_max(pos2(rect.min.x, hole.min.y), pos2(hole.min.x, hole.max.y)),
        Rect::from_min_max(pos2(hole.max.x, hole.min.y), pos2(rect.max.x, hole.max.y)),
    ]
    .into_iter()
    .filter(Rect::is_positive)
    .collect()
}

/// Takes the input of the overlay over `strips`. Each strip is an area of
/// its own, so the window below a hole between the strips gets the input
/// there: egui gives the pointer to the top area under it.
fn take_input(ctx: &Context, strips: &[Rect]) -> Gesture {
    let mut gesture = Gesture::default();
    for (index, strip) in strips.iter().enumerate() {
        Area::new(Id::unique(ids::POINT_OVERLAY).with(index))
            .order(Order::Foreground)
            .fixed_pos(strip.min)
            .show(ctx, |ui| {
                let response = ui.allocate_rect(*strip, Sense::click_and_drag());
                if let Some(drag) = drag_region(ui, &response) {
                    gesture.drag = Some(drag);
                }
                if let Some(pos) = response.interact_pointer_pos().or(response.hover_pos()) {
                    gesture.pointer = Some(pos);
                }
                gesture.clicked |= response.clicked();
            });
    }
    gesture
}

/// Paints the overlay over `screen`: the dim of each strip, the outline of
/// the target under the pointer, and the region of a drag. Pushes the pick of
/// a click or of a finished drag, and records the hover of an embedded
/// target.
fn surface(
    ui: &Ui,
    screen: Rect,
    strips: &[Rect],
    targets: &[Target],
    gesture: &Gesture,
    events: &mut Vec<Event>,
    hover: &mut Option<Hover>,
) {
    let painter = ui.painter_at(screen);
    let dim = Color32::from_black_alpha(pinpoint_picker::DIM_ALPHA);
    for strip in strips {
        painter.rect_filled(*strip, CornerRadius::ZERO, dim);
    }
    let accent = ui.visuals().selection.stroke.color;
    match (gesture.drag, gesture.pointer) {
        (Some((region, stopped)), pointer) => {
            painter.rect_filled(region, CornerRadius::ZERO, accent.gamma_multiply(0.15));
            painter.rect_stroke(region, 0.0, Stroke::new(2.0, accent), StrokeKind::Outside);
            if stopped {
                events.push(region_or_click(
                    targets,
                    region,
                    pointer.unwrap_or(region.max),
                ));
            }
        }
        (None, Some(pos)) => {
            let Some(target) = target_at(targets, pos) else {
                return;
            };
            match target.source {
                TargetSource::Widget => outline(ui, target, accent, screen),
                TargetSource::Embedded => {
                    *hover = Some(Hover {
                        target: target.clone(),
                        pos,
                    });
                }
                // The page outlines its own items.
                TargetSource::Picker => return,
            }
            if gesture.clicked {
                events.push(Event::Pick(Pick::Target {
                    target: target.clone(),
                    pos,
                }));
            }
        }
        (None, None) => {}
    }
}

/// Returns the pick of a finished drag: a region when the drag is long enough,
/// otherwise a click on the target under its end. The picker of a page picks
/// in the page, so a short drag that ends over it picks a small region.
fn region_or_click(targets: &[Target], region: Rect, pos: Pos2) -> Event {
    if region.width() >= MIN_REGION && region.height() >= MIN_REGION {
        return Event::Pick(Pick::Region(region));
    }
    match target_at(targets, pos).filter(|target| target.source != TargetSource::Picker) {
        Some(target) => Event::Pick(Pick::Target {
            target: target.clone(),
            pos,
        }),
        None => Event::Pick(Pick::Region(Rect::from_center_size(
            pos,
            Vec2::splat(MIN_REGION),
        ))),
    }
}

/// Outlines a target, and labels it with its role and its label.
fn outline(ui: &Ui, target: &Target, accent: Color32, screen: Rect) {
    let painter = ui.painter_at(screen);
    painter.rect_filled(
        target.rect,
        CornerRadius::same(2),
        accent.gamma_multiply(0.12),
    );
    painter.rect_stroke(
        target.rect,
        CornerRadius::same(2),
        Stroke::new(2.0, accent),
        StrokeKind::Outside,
    );
    let text = match &target.label {
        Some(label) if !label.is_empty() => format!("{} \u{b7} {label}", target.role),
        _ => target.role.clone(),
    };
    let font = FontId::proportional(12.0);
    let galley = painter.layout_no_wrap(text, font, Color32::WHITE);
    let padding = vec2(6.0, 3.0);
    let size = galley.size() + padding * 2.0;
    let above = target.rect.min.y - size.y - 4.0;
    let top = if above >= screen.min.y {
        above
    } else {
        target.rect.max.y + 4.0
    };
    let left = target
        .rect
        .min
        .x
        .clamp(screen.min.x, (screen.max.x - size.x).max(screen.min.x));
    let chip = Rect::from_min_size(egui::pos2(left, top), size);
    painter.rect_filled(chip, CornerRadius::same(3), accent);
    painter.galley(chip.min + padding, galley, Color32::WHITE);
}

/// Draws the banner of point mode at the top of the window, with its cancel
/// button. Returns whether the person pressed cancel.
fn banner(ui: &mut Ui, screen: Rect, widgets: &mut Vec<SheetWidget>) -> bool {
    ui.set_max_width((screen.width() - 64.0).max(160.0));
    let frame = egui::Frame::new()
        .fill(Color32::from_black_alpha(220))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(12, 6));
    frame
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(BANNER)
                        .font(FontId::proportional(14.0))
                        .color(Color32::WHITE),
                );
                let response = ui
                    .push_id(ids::POINT_CANCEL, |ui| ui.button("Cancel"))
                    .inner;
                let clicked = response.clicked();
                widgets.push(SheetWidget {
                    salt: ids::POINT_CANCEL.to_owned(),
                    label: "Cancel".to_owned(),
                    response,
                });
                clicked
            })
            .inner
        })
        .inner
}

#[cfg(test)]
mod tests {
    use egui_kittest::{Harness, kittest::Queryable as _};

    use super::*;
    use crate::{
        machine::Content,
        test_host::{TestHost, target},
    };

    /// The state of the test harness: the sheet, and the outputs of the
    /// frames.
    struct Run {
        /// The sheet.
        sheet: Sheet,
        /// The effects of the frames.
        effects: Vec<Effect>,
        /// The refusals of the frames.
        refusals: Vec<Error>,
        /// The last hover of an embedded target.
        hover: Option<Hover>,
    }

    /// Returns a harness that draws the overlay of a sheet in point mode.
    fn harness(host: &TestHost) -> Harness<'_, Run> {
        let mut sheet = host.open();
        sheet.apply(Event::Point).unwrap();
        let run = Run {
            sheet,
            effects: Vec::new(),
            refusals: Vec::new(),
            hover: None,
        };
        Harness::builder()
            .with_size(vec2(400.0, 300.0))
            .build_ui_state(
                move |ui, run: &mut Run| {
                    let output = show_point(ui.ctx(), &mut run.sheet, host);
                    run.effects.extend(output.effects);
                    run.refusals.extend(output.refusals);
                    run.hover = output.hover;
                },
                run,
            )
    }

    /// Clicks at `pos`: a press in one frame, and a release in the next.
    fn click(harness: &mut Harness<'_, Run>, pos: Pos2) {
        harness.hover_at(pos);
        harness.run();
        harness.drag_at(pos);
        harness.run();
        harness.event(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: egui::Modifiers::NONE,
        });
        harness.run();
    }

    /// Returns the pick of the one capture effect of a run.
    fn picked(run: &Run) -> Pick {
        assert!(run.refusals.is_empty(), "{:?}", run.refusals);
        match run.effects.as_slice() {
            [Effect::Capture { pick: Some(pick) }] => pick.clone(),
            other => panic!("expected one capture of a pick, got {other:?}"),
        }
    }

    #[test]
    fn a_click_picks_the_smallest_target() {
        let host = TestHost::new();
        let mut harness = harness(&host);
        click(&mut harness, egui::pos2(50.0, 20.0));
        let run = harness.state();
        let Pick::Target { target, pos } = picked(run) else {
            panic!("expected a target");
        };
        assert_eq!(target.id, "row");
        assert_eq!(pos, egui::pos2(50.0, 20.0));
        assert!(matches!(
            run.sheet.state(),
            State::Capturing { pick: Some(_) }
        ));
    }

    #[test]
    fn a_drag_picks_a_region() {
        let host = TestHost::new();
        let mut harness = harness(&host);
        harness.hover_at(egui::pos2(100.0, 100.0));
        harness.run();
        harness.drag_at(egui::pos2(100.0, 100.0));
        harness.run();
        harness.hover_at(egui::pos2(160.0, 140.0));
        harness.run();
        harness.drop_at(egui::pos2(160.0, 140.0));
        harness.run();
        let Pick::Region(region) = picked(harness.state()) else {
            panic!("expected a region");
        };
        assert_eq!(
            region,
            Rect::from_min_max(egui::pos2(100.0, 100.0), egui::pos2(160.0, 140.0))
        );
    }

    #[test]
    fn escape_and_cancel_leave_point_mode() {
        let host = TestHost::new();
        let mut harness = harness(&host);
        harness.key_press(Key::Escape);
        harness.run();
        assert!(matches!(harness.state().sheet.state(), State::Editing));
        assert!(matches!(harness.state().sheet.content(), Content::Draft(_)));

        let mut harness = self::harness(&host);
        harness.get_by_label("Cancel").click();
        harness.run();
        assert!(matches!(harness.state().sheet.state(), State::Editing));
        assert!(harness.state().effects.is_empty());
    }

    /// Returns a host whose page target at the bottom of the window runs a
    /// picker of its own.
    fn picker_host() -> TestHost {
        let mut host = TestHost::new();
        let mut page = target("page", (0.0, 100.0), (400.0, 300.0));
        page.source = TargetSource::Picker;
        host.targets.push(page);
        host
    }

    /// Returns the order of the top layer that takes the pointer at `pos`.
    fn order_at(harness: &Harness<'_, Run>, pos: Pos2) -> Option<Order> {
        harness.ctx.layer_id_at(pos).map(|layer| layer.order)
    }

    #[test]
    fn a_page_with_a_picker_is_a_hole_in_the_overlay() {
        let host = picker_host();
        let mut harness = harness(&host);
        harness.hover_at(egui::pos2(120.0, 200.0));
        harness.run();
        // The window below the hole takes the pointer, and the overlay
        // around it takes it elsewhere.
        assert_ne!(
            order_at(&harness, egui::pos2(120.0, 200.0)),
            Some(Order::Foreground)
        );
        assert_eq!(
            order_at(&harness, egui::pos2(120.0, 50.0)),
            Some(Order::Foreground)
        );
        assert_eq!(harness.state().hover, None);
        // A click in the hole belongs to the page, so the overlay picks
        // nothing.
        click(&mut harness, egui::pos2(120.0, 200.0));
        assert!(harness.state().effects.is_empty());
        assert!(matches!(harness.state().sheet.state(), State::Pointing));
        // A click on a widget around the hole picks it.
        click(&mut harness, egui::pos2(50.0, 20.0));
        let Pick::Target { target, .. } = picked(harness.state()) else {
            panic!("expected a target");
        };
        assert_eq!(target.id, "row");
    }

    #[test]
    fn a_drag_from_the_overlay_into_the_hole_picks_a_region() {
        let host = picker_host();
        let mut harness = harness(&host);
        harness.hover_at(egui::pos2(10.0, 40.0));
        harness.run();
        harness.drag_at(egui::pos2(10.0, 40.0));
        harness.run();
        harness.hover_at(egui::pos2(160.0, 140.0));
        harness.run();
        harness.drop_at(egui::pos2(160.0, 140.0));
        harness.run();
        let Pick::Region(region) = picked(harness.state()) else {
            panic!("expected a region");
        };
        assert_eq!(
            region,
            Rect::from_min_max(egui::pos2(10.0, 40.0), egui::pos2(160.0, 140.0))
        );
    }

    #[test]
    fn the_strips_cover_the_screen_outside_the_holes() {
        let screen = Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(400.0, 300.0));
        let hole = Rect::from_min_max(egui::pos2(100.0, 100.0), egui::pos2(300.0, 200.0));
        let strips = cover(screen, &[hole]);
        assert_eq!(strips.len(), 4);
        let area: f32 = strips.iter().map(|strip| strip.area()).sum();
        assert!((area - (screen.area() - hole.area())).abs() < f32::EPSILON);
        for strip in &strips {
            assert!(!strip.intersects(hole.shrink(0.5)), "{strip:?}");
        }
        // A hole at the bottom edge leaves a strip above it alone, and a
        // hole outside the screen leaves the screen.
        let bottom = Rect::from_min_max(egui::pos2(0.0, 100.0), egui::pos2(400.0, 300.0));
        assert_eq!(
            cover(screen, &[bottom]),
            [Rect::from_min_max(
                egui::pos2(0.0, 0.0),
                egui::pos2(400.0, 100.0)
            )]
        );
        let outside = Rect::from_min_max(egui::pos2(500.0, 0.0), egui::pos2(600.0, 100.0));
        assert_eq!(cover(screen, &[outside]), [screen]);
    }

    #[test]
    fn an_embedded_target_reports_the_hover_and_its_click() {
        let mut host = TestHost::new();
        let mut page = target("page", (0.0, 100.0), (400.0, 300.0));
        page.source = TargetSource::Embedded;
        host.targets = vec![page];
        let mut harness = harness(&host);
        harness.hover_at(egui::pos2(120.0, 200.0));
        harness.run();
        let hover = harness.state().hover.clone().expect("a hover");
        assert_eq!(hover.target.id, "page");
        click(&mut harness, egui::pos2(120.0, 200.0));
        let Pick::Target { target, pos } = picked(harness.state()) else {
            panic!("expected a target");
        };
        assert_eq!(
            (target.id.as_str(), pos),
            ("page", egui::pos2(120.0, 200.0))
        );
    }
}
