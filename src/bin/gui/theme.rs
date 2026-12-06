use eframe::egui::{
    self, Color32, CornerRadius, FontFamily, FontId, Frame, Margin, RichText, Stroke, TextStyle,
    Vec2, Visuals,
};

pub const PAPER: Color32 = Color32::from_rgb(240, 244, 241);
pub const WHITE: Color32 = Color32::WHITE;
pub const INK: Color32 = Color32::from_rgb(28, 48, 45);
pub const MUTED: Color32 = Color32::from_rgb(79, 104, 98);
pub const LINE: Color32 = Color32::from_rgb(214, 225, 219);
pub const SIDEBAR: Color32 = Color32::from_rgb(21, 43, 41);
pub const SIDEBAR_TEXT: Color32 = Color32::from_rgb(196, 218, 210);
pub const ACCENT: Color32 = Color32::from_rgb(0, 105, 78);
pub const TINT: Color32 = Color32::from_rgb(223, 242, 232);
pub const BLUE: Color32 = Color32::from_rgb(37, 89, 143);
pub const AMBER: Color32 = Color32::from_rgb(143, 88, 14);
pub const RED: Color32 = Color32::from_rgb(163, 47, 42);
pub const PURPLE: Color32 = Color32::from_rgb(113, 64, 144);

pub fn configure(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.visuals = Visuals::light();
    style.visuals.panel_fill = PAPER;
    style.visuals.window_fill = WHITE;
    style.visuals.override_text_color = Some(INK);
    style.visuals.extreme_bg_color = WHITE;
    style.visuals.selection.bg_fill = TINT;
    style.visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT);
    style.visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, LINE);
    style.visuals.widgets.inactive.weak_bg_fill = WHITE;
    style.visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, LINE);
    style.visuals.widgets.hovered.weak_bg_fill = TINT;
    style.visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    style.visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    style.spacing.item_spacing = Vec2::new(9.0, 8.0);
    style.spacing.button_padding = Vec2::new(12.0, 6.0);
    style
        .text_styles
        .insert(TextStyle::Body, FontId::new(15.0, FontFamily::Proportional));
    style.text_styles.insert(
        TextStyle::Button,
        FontId::new(15.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Heading,
        FontId::new(27.0, FontFamily::Proportional),
    );
    ctx.set_style(style);
}

pub fn card() -> Frame {
    Frame::new()
        .fill(WHITE)
        .stroke(Stroke::new(1.0_f32, LINE))
        .inner_margin(Margin::same(18))
        .corner_radius(CornerRadius::same(10))
}

pub fn primary(label: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(label).strong().color(WHITE))
        .fill(ACCENT)
        .stroke(Stroke::NONE)
        .corner_radius(6)
}

pub fn title(ui: &mut egui::Ui, value: &str) {
    ui.label(RichText::new(value).size(18.0).strong());
}

pub fn empty(ui: &mut egui::Ui, title_text: &str, description: &str) {
    card().show(ui, |ui| {
        ui.set_min_width((ui.available_width() - 2.0).max(0.0));
        title(ui, title_text);
        ui.label(RichText::new(description).color(MUTED));
    });
}
