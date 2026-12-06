use crate::{screens, theme};
use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Pos2, Rect, RichText, ScrollArea, Sense, Shape,
    Stroke, StrokeKind, TextEdit, Vec2, pos2, vec2,
};
use netmapper::{
    export::port_name,
    model::{Confidence, Graph, Link},
    storage::Snapshot,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const NODE_LIMIT: usize = 180;
const LINK_LIMIT: usize = 1500;
const NODE_SIZE: Vec2 = vec2(172.0, 52.0);

pub struct TopologyView {
    query: String,
    indirect: bool,
    link_view: bool,
    drawing: Option<Drawing>,
    selected_node: Option<usize>,
    selected_link: Option<usize>,
    pan: Vec2,
    zoom: f32,
}

impl Default for TopologyView {
    fn default() -> Self {
        Self {
            query: String::new(),
            indirect: true,
            link_view: false,
            drawing: None,
            selected_node: None,
            selected_link: None,
            pan: Vec2::ZERO,
            zoom: 1.0,
        }
    }
}

impl TopologyView {
    pub fn reset(&mut self) {
        self.drawing = None;
        self.selected_node = None;
        self.selected_link = None;
        self.pan = Vec2::ZERO;
        self.zoom = 1.0;
    }

    pub fn show(&mut self, ui: &mut egui::Ui, snapshot: &Snapshot) -> Option<String> {
        let graph = &snapshot.graph;
        if graph.devices.is_empty() {
            theme::empty(
                ui,
                "В снимке нет узлов",
                "После успешного опроса здесь появятся устройства и обнаруженные связи.",
            );
            return None;
        }
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.link_view, false, "Карта");
            ui.selectable_value(&mut self.link_view, true, "Связи");
            changed |= ui
                .add(
                    TextEdit::singleline(&mut self.query)
                        .desired_width(200.0)
                        .hint_text("Поиск узла или IP"),
                )
                .changed();
            changed |= ui.checkbox(&mut self.indirect, "Косвенные связи").changed();
        });
        if changed {
            self.reset();
        }
        if self.link_view {
            self.links(ui, graph, &device_index(graph));
            return None;
        }
        let mut open = None;
        ui.horizontal_wrapped(|ui| {
            if ui
                .button("Вписать")
                .on_hover_text("Показать все узлы на карте")
                .clicked()
            {
                self.pan = Vec2::ZERO;
                self.zoom = 1.0;
            }
            if ui.button("−").on_hover_text("Уменьшить").clicked() {
                self.zoom = (self.zoom / 1.2).max(0.35);
            }
            if ui.button("+").on_hover_text("Увеличить").clicked() {
                self.zoom = (self.zoom * 1.2).min(12.0);
            }
            if let Some(node) = self.selected_node {
                ui.strong(&graph.devices[node].label);
                if ui.button("Открыть устройство").clicked() {
                    open = Some(graph.devices[node].id.clone());
                }
            }
        });
        ui.horizontal_wrapped(|ui| {
            for confidence in [
                Confidence::Confirmed,
                Confidence::High,
                Confidence::Inferred,
                Confidence::Weak,
                Confidence::Manual,
            ] {
                ui.label(
                    RichText::new(format!("• {}", confidence_label(confidence)))
                        .size(12.0)
                        .color(confidence_color(confidence)),
                );
            }
        });
        let drawing = self.drawing.get_or_insert_with(|| {
            Drawing::build(graph, &device_index(graph), &self.query, self.indirect)
        });
        if drawing.points.is_empty() {
            theme::empty(ui, "Узлы не найдены", "Измените запрос поиска.");
            return open;
        }
        if drawing.total_nodes > drawing.points.len() || drawing.total_links > drawing.links.len() {
            ui.label(RichText::new(format!(
                "На карте {} из {} узлов и {} из {} связей для текущего фильтра. Полный список доступен во вкладке «Связи».",
                drawing.points.len(), drawing.total_nodes, drawing.links.len(), drawing.total_links,
            )).color(theme::MUTED));
        }
        let size = ui.available_size().max(vec2(300.0, 270.0));
        let (response, painter) = ui.allocate_painter(size, Sense::click_and_drag());
        let area = response.rect;
        if response.dragged() {
            self.pan += response.drag_delta();
        }
        if let Some(pointer) = response.hover_pos() {
            let scroll = ui.input(|input| input.smooth_scroll_delta.y);
            if scroll != 0.0 {
                let before = self.zoom;
                self.zoom = (self.zoom * (scroll * 0.004).exp()).clamp(0.35, 12.0);
                self.pan += (pointer - area.center() - self.pan) * (1.0 - self.zoom / before);
            }
        }
        let bounds = drawing.bounds;
        let fit = ((area.width() - 42.0) / bounds.width())
            .min((area.height() - 42.0) / bounds.height())
            .min(1.0);
        let scale = fit * self.zoom;
        let transform = |point: Pos2| area.center() + self.pan + (point - bounds.center()) * scale;
        let painter = painter.with_clip_rect(area);
        painter.rect_filled(area, CornerRadius::same(10), theme::WHITE);
        painter.rect_stroke(
            area.shrink(0.5),
            10,
            Stroke::new(1.0_f32, theme::LINE),
            StrokeKind::Inside,
        );
        for &(edge, a_idx, b_idx, slot, count) in &drawing.links {
            let link = &graph.links[edge];
            let p_a = transform(drawing.points[&a_idx]);
            let p_b = transform(drawing.points[&b_idx]);
            let offset = parallel_offset(slot, count, p_a, p_b, a_idx < b_idx);
            let a = p_a + offset;
            let b = p_b + offset;
            if !Rect::from_two_pos(a, b).expand(2.0).intersects(area) {
                continue;
            }
            let color = if link.conflict {
                theme::RED
            } else {
                confidence_color(link.confidence)
            };
            let width: f32 = if link.confidence == Confidence::Confirmed {
                2.3
            } else {
                1.5
            };
            if matches!(
                link.confidence,
                Confidence::Weak | Confidence::Inferred | Confidence::Manual
            ) {
                let dash = if link.confidence == Confidence::Weak {
                    2.0
                } else {
                    7.0
                };
                painter.extend(Shape::dashed_line(
                    &[a, b],
                    Stroke::new(width, color),
                    dash,
                    4.0,
                ));
            } else {
                painter.line_segment([a, b], Stroke::new(width, color));
            }
        }
        let mut hover = None;
        for (&index, &point) in &drawing.points {
            let device = &graph.devices[index];
            let center = transform(point);
            let node_size = (NODE_SIZE * scale).max(vec2(10.0, 8.0));
            let rect = Rect::from_center_size(center, node_size);
            if !area.intersects(rect) {
                continue;
            }
            if response
                .hover_pos()
                .is_some_and(|pointer| rect.contains(pointer))
            {
                hover = Some(index);
            }
            let selected = self.selected_node == Some(index);
            let stroke = if selected { theme::ACCENT } else { theme::LINE };
            let fill = if selected {
                theme::TINT
            } else if device.unknown {
                theme::PAPER
            } else {
                theme::WHITE
            };
            painter.rect(
                rect,
                6,
                fill,
                Stroke::new(if selected { 2.0_f32 } else { 1.0 }, stroke),
                StrokeKind::Inside,
            );
            if scale >= 0.30 {
                let name = short(&device.label, 23);
                let address = device
                    .addresses
                    .first()
                    .map(ToString::to_string)
                    .filter(|ip| ip != &device.label);
                let shift = if address.is_some() { scale * 8.0 } else { 0.0 };
                painter.text(
                    center - vec2(0.0, shift),
                    Align2::CENTER_CENTER,
                    name,
                    FontId::proportional((scale * 13.0).clamp(7.0, 23.0)),
                    theme::INK,
                );
                if let Some(address) = address.filter(|_| scale >= 0.5) {
                    painter.text(
                        center + vec2(0.0, scale * 10.0),
                        Align2::CENTER_CENTER,
                        short(&address, 25),
                        FontId::monospace((scale * 10.0).clamp(7.0, 16.0)),
                        theme::MUTED,
                    );
                }
            }
        }
        if response.clicked() {
            self.selected_node = hover;
        }
        if let Some(index) = hover {
            let device = &graph.devices[index];
            response.on_hover_text(format!("{}\n{}", device.label, device.id));
        }
        open
    }

    fn links(&mut self, ui: &mut egui::Ui, graph: &Graph, names: &BTreeMap<&str, usize>) {
        let query = self.query.trim().to_lowercase();
        let name = |id: &str| {
            names
                .get(id)
                .map(|&index| graph.devices[index].label.as_str())
                .unwrap_or("—")
        };
        let connections: Vec<_> = graph
            .links
            .iter()
            .enumerate()
            .filter(|(_, link)| include(link, self.indirect))
            .filter(|(_, link)| {
                [&link.a, &link.b].iter().any(|end| {
                    names
                        .get(end.device.as_str())
                        .is_some_and(|&index| screens::matches(&graph.devices[index], &query))
                })
            })
            .collect();
        ui.label(RichText::new(format!("Связей: {}", connections.len())).color(theme::MUTED));
        if let Some(index) = self.selected_link {
            let link = &graph.links[index];
            theme::card().show(ui, |ui| {
                ui.set_min_width((ui.available_width() - 2.0).max(0.0));
                ui.strong(format!(
                    "{} — {}",
                    name(&link.a.device),
                    name(&link.b.device)
                ));
                ui.label(format!(
                    "{} · {} — {}",
                    confidence_label(link.confidence),
                    port_name(&link.a),
                    port_name(&link.b)
                ));
                if !link.vlans.is_empty() {
                    ui.label(format!("VLAN {}", netmapper::export::joined(&link.vlans)));
                }
                if link.conflict {
                    ui.label(RichText::new("Источники противоречат друг другу").color(theme::RED));
                }
                for source in link.sources.iter().take(10) {
                    ui.label(format!(
                        "{} · {} · {}",
                        source.protocol,
                        name(&source.device),
                        source.detail
                    ));
                }
            });
        }
        if !graph.networks.is_empty() {
            ui.collapsing(
                format!("Подсети и VLAN · {}", graph.networks.len()),
                |ui| {
                    ScrollArea::vertical()
                        .id_salt("network_rows")
                        .max_height(155.0)
                        .show_rows(ui, 24.0, graph.networks.len(), |ui, range| {
                            for network in &graph.networks[range] {
                                let name = network.cidr.clone().unwrap_or_else(|| {
                                    format!("VLAN {}", network.vlan.unwrap_or_default())
                                });
                                ui.label(format!("{name} · узлов: {}", network.members.len()));
                            }
                        });
                },
            );
        }
        if connections.is_empty() {
            theme::empty(
                ui,
                "Связи не найдены",
                "Измените фильтр или выберите снимок с наблюдениями LLDP, FDB или ARP.",
            );
        }
        ScrollArea::vertical()
            .id_salt("topology_links")
            .auto_shrink([false, false])
            .show_rows(ui, 35.0, connections.len(), |ui, range| {
                for &(index, link) in &connections[range] {
                    let text = format!(
                        "{} — {}  ·  {}",
                        name(&link.a.device),
                        name(&link.b.device),
                        confidence_label(link.confidence)
                    );
                    let color = if link.conflict {
                        theme::RED
                    } else {
                        confidence_color(link.confidence)
                    };
                    let button = egui::Button::new(RichText::new(&text).color(color))
                        .truncate()
                        .selected(self.selected_link == Some(index));
                    if ui
                        .add_sized([ui.available_width(), 31.0], button)
                        .on_hover_text(text)
                        .clicked()
                    {
                        self.selected_link = Some(index);
                    }
                }
            });
    }
}

fn short(text: &str, len: usize) -> String {
    let mut chars = text.chars();
    let mut result: String = chars.by_ref().take(len).collect();
    if chars.next().is_some() {
        result.push('…');
    }
    result
}

fn include(link: &Link, indirect: bool) -> bool {
    indirect || !matches!(link.confidence, Confidence::Inferred | Confidence::Weak)
}

fn device_index(graph: &Graph) -> BTreeMap<&str, usize> {
    graph
        .devices
        .iter()
        .enumerate()
        .map(|(index, device)| (device.id.as_str(), index))
        .collect()
}

fn confidence_color(confidence: Confidence) -> Color32 {
    match confidence {
        Confidence::Confirmed => theme::ACCENT,
        Confidence::High => theme::BLUE,
        Confidence::Inferred => theme::AMBER,
        Confidence::Weak => theme::MUTED,
        Confidence::Manual => theme::PURPLE,
    }
}

fn confidence_label(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::Confirmed => "Подтверждена",
        Confidence::High => "Односторонний LLDP",
        Confidence::Inferred => "Предполагаемая",
        Confidence::Weak => "Косвенная",
        Confidence::Manual => "Ручная",
    }
}

fn parallel_offset(slot: usize, count: usize, a: Pos2, b: Pos2, forward: bool) -> Vec2 {
    if count <= 1 {
        return Vec2::ZERO;
    }
    let dir = if forward { b - a } else { a - b };
    let len = dir.length();
    if len <= f32::EPSILON {
        return Vec2::ZERO;
    }
    let normal = vec2(-dir.y / len, dir.x / len);
    let centered = slot as f32 - (count - 1) as f32 * 0.5;
    normal * (centered * 8.0)
}

struct Drawing {
    points: BTreeMap<usize, Pos2>,
    links: Vec<(usize, usize, usize, usize, usize)>,
    bounds: Rect,
    total_nodes: usize,
    total_links: usize,
}

impl Drawing {
    fn build(graph: &Graph, names: &BTreeMap<&str, usize>, query: &str, indirect: bool) -> Self {
        let query = query.trim().to_lowercase();
        let matching: BTreeSet<_> = graph
            .devices
            .iter()
            .enumerate()
            .filter(|(_, device)| screens::matches(device, &query))
            .map(|(index, _)| index)
            .collect();
        let edges: Vec<_> = graph
            .links
            .iter()
            .enumerate()
            .filter(|(_, link)| include(link, indirect))
            .filter_map(|(index, link)| {
                let (&a, &b) = (
                    names.get(link.a.device.as_str())?,
                    names.get(link.b.device.as_str())?,
                );
                (matching.contains(&a) || matching.contains(&b)).then_some((index, a, b))
            })
            .collect();
        let mut degrees = vec![0; graph.devices.len()];
        for &(_, a, b) in &edges {
            degrees[a] += 1;
            degrees[b] += 1;
        }
        let mut nodes: Vec<_> = (0..graph.devices.len())
            .filter(|index| matching.contains(index) || degrees[*index] > 0)
            .collect();
        nodes.sort_by_key(|&index| {
            (
                !matching.contains(&index),
                std::cmp::Reverse(degrees[index]),
                index,
            )
        });
        let total_nodes = nodes.len();
        nodes.truncate(NODE_LIMIT);
        let selected: BTreeSet<_> = nodes.iter().copied().collect();
        let total_links = edges.len();
        let visible_links: Vec<_> = edges
            .into_iter()
            .filter(|(_, a, b)| selected.contains(a) && selected.contains(b))
            .take(LINK_LIMIT)
            .collect();
        let mut pair_totals = BTreeMap::<(usize, usize), usize>::new();
        for &(_, a, b) in &visible_links {
            *pair_totals.entry((a.min(b), a.max(b))).or_default() += 1;
        }
        let mut pair_slots = BTreeMap::<(usize, usize), usize>::new();
        let links: Vec<_> = visible_links
            .into_iter()
            .map(|(edge, a, b)| {
                let pair = (a.min(b), a.max(b));
                let slot = pair_slots.entry(pair).or_default();
                let current = *slot;
                *slot += 1;
                (edge, a, b, current, pair_totals[&pair])
            })
            .collect();
        let mut adjacent = BTreeMap::<usize, BTreeSet<usize>>::new();
        for &(_, a, b, _, _) in &links {
            adjacent.entry(a).or_default().insert(b);
            adjacent.entry(b).or_default().insert(a);
        }
        let mut points = BTreeMap::new();
        let mut seen = BTreeSet::new();
        let mut height = 0.0;
        for &root in &nodes {
            if !adjacent.contains_key(&root) || !seen.insert(root) {
                continue;
            }
            let mut queue = VecDeque::from([(root, 0usize)]);
            let mut layers = Vec::<Vec<usize>>::new();
            while let Some((node, slot)) = queue.pop_front() {
                if slot == layers.len() {
                    layers.push(vec![]);
                }
                layers[slot].push(node);
                for &peer in &adjacent[&node] {
                    if seen.insert(peer) {
                        queue.push_back((peer, slot + 1));
                    }
                }
            }
            let rows = layers.iter().map(Vec::len).max().unwrap_or(1);
            for (column, layer) in layers.into_iter().enumerate() {
                let top = height + (rows - layer.len()) as f32 * 36.0;
                for (row, node) in layer.into_iter().enumerate() {
                    points.insert(node, pos2(column as f32 * 221.0, top + row as f32 * 72.0));
                }
            }
            height += rows as f32 * 72.0 + 34.0;
        }
        for (index, node) in nodes
            .into_iter()
            .filter(|node| !seen.contains(node))
            .enumerate()
        {
            points.insert(
                node,
                pos2(
                    (index % 5) as f32 * 200.0,
                    height + (index / 5) as f32 * 68.0,
                ),
            );
        }
        let bounds = points
            .values()
            .map(|&point| Rect::from_center_size(point, NODE_SIZE))
            .reduce(Rect::union)
            .unwrap_or(Rect::from_min_size(Pos2::ZERO, NODE_SIZE));
        Self {
            points,
            links,
            bounds,
            total_nodes,
            total_links,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_links_receive_distinct_symmetric_offsets() {
        let a = pos2(0.0, 0.0);
        let b = pos2(100.0, 0.0);
        assert_eq!(parallel_offset(0, 1, a, b, true), Vec2::ZERO);
        let first = parallel_offset(0, 2, a, b, true);
        let second = parallel_offset(1, 2, a, b, true);
        assert_ne!(first, second);
        assert!((first + second).length() < 1e-4);
        assert_eq!(first.x, 0.0);
        assert!(first.y.abs() > 0.0);
    }
}
