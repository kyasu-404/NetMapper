use crate::theme;
use eframe::egui::{self, Align, ComboBox, Grid, RichText, ScrollArea, TextEdit, Vec2};
use netmapper::{
    export::{CsvTable, Format},
    model::{Asset, Device, IssueKind, LinkKind, Observation, now},
    report::Delta,
    storage::{Scan, Snapshot},
};
use std::path::PathBuf;

pub fn scan_picker(
    ui: &mut egui::Ui,
    id: &str,
    fallback: &str,
    scans: &[Scan],
    selected: &mut Option<i64>,
) {
    let active = scans.iter().find(|scan| Some(scan.id) == *selected);
    ComboBox::from_id_salt(id)
        .width(164.0)
        .selected_text(
            active
                .map(|scan| format!("Снимок №{}", scan.id))
                .unwrap_or_else(|| fallback.into()),
        )
        .show_ui(ui, |ui| {
            if !scans.iter().any(|scan| scan.finished_at.is_some()) {
                ui.weak("Сохранённых снимков пока нет");
            }
            for scan in scans.iter().filter(|scan| scan.finished_at.is_some()) {
                let age = now().saturating_sub(scan.started_at).max(0);
                let time = match age {
                    0..=59 => "только что".into(),
                    60..=3599 => format!("минут назад: {}", age / 60),
                    3600..=86_399 => format!("часов назад: {}", age / 3600),
                    _ => format!("дней назад: {}", age / 86_400),
                };
                let suffix = if scan.status == "cancelled" {
                    " · остановлен"
                } else {
                    ""
                };
                ui.selectable_value(
                    selected,
                    Some(scan.id),
                    format!(
                        "№{} · целей: {} · {time}{suffix}",
                        scan.id, scan.target_count
                    ),
                );
            }
        });
}

pub fn metrics(ui: &mut egui::Ui, snapshot: &Snapshot) {
    let actual = snapshot.graph.devices.iter().filter(|d| !d.unknown).count();
    let snmp = snapshot.targets.iter().filter(|target| target.snmp).count();
    let physical = snapshot
        .graph
        .links
        .iter()
        .filter(|link| link.kind == LinkKind::Physical)
        .count();
    ui.columns(4, |columns| {
        for (ui, (name, value)) in columns.iter_mut().zip([
            ("Цели в снимке", snapshot.targets.len()),
            ("Устройства", actual),
            ("Ответили по SNMP", snmp),
            ("Физические связи", physical),
        ]) {
            theme::card().show(ui, |ui| {
                ui.set_min_width((ui.available_width() - 2.0).max(0.0));
                ui.label(RichText::new(name).color(theme::MUTED));
                ui.label(RichText::new(value.to_string()).size(29.0).strong());
            });
        }
    });
    ui.add_space(8.0);
}

pub fn diagnostics(ui: &mut egui::Ui, snapshot: &Snapshot) {
    let count = snapshot
        .targets
        .iter()
        .map(|target| target.issues.len())
        .sum::<usize>();
    let warnings = snapshot.graph.warnings.len();
    if count == 0 && warnings == 0 {
        return;
    }
    ui.collapsing(
        format!("Диагностика снимка · {}", count + warnings),
        |ui| {
            for warning in snapshot.graph.warnings.iter().take(30) {
                ui.label(RichText::new(warning).color(theme::AMBER));
            }
            let issues = snapshot
                .targets
                .iter()
                .flat_map(|target| target.issues.iter().map(move |issue| (target.ip, issue)));
            for (ip, issue) in issues.take(100) {
                ui.label(format!(
                    "{ip} · {} · {}",
                    issue.scope,
                    issue_label(issue.kind)
                ));
            }
            if count > 100 || warnings > 30 {
                ui.weak("Полный список наблюдений доступен в экспорте JSON.");
            }
        },
    );
}

fn issue_label(kind: IssueKind) -> &'static str {
    match kind {
        IssueKind::Timeout => "Таймаут",
        IssueKind::ConnectionRefused => "Соединение отклонено",
        IssueKind::NoRoute => "Нет маршрута",
        IssueKind::AuthenticationFailure => "Ошибка аутентификации",
        IssueKind::UnsupportedOid => "OID недоступен",
        IssueKind::AccessDenied => "Доступ отклонён",
        IssueKind::MalformedResponse => "Некорректный ответ",
        IssueKind::PartialTable => "Неполная таблица",
        IssueKind::DeviceUnreachable => "Доступность не подтверждена",
        IssueKind::InternalError => "Внутренняя ошибка",
    }
}

pub fn matches(device: &Device, query: &str) -> bool {
    query.is_empty()
        || device.label.to_lowercase().contains(query)
        || device.id.to_lowercase().contains(query)
        || device
            .addresses
            .iter()
            .any(|ip| ip.to_string().contains(query))
}

pub fn inventory(
    ui: &mut egui::Ui,
    snapshot: &Snapshot,
    search: &mut String,
    selected: &mut Option<String>,
) {
    if snapshot.graph.devices.is_empty() {
        theme::empty(
            ui,
            "В снимке нет устройств",
            "Проверьте результаты опроса на странице сканирования.",
        );
        return;
    }
    ui.columns(2, |columns| {
        let [list, detail] = columns else { return };
        list.add(
            TextEdit::singleline(search)
                .desired_width(f32::INFINITY)
                .hint_text("Поиск по имени, IP или идентификатору"),
        );
        let query = search.trim().to_lowercase();
        let filtered: Vec<_> = snapshot
            .graph
            .devices
            .iter()
            .filter(|d| matches(d, &query))
            .collect();
        list.label(RichText::new(format!("Найдено: {}", filtered.len())).color(theme::MUTED));
        ScrollArea::vertical()
            .id_salt("inventory_list")
            .auto_shrink([false, false])
            .show_rows(list, 42.0, filtered.len(), |ui, range| {
                for device in &filtered[range] {
                    let active = selected.as_deref() == Some(&device.id);
                    let address = device
                        .addresses
                        .first()
                        .map(ToString::to_string)
                        .unwrap_or_default();
                    let caption = if address.is_empty() || address == device.label {
                        device.label.clone()
                    } else {
                        format!("{} · {address}", device.label)
                    };
                    let response = ui.add_sized(
                        [ui.available_width(), 39.0],
                        egui::Button::new(caption).truncate().selected(active),
                    );
                    if response.on_hover_text(&device.id).clicked() {
                        *selected = Some(device.id.clone());
                    }
                }
            });
        let device = selected
            .as_deref()
            .and_then(|id| snapshot.graph.devices.iter().find(|d| d.id == id));
        if let Some(device) = device {
            ScrollArea::vertical()
                .id_salt(("inventory_detail", &device.id))
                .show(detail, |ui| {
                    device_detail(ui, device);
                });
        } else {
            theme::empty(
                detail,
                "Карточка устройства",
                "Выберите устройство в списке.",
            );
        }
    });
}

fn device_detail(ui: &mut egui::Ui, device: &Device) {
    theme::card().show(ui, |ui| {
        ui.set_min_width((ui.available_width() - 2.0).max(0.0));
        theme::title(ui, &device.label);
        ui.label(
            RichText::new(&device.id)
                .monospace()
                .small()
                .color(theme::MUTED),
        );
        data_row(
            ui,
            "Адреса",
            &device
                .addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        );
        data_row(
            ui,
            "Тип",
            device.kind.as_deref().unwrap_or(if device.unknown {
                "Неизвестный сосед"
            } else {
                ""
            }),
        );
        data_row(ui, "Заметка", device.notes.as_deref().unwrap_or_default());
        if let Some(asset) = &device.asset {
            ui.label(
                RichText::new(if asset.snmp {
                    "SNMP-инвентаризация выполнена"
                } else {
                    "Устройство обнаружено без SNMP-данных"
                })
                .color(theme::MUTED),
            );
            data_row(
                ui,
                "Производитель",
                asset.system.vendor.as_deref().unwrap_or_default(),
            );
            data_row(
                ui,
                "Модель",
                asset.system.model.as_deref().unwrap_or_default(),
            );
            data_row(
                ui,
                "Серийный номер",
                asset.system.serial.as_deref().unwrap_or_default(),
            );
            data_row(
                ui,
                "Описание",
                asset.system.description.as_deref().unwrap_or_default(),
            );
        }
    });
    let Some(asset) = &device.asset else { return };
    ui.add_space(5.0);
    interfaces(ui, asset);
    if !asset.vlans.is_empty() {
        ui.collapsing(format!("VLAN · {}", asset.vlans.len()), |ui| {
            for vlan in &asset.vlans {
                let name = vlan.name.as_deref().unwrap_or_default();
                ui.label(format!(
                    "VLAN {}  {name} · портов: {}",
                    vlan.id,
                    vlan.egress_ports.len()
                ));
            }
        });
    }
    let lldp = asset
        .evidence
        .iter()
        .filter(|item| matches!(item.data, Observation::Lldp { .. }))
        .count();
    let fdb = asset
        .evidence
        .iter()
        .filter(|item| matches!(item.data, Observation::Fdb { .. }))
        .count();
    if lldp > 0 || fdb > 0 {
        ui.label(format!("Наблюдения  ·  LLDP: {lldp}  ·  FDB: {fdb}"));
    }
    if !asset.issues.is_empty() {
        ui.collapsing(
            format!("Диагностика · {}", asset.issues.len()),
            |ui| {
                for issue in &asset.issues {
                    ui.label(format!("{} · {}", issue.scope, issue_label(issue.kind)));
                }
            },
        );
    }
}

fn data_row(ui: &mut egui::Ui, name: &str, value: &str) {
    if !value.is_empty() {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(name).color(theme::MUTED));
            ui.label(value);
        });
    }
}

fn format_speed(bps: u64) -> String {
    let format_unit = |unit: u64, suffix: &str| {
        if bps.is_multiple_of(unit) {
            format!("{} {suffix}", bps / unit)
        } else {
            let value = format!("{:.2}", bps as f64 / unit as f64);
            let trimmed = value.trim_end_matches('0').trim_end_matches('.');
            format!("{trimmed} {suffix}")
        }
    };
    if bps >= 1_000_000_000 {
        format_unit(1_000_000_000, "Гбит/с")
    } else if bps >= 1_000_000 {
        format_unit(1_000_000, "Мбит/с")
    } else if bps >= 1_000 {
        format_unit(1_000, "Кбит/с")
    } else {
        format!("{bps} бит/с")
    }
}

fn interfaces(ui: &mut egui::Ui, asset: &Asset) {
    const ROW_HEIGHT: f32 = 28.0;
    if asset.interfaces.is_empty() {
        return;
    }
    ui.collapsing(
        format!("Интерфейсы · {}", asset.interfaces.len()),
        |ui| {
            let row_spacing = ui.spacing().item_spacing.y;
            ScrollArea::both()
                .id_salt("interfaces")
                .max_height(280.0)
                .show_rows(ui, ROW_HEIGHT, asset.interfaces.len() + 1, |ui, range| {
                    Grid::new("interface_rows")
                        .striped(true)
                        .start_row(range.start)
                        .min_row_height(ROW_HEIGHT)
                        .min_col_width(72.0)
                        .spacing(Vec2::new(14.0, row_spacing))
                        .show(ui, |ui| {
                            for row in range {
                                if let Some(index) = row.checked_sub(1) {
                                    let iface = &asset.interfaces[index];
                                    ui.label(iface.index.to_string());
                                    ui.label(
                                        iface
                                            .name
                                            .as_deref()
                                            .or(iface.description.as_deref())
                                            .unwrap_or("—"),
                                    );
                                    ui.label(iface.mac.as_deref().unwrap_or("—"));
                                    ui.label(
                                        iface
                                            .speed_bps
                                            .map(format_speed)
                                            .unwrap_or_else(|| "—".into()),
                                    );
                                    let state = match iface.oper_status {
                                        Some(1) => "Активен",
                                        Some(2) => "Отключён",
                                        Some(5) => "Ожидание",
                                        Some(6) => "Отсутствует",
                                        Some(7) => "Нижний уровень недоступен",
                                        _ => "—",
                                    };
                                    ui.label(state);
                                } else {
                                    for column in
                                        ["ifIndex", "Интерфейс", "MAC", "Скорость", "Состояние"]
                                    {
                                        ui.strong(column);
                                    }
                                }
                                ui.end_row();
                            }
                        });
                });
        },
    );
}

#[derive(Default)]
pub struct Comparison {
    from: Option<i64>,
    to: Option<i64>,
    pub delta: Option<Delta>,
}

impl Comparison {
    pub fn set_scans(&mut self, scans: &[Scan]) {
        let selectable = |id| {
            scans
                .iter()
                .any(|scan| scan.finished_at.is_some() && Some(scan.id) == id)
        };
        if self.from != self.to && selectable(self.from) && selectable(self.to) {
            return;
        }
        let complete: Vec<_> = scans
            .iter()
            .filter(|scan| scan.status == "complete")
            .take(2)
            .collect();
        self.to = complete.first().map(|scan| scan.id);
        self.from = complete.get(1).map(|scan| scan.id);
    }

    pub fn show(&mut self, ui: &mut egui::Ui, scans: &[Scan], ready: bool) -> Option<(i64, i64)> {
        let mut compare = None;
        theme::card().show(ui, |ui| {
            ui.set_min_width((ui.available_width() - 2.0).max(0.0));
            ui.add_enabled_ui(ready, |ui| {
                let previous = (self.from, self.to);
                ui.horizontal_wrapped(|ui| {
                    ui.label("До");
                    scan_picker(ui, "diff_from", "Первый снимок", scans, &mut self.from);
                    ui.label("После");
                    scan_picker(ui, "diff_to", "Второй снимок", scans, &mut self.to);
                    let pair = self.from.zip(self.to).filter(|(left, right)| left != right);
                    if ui
                        .add_enabled(pair.is_some(), theme::primary("Сравнить"))
                        .clicked()
                    {
                        compare = pair;
                    }
                });
                if previous != (self.from, self.to) {
                    self.delta = None;
                }
            });
        });
        if let Some(delta) = &self.delta {
            ScrollArea::vertical()
                .id_salt("diff_result")
                .show(ui, |ui| {
                    if !delta.comparable_scope {
                        ui.label(
                            RichText::new(
                                "Области опроса различаются или один из снимков частичный.",
                            )
                            .color(theme::AMBER),
                        );
                    }
                    let rows = [
                        ("Новые устройства", &delta.new_devices),
                        (
                            "Устройства, отсутствующие во втором снимке",
                            &delta.missing_devices,
                        ),
                        ("Новые связи", &delta.new_links),
                        (
                            "Связи, отсутствующие во втором снимке",
                            &delta.missing_links,
                        ),
                        ("Изменившиеся связи", &delta.changed_links),
                    ];
                    if rows.iter().all(|(_, values)| values.is_empty())
                        && delta.changed_devices.is_empty()
                    {
                        ui.label("Изменений в наблюдениях нет.");
                    }
                    for (title, items) in rows {
                        if !items.is_empty() {
                            ui.collapsing(format!("{title} · {}", items.len()), |ui| {
                                ScrollArea::vertical()
                                    .id_salt(title)
                                    .max_height(230.0)
                                    .show_rows(ui, 27.0, items.len(), |ui, range| {
                                        for item in &items[range] {
                                            let item = item.replace('↔', "—");
                                            ui.add(egui::Label::new(&item).truncate())
                                                .on_hover_text(item);
                                        }
                                    });
                            });
                        }
                    }
                    if !delta.changed_devices.is_empty() {
                        ui.collapsing(
                            format!("Изменившиеся устройства · {}", delta.changed_devices.len()),
                            |ui| {
                                let rows: Vec<_> = delta.changed_devices.iter().collect();
                                ScrollArea::vertical()
                                    .id_salt("changed_devices")
                                    .max_height(230.0)
                                    .show_rows(ui, 27.0, rows.len(), |ui, range| {
                                        for (id, fields) in &rows[range] {
                                            let fields: Vec<_> = fields
                                                .iter()
                                                .map(|&field| match field {
                                                    "IP addresses" => "IP-адреса",
                                                    "name/type" => "имя и тип",
                                                    "SNMP availability" => "доступность SNMP",
                                                    "system data" => "системные данные",
                                                    "interfaces/MAC" => "интерфейсы и MAC",
                                                    "LLDP neighbors" => "соседи LLDP",
                                                    field => field,
                                                })
                                                .collect();
                                            let text = format!("{id} · {}", fields.join(", "));
                                            ui.add(egui::Label::new(&text).truncate())
                                                .on_hover_text(text);
                                        }
                                    });
                            },
                        );
                    }
                });
        }
        compare
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finished(id: i64) -> Scan {
        Scan {
            id,
            started_at: 0,
            finished_at: Some(0),
            status: "complete".into(),
            target_count: 1,
            inputs: Default::default(),
        }
    }

    #[test]
    fn comparison_selects_two_different_snapshots_after_second_scan() {
        let mut comparison = Comparison::default();
        comparison.set_scans(&[finished(1)]);
        assert_eq!((comparison.from, comparison.to), (None, Some(1)));
        comparison.set_scans(&[finished(2), finished(1)]);
        assert_eq!((comparison.from, comparison.to), (Some(1), Some(2)));
    }

    #[test]
    fn speed_formatting_avoids_float_artifacts() {
        assert_eq!(format_speed(10_000_000_000), "10 Гбит/с");
        assert_eq!(format_speed(2_500_000_000), "2.5 Гбит/с");
        assert_eq!(format_speed(100_000_000), "100 Мбит/с");
        assert_eq!(format_speed(1_544_000), "1.54 Мбит/с");
        assert_eq!(format_speed(64_000), "64 Кбит/с");
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum ExportKind {
    #[default]
    Json,
    Dot,
    Devices,
    Interfaces,
    Links,
}

impl ExportKind {
    fn label(self) -> &'static str {
        match self {
            Self::Json => "JSON · полный снимок",
            Self::Dot => "Graphviz DOT · топология",
            Self::Devices => "CSV · устройства",
            Self::Interfaces => "CSV · интерфейсы",
            Self::Links => "CSV · связи",
        }
    }

    fn extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Dot => "dot",
            _ => "csv",
        }
    }

    fn format(self) -> (Format, CsvTable) {
        match self {
            Self::Json => (Format::Json, CsvTable::Devices),
            Self::Dot => (Format::Dot, CsvTable::Devices),
            Self::Devices => (Format::Csv, CsvTable::Devices),
            Self::Interfaces => (Format::Csv, CsvTable::Interfaces),
            Self::Links => (Format::Csv, CsvTable::Links),
        }
    }
}

#[derive(Default)]
pub struct ExportForm {
    kind: ExportKind,
    path: String,
    include_raw: bool,
}

impl ExportForm {
    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        frame: &eframe::Frame,
        scan: i64,
        ready: bool,
    ) -> Option<(PathBuf, Format, CsvTable, bool)> {
        let mut job = None;
        theme::card().show(ui, |ui| {
            ui.set_min_width((ui.available_width() - 2.0).max(0.0));
            theme::title(ui, &format!("Снимок №{scan}"));
            ui.add_enabled_ui(ready, |ui| {
                ComboBox::from_id_salt("export_format")
                    .width(244.0)
                    .selected_text(self.kind.label())
                    .show_ui(ui, |ui| {
                        for kind in [
                            ExportKind::Json,
                            ExportKind::Dot,
                            ExportKind::Devices,
                            ExportKind::Interfaces,
                            ExportKind::Links,
                        ] {
                            ui.selectable_value(&mut self.kind, kind, kind.label());
                        }
                    });
                if self.kind == ExportKind::Json {
                    ui.checkbox(&mut self.include_raw, "Включить сырые SNMP-наблюдения");
                }
                ui.horizontal(|ui| {
                    let width = (ui.available_width() - 124.0).max(140.0);
                    ui.add_sized(
                        [width, 33.0],
                        TextEdit::singleline(&mut self.path).hint_text("Путь к новому файлу"),
                    );
                    if ui.button("Выбрать…").clicked() {
                        let extension = self.kind.extension();
                        if let Some(path) = rfd::FileDialog::new()
                            .set_parent(frame)
                            .add_filter(extension, &[extension])
                            .set_file_name(format!("netmapper-{scan}.{extension}"))
                            .save_file()
                        {
                            self.path = path.to_string_lossy().into_owned();
                        }
                    }
                });
                ui.with_layout(egui::Layout::left_to_right(Align::Center), |ui| {
                    if ui
                        .add_enabled(
                            !self.path.trim().is_empty(),
                            theme::primary("Сохранить экспорт"),
                        )
                        .clicked()
                    {
                        let (format, table) = self.kind.format();
                        let include_raw = self.kind == ExportKind::Json && self.include_raw;
                        job = Some((PathBuf::from(self.path.trim()), format, table, include_raw));
                    }
                });
            });
        });
        job
    }
}
