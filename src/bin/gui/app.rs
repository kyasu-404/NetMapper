use crate::{
    screens::{self, Comparison, ExportForm},
    tasks::{self, History, Project, ResultData, ScanJob},
    theme,
    topology::TopologyView,
};
use anyhow::{Context, Result, ensure};
use eframe::egui::{
    self, Align, Color32, ComboBox, Frame, Layout, Margin, RichText, ScrollArea, TextEdit, Vec2,
};
use netmapper::{
    config::Version,
    discovery::ScanControl,
    snmp::Credentials,
    storage::{Scan, Snapshot},
    targets::{self, TargetPlan},
};
use std::{
    path::PathBuf,
    sync::{Arc, mpsc},
    time::Duration,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Scan,
    Devices,
    Topology,
    Compare,
    Export,
    Settings,
}

impl Page {
    fn label(self) -> &'static str {
        match self {
            Self::Scan => "Сканирование",
            Self::Devices => "Устройства",
            Self::Topology => "Топология",
            Self::Compare => "Сравнение",
            Self::Export => "Экспорт",
            Self::Settings => "Настройки",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Scan => "Сканирование сети",
            Self::Compare => "Сравнение снимков",
            Self::Export => "Экспорт снимка",
            page => page.label(),
        }
    }
}

struct Preview {
    targets: TargetPlan,
    protocols: Vec<String>,
}

struct Running {
    result: tasks::Receipt,
    label: &'static str,
    scan: Option<(ScanControl, usize)>,
}

pub struct NetMapper {
    path: String,
    project: Option<Project>,
    scans: Vec<Scan>,
    snapshot: Option<Arc<Snapshot>>,
    page: Page,
    running: Option<Running>,
    close_after_scan: bool,
    notice: Option<(String, bool)>,
    draft: String,
    profile: Option<String>,
    credentials: Credentials,
    allow_large: bool,
    preview: Option<Preview>,
    device_search: String,
    selected_device: Option<String>,
    topology: TopologyView,
    comparison: Comparison,
    export: ExportForm,
}

impl NetMapper {
    pub fn new(ctx: &egui::Context, path: PathBuf) -> Self {
        let mut app = Self {
            path: path.to_string_lossy().into_owned(),
            project: None,
            scans: vec![],
            snapshot: None,
            page: Page::Scan,
            running: None,
            close_after_scan: false,
            notice: None,
            draft: String::new(),
            profile: None,
            credentials: Credentials::default(),
            allow_large: false,
            preview: None,
            device_search: String::new(),
            selected_device: None,
            topology: TopologyView::default(),
            comparison: Comparison::default(),
            export: ExportForm::default(),
        };
        if path.exists() {
            app.open_project(ctx, path, false);
        }
        app
    }

    fn launch(
        &mut self,
        ctx: &egui::Context,
        label: &'static str,
        scan: Option<(ScanControl, usize)>,
        job: impl FnOnce() -> Result<ResultData> + Send + 'static,
    ) {
        match tasks::launch(ctx, job) {
            Ok(result) => {
                self.notice = None;
                self.running = Some(Running {
                    result,
                    label,
                    scan,
                });
            }
            Err(error) => self.error(error),
        }
    }

    fn open_project(&mut self, ctx: &egui::Context, path: PathBuf, initialize: bool) {
        self.launch(
            ctx,
            "Открываю рабочую область…",
            None,
            move || tasks::open(path, initialize),
        );
    }

    fn error(&mut self, error: anyhow::Error) {
        self.notice = Some((format!("{error:#}"), true));
    }

    fn update_history(&mut self, history: History) {
        self.comparison.set_scans(&history.scans);
        self.scans = history.scans;
        self.snapshot = history.snapshot;
        self.selected_device = None;
        self.topology.reset();
    }

    fn poll(&mut self, ctx: &egui::Context) {
        let Some(running) = &self.running else { return };
        let result = match running.result.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(100));
                return;
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                Err(anyhow::anyhow!("Фоновая задача завершилась без результата"))
            }
        };
        self.running = None;
        match result {
            Ok(ResultData::Opened(project, history)) => {
                self.profile = project
                    .config
                    .general
                    .default_profile
                    .clone()
                    .filter(|_| project.config.discovery.snmp_enabled);
                self.project = Some(project);
                self.allow_large = false;
                self.clear_credentials(ctx);
                self.preview = None;
                self.comparison = Comparison::default();
                self.update_history(history);
                self.page = Page::Scan;
            }
            Ok(ResultData::Loaded(history)) => self.update_history(history),
            Ok(ResultData::Scanned(history, id, was_cancelled)) => {
                self.update_history(history);
                self.notice = Some((
                    if was_cancelled {
                        format!(
                            "Сканирование остановлено. Собранные данные сохранены в снимке №{id}."
                        )
                    } else {
                        format!("Сканирование завершено. Сохранён снимок №{id}.")
                    },
                    false,
                ));
                if self.close_after_scan {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
            Ok(ResultData::Compared(delta)) => self.comparison.delta = Some(delta),
            Ok(ResultData::Exported(path)) => {
                self.notice = Some((format!("Экспорт сохранён в {}", path.display()), false))
            }
            Ok(ResultData::Imported(text)) => {
                if !self.draft.is_empty() {
                    self.draft.push('\n');
                }
                self.draft.push_str(text.trim_start_matches('\u{feff}'));
                self.preview = None;
            }
            Err(error) => self.error(error),
        }
        self.close_after_scan = false;
    }

    fn prepare(&self) -> Result<Preview> {
        let project = self
            .project
            .as_ref()
            .context("Откройте настройки NetMapper")?;
        ensure!(
            self.draft.len() <= 8 * 1024 * 1024,
            "Список целей превышает 8 МиБ"
        );
        let profile = self
            .profile
            .as_deref()
            .map(|name| {
                project
                    .config
                    .profiles
                    .get(name)
                    .context("Профиль SNMP не найден")
            })
            .transpose()?;
        let protocols = project.config.protocols(profile)?;
        let targets = targets::plan(
            &project.config,
            targets::lines(&self.draft),
            self.allow_large,
        )?;
        Ok(Preview { targets, protocols })
    }

    fn start_scan(&mut self, ctx: &egui::Context) {
        let (Some(project), Some(preview)) = (&self.project, self.preview.take()) else {
            return;
        };
        let profile = self
            .profile
            .as_ref()
            .and_then(|name| project.config.profiles.get(name))
            .cloned();
        let control = ScanControl::default();
        let count = preview.targets.addresses.len();
        let worker = ScanJob {
            database: project.database.clone(),
            config: project.config.clone(),
            plan: preview.targets,
            profile,
            credentials: std::mem::take(&mut self.credentials),
            control: control.clone(),
        };
        self.clear_credentials(ctx);
        self.launch(
            ctx,
            "Сканирую…",
            Some((control, count)),
            move || worker.run(),
        );
    }

    fn clear_credentials(&mut self, ctx: &egui::Context) {
        self.credentials = Credentials::default();
        ctx.data_mut(|data| {
            for id in ["community", "authentication", "privacy"] {
                data.remove::<egui::text_edit::TextEditState>(egui::Id::new(id));
            }
        });
    }

    fn sidebar(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("sections")
            .exact_width(212.0)
            .resizable(false)
            .frame(
                Frame::new()
                    .fill(theme::SIDEBAR)
                    .inner_margin(Margin::same(17)),
            )
            .show(ctx, |ui| {
                ui.add_space(12.0);
                ui.label(
                    RichText::new("NetMapper")
                        .size(29.0)
                        .color(theme::WHITE)
                        .strong(),
                );
                ui.add_space(25.0);
                for page in [
                    Page::Scan,
                    Page::Devices,
                    Page::Topology,
                    Page::Compare,
                    Page::Export,
                ] {
                    self.nav_button(ui, page);
                }
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    self.nav_button(ui, Page::Settings);
                });
            });
    }

    fn nav_button(&mut self, ui: &mut egui::Ui, page: Page) {
        let current = self.page == page;
        let color = if current {
            theme::WHITE
        } else {
            theme::SIDEBAR_TEXT
        };
        let fill = if current {
            Color32::from_rgb(43, 76, 68)
        } else {
            theme::SIDEBAR
        };
        let label = RichText::new(page.label()).color(color);
        let button = egui::Button::new(if current { label.strong() } else { label })
            .fill(fill)
            .stroke(egui::Stroke::NONE)
            .corner_radius(6);
        if ui.add_sized([ui.available_width(), 40.0], button).clicked() {
            self.page = page;
        }
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading(self.page.title());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let current = self.snapshot.as_ref().map(|snapshot| snapshot.scan.id);
                ui.add_enabled_ui(self.running.is_none() && self.project.is_some(), |ui| {
                    if ui
                        .button("Обновить")
                        .on_hover_text("Прочитать снимки из SQLite")
                        .clicked()
                        && let Some(project) = &self.project
                    {
                        let database = project.database.clone();
                        self.launch(
                            ui.ctx(),
                            "Загружаю снимки…",
                            None,
                            move || tasks::load(database, None),
                        );
                    }
                    let mut selected = current;
                    screens::scan_picker(
                        ui,
                        "active_snapshot",
                        "Снимки",
                        &self.scans,
                        &mut selected,
                    );
                    if let Some(id) = selected.filter(|id| Some(*id) != current)
                        && let Some(project) = &self.project
                    {
                        let database = project.database.clone();
                        self.launch(
                            ui.ctx(),
                            "Загружаю снимок…",
                            None,
                            move || tasks::load(database, Some(id)),
                        );
                    }
                });
            });
        });
        ui.add_space(10.0);
    }

    fn banner(&mut self, ui: &mut egui::Ui) {
        if let Some((notice, error)) = &self.notice {
            let color = if *error { theme::RED } else { theme::ACCENT };
            ui.horizontal(|ui| {
                ui.label(RichText::new(notice).color(color).strong());
            });
            ui.add_space(4.0);
        }
        if let Some(running) = &self.running {
            if let Some((control, count)) = &running.scan {
                let progress = control.progress();
                let caption = if progress.saving {
                    "Сохраняю снимок…"
                } else if control.is_cancelled() {
                    "Останавливаю опрос…"
                } else {
                    "Опрос сети"
                };
                ui.horizontal(|ui| {
                    ui.label(RichText::new(caption).strong());
                    ui.label(format!(
                        "{}/{} целей · {} ответили · {} SNMP",
                        progress.checked, count, progress.responsive, progress.snmp
                    ));
                    if ui
                        .add_enabled(
                            !control.is_cancelled() && !progress.saving,
                            egui::Button::new("Отменить"),
                        )
                        .clicked()
                    {
                        control.cancel();
                    }
                });
                ui.add(
                    egui::ProgressBar::new(progress.checked as f32 / (*count).max(1) as f32)
                        .fill(theme::ACCENT)
                        .desired_height(6.0),
                );
            } else {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(running.label);
                });
            }
            ui.add_space(8.0);
        }
    }

    fn workspace(&mut self, ui: &mut egui::Ui, frame: &eframe::Frame) {
        theme::card().show(ui, |ui| {
            ui.set_min_width((ui.available_width() - 2.0).max(0.0));
            theme::title(ui, "Файл конфигурации");
            ui.label("Профили SNMP, параметры опроса и путь к общей базе SQLite задаются в TOML.");
            ui.add_enabled_ui(self.running.is_none(), |ui| {
                ui.horizontal(|ui| {
                    let width = (ui.available_width() - 140.0).max(150.0);
                    ui.add_sized(
                        [width, 33.0],
                        TextEdit::singleline(&mut self.path).hint_text("Путь к config.toml"),
                    );
                    if ui.button("Выбрать файл…").clicked()
                        && let Some(path) = rfd::FileDialog::new()
                            .set_parent(frame)
                            .add_filter("TOML", &["toml"])
                            .pick_file()
                    {
                        self.path = path.to_string_lossy().into_owned();
                        self.open_project(ui.ctx(), path, false);
                    }
                });
                ui.horizontal(|ui| {
                    let valid = !self.path.trim().is_empty();
                    if ui
                        .add_enabled(valid, theme::primary("Открыть конфигурацию"))
                        .clicked()
                    {
                        self.open_project(ui.ctx(), PathBuf::from(self.path.trim()), false);
                    }
                    if ui
                        .add_enabled(valid, egui::Button::new("Инициализировать"))
                        .clicked()
                    {
                        self.open_project(ui.ctx(), PathBuf::from(self.path.trim()), true);
                    }
                });
            });
            if let Some(project) = &self.project {
                ui.add_space(8.0);
                ui.label(
                    RichText::new(format!("База данных  {}", project.database.display()))
                        .color(theme::MUTED),
                );
            }
        });
    }

    fn scan_page(&mut self, ui: &mut egui::Ui, frame: &eframe::Frame) {
        if let Some(snapshot) = &self.snapshot {
            screens::metrics(ui, snapshot);
        }
        let Some(project) = &self.project else { return };
        let profile_names = project.config.profiles.keys().cloned().collect::<Vec<_>>();
        let snmp = project.config.discovery.snmp_enabled;
        let allow_large = project.config.discovery.allow_large_scans;
        let general = project.config.general.clone();
        let max_targets = project.config.discovery.max_targets;
        theme::card().show(ui, |ui| {
            ui.set_min_width((ui.available_width() - 2.0).max(0.0));
            ui.horizontal(|ui| {
                theme::title(ui, "Цели сканирования");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add_enabled(self.running.is_none(), egui::Button::new("Импорт целей…")).clicked()
                        && let Some(file) = rfd::FileDialog::new().set_parent(frame).add_filter("Список адресов", &["txt"]).pick_file() {
                        let mut bytes = self.draft.len().min(8 * 1024 * 1024) as u64;
                        self.launch(ui.ctx(), "Читаю список целей…", None, move || {
                            targets::input_file(&file, &mut bytes).map(ResultData::Imported)
                        });
                    }
                });
            });
            ui.add_enabled_ui(self.running.is_none(), |ui| {
                if ui.add(TextEdit::multiline(&mut self.draft).code_editor().desired_rows(5)
                    .desired_width(f32::INFINITY).hint_text("По одному IP или CIDR в строке, например 192.0.2.0/28"))
                    .changed() {
                    self.preview = None;
                }

                ui.horizontal(|ui| {
                    ui.label("Профиль SNMP");
                    let previous = self.profile.clone();
                    ui.add_enabled_ui(snmp, |ui| {
                        ComboBox::from_id_salt("snmp_profile").width(200.0)
                            .selected_text(self.profile.as_deref().unwrap_or("Без SNMP")).show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.profile, None, "Без SNMP");
                                for name in profile_names {
                                    ui.selectable_value(&mut self.profile, Some(name.clone()), name);
                                }
                            });
                    });
                    if previous != self.profile {
                        self.preview = None;
                        self.clear_credentials(ui.ctx());
                    }
                    ui.label(RichText::new(format!("До {max_targets} целей")).color(theme::MUTED));
                });
                if let Some(profile) = self.project.as_ref().and_then(|p| self.profile.as_ref().and_then(|name| p.config.profiles.get(name))) {
                    let has_v2 = profile.snmp_versions.contains(&Version::V2c);
                    let has_v3 = profile.snmp_versions.contains(&Version::V3);
                    ui.collapsing("Данные доступа SNMP", |ui| {
                        ui.label(RichText::new("Пустые поля используют переменные окружения из профиля. Введённые значения действуют для одного запуска.").color(theme::MUTED));
                        if has_v2 { password(ui, "community", "Community", &mut self.credentials.community); }
                        if has_v3 {
                            password(ui, "authentication", "Пароль аутентификации", &mut self.credentials.authentication);
                            password(ui, "privacy", "Пароль шифрования", &mut self.credentials.privacy);
                        }
                    });
                }
                if allow_large && ui.checkbox(&mut self.allow_large, "Разрешить превышение лимита целей для этого запуска").changed() {
                    self.preview = None;
                }
                ui.add_space(3.0);
                if let Some(preview) = &self.preview {
                    ui.label(RichText::new(format!("Целей: {} · {}", preview.targets.addresses.len(), preview.protocols.join(" · ").replace('→', "/"))).color(theme::ACCENT).strong());
                    ui.label(RichText::new(format!("Запросов/с: {} · одновременно: до {}", general.requests_per_second, general.concurrency)).color(theme::MUTED));
                    ScrollArea::vertical().id_salt("preview_targets").max_height(90.0).show(ui, |ui| {
                        ui.label(preview.targets.inputs.iter().take(100).cloned().collect::<Vec<_>>().join(", "));
                        if preview.targets.inputs.len() > 100 { ui.label(format!("Ещё областей: {}", preview.targets.inputs.len() - 100)); }
                    });
                    if ui.add(theme::primary("Начать сканирование")).clicked() { self.start_scan(ui.ctx()); }
                } else if ui.add_enabled(!self.draft.trim().is_empty(), theme::primary("Проверить цели")).clicked() {
                    match self.prepare() {
                        Ok(preview) => { self.preview = Some(preview); self.notice = None; }
                        Err(error) => self.error(error),
                    }
                }
            });
        });
        if let Some(snapshot) = &self.snapshot {
            screens::diagnostics(ui, snapshot);
        }
    }

    fn pages(&mut self, ui: &mut egui::Ui, frame: &eframe::Frame) {
        if self.project.is_none() || self.page == Page::Settings {
            self.workspace(ui, frame);
            return;
        }
        match self.page {
            Page::Scan => {
                ScrollArea::vertical()
                    .id_salt("scan")
                    .show(ui, |ui| self.scan_page(ui, frame))
                    .inner
            }
            Page::Devices | Page::Topology | Page::Export => {
                let Some(snapshot) = self.snapshot.clone() else {
                    theme::empty(
                        ui,
                        "Снимков пока нет",
                        "Запустите сканирование или откройте конфигурацию с существующей базой.",
                    );
                    return;
                };
                match self.page {
                    Page::Devices => screens::inventory(
                        ui,
                        &snapshot,
                        &mut self.device_search,
                        &mut self.selected_device,
                    ),
                    Page::Topology => {
                        if let Some(id) = self.topology.show(ui, &snapshot) {
                            self.device_search.clear();
                            self.selected_device = Some(id);
                            self.page = Page::Devices;
                        }
                    }
                    Page::Export => {
                        if let Some((path, format, table, include_raw)) =
                            self.export
                                .show(ui, frame, snapshot.scan.id, self.running.is_none())
                            && let Some(project) = &self.project
                        {
                            let database = project.database.clone();
                            self.launch(
                                ui.ctx(),
                                "Записываю файл…",
                                None,
                                move || {
                                    tasks::save(
                                        database,
                                        path,
                                        snapshot,
                                        format,
                                        table,
                                        include_raw,
                                    )
                                },
                            );
                        }
                    }
                    _ => {}
                }
            }
            Page::Compare => {
                if let Some((from, to)) =
                    self.comparison
                        .show(ui, &self.scans, self.running.is_none())
                    && let Some(project) = &self.project
                {
                    let database = project.database.clone();
                    self.launch(
                        ui.ctx(),
                        "Сравниваю снимки…",
                        None,
                        move || tasks::compare(database, from, to),
                    );
                }
            }
            Page::Settings => {}
        }
    }
}

fn password(ui: &mut egui::Ui, id: &str, label: &str, value: &mut String) {
    ui.horizontal(|ui| {
        let label = ui.label(label);
        ui.add(
            TextEdit::singleline(value)
                .id(egui::Id::new(id))
                .password(true)
                .hint_text("Из окружения"),
        )
        .labelled_by(label.id);
    });
}

impl eframe::App for NetMapper {
    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        self.poll(ctx);
        if ctx.input(|input| input.viewport().close_requested())
            && let Some((control, _)) = self
                .running
                .as_ref()
                .and_then(|running| running.scan.as_ref())
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            control.cancel();
            self.close_after_scan = true;
        }
        self.sidebar(ctx);
        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(theme::PAPER)
                    .inner_margin(Margin::same(24)),
            )
            .show(ctx, |ui| {
                ui.spacing_mut().interact_size = Vec2::new(40.0, 29.0);
                self.header(ui);
                self.banner(ui);
                self.pages(ui, frame);
            });
    }
}
