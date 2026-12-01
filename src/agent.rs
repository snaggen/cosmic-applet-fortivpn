// SPDX-License-Identifier: EUPL-1.2

//! The agent: one process per user session that owns the tunnels and shows dialogs.
//!
//! Started through D-Bus activation (`cosmic-applet-fortivpn --agent`). It runs the root
//! helpers, keeps the connection state, serves it to the applets over the session bus
//! ([`crate::bus`]), and opens a window in front of the user whenever they must act: to
//! trust a certificate, to give a password, or to log in in the browser. It has no window
//! otherwise.
//!
//! Each profile has its own [`Connection`]. By default they run side by side, as long as they
//! do not collide ([`crate::conflict`]); with "allow several connections" turned off,
//! connecting a profile disconnects the others first. Dialogs are shown
//! one at a time, in the order the connections were started.

use crate::{
    bus::{self, AgentCommand, BusUpdate, ConnectionInfo, Snapshot},
    conflict, fl, keyring,
    liveness::{self, STALL_BEFORE_PROBE, STALL_WITHOUT_PROBE, Watch},
    login::{self, LoginResult},
    netwatch::{self, Change},
    notify::{self, Notification},
    reconnect::{self, Reconnect},
    sleep::{self, SleepUpdate},
    state::{Conflict, Effect, Failure, Status},
    stats::{Counters, Meter, Traffic},
    tunnel::{self, TunnelCommand},
};
use cosmic::{
    ApplicationExt, Element, Task,
    app::Core,
    cosmic_config::{self, ConfigGet, ConfigSet},
    iced::{
        Length, Size, Subscription, task,
        widget::{column, row, space::horizontal as horizontal_space},
        window::{self, Id},
    },
    surface, theme,
    widget::{button, checkbox, container, header_bar, icon, scrollable, text, text_input},
};
use cosmic_applet_fortivpn::{
    CONFIGURE_NAME, LIBEXEC_DIR,
    certcheck::{self, CertCheck},
    gateway::CertDigest,
    openfortivpn::TunnelDetail,
    profile::{LoginMethod, Profile, ProfileId},
    protocol::{Credentials, Event, Login, Request, UntrustedCert},
};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    time::{Duration, Instant},
};
use tokio::sync::mpsc::UnboundedSender;

const APP_ID: &str = "io.github.snaggen.CosmicAppletFortivpn";

/// Version of the agent's settings in cosmic-config.
const CONFIG_VERSION: u64 = 1;
/// cosmic-config key: reconnect by itself (off by default).
const AUTO_RECONNECT: &str = "auto_reconnect";
/// cosmic-config key: several connections at once (on by default).
const ALLOW_CONCURRENT: &str = "allow_concurrent";

/// Size of the certificate dialog. Wayland lets the compositor place it.
const CERT_DIALOG_SIZE: Size = Size::new(560.0, 520.0);
/// The login dialog only points at the browser, so it stays small.
const LOGIN_DIALOG_SIZE: Size = Size::new(440.0, 220.0);
/// The password dialog: username, password, one-time code, "remember".
const PASSWORD_DIALOG_SIZE: Size = Size::new(440.0, 460.0);

/// How often the traffic counters are read while connected.
const TRAFFIC_INTERVAL: Duration = Duration::from_secs(1);

/// How long the certificate check may take. Without network, name resolution alone can take
/// minutes.
const CERT_CHECK_TIMEOUT: Duration = Duration::from_secs(15);

pub fn run() -> cosmic::iced::Result {
    let settings = cosmic::app::Settings::default()
        .no_main_window(true)
        .exit_on_close(false);
    cosmic::app::run::<Agent>(settings, ())
}

/// The dialog the agent shows, if any, and the profile it is about.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Dialog {
    Cert(ProfileId, UntrustedCert),
    Login(ProfileId),
    Password(ProfileId),
}

impl Dialog {
    fn profile(&self) -> &ProfileId {
        match self {
            Self::Cert(id, _) | Self::Login(id) | Self::Password(id) => id,
        }
    }
}

/// The password dialog's fields.
#[derive(Debug, Default)]
struct PasswordForm {
    username: String,
    password: String,
    otp: String,
    remember: bool,
    /// Why the entered credentials cannot be used.
    error: Option<String>,
}

/// One profile's connection: its state, and what is known about its tunnel and the attempt
/// under way.
struct Connection {
    status: Status,
    /// When the user (or a reconnect) last started it. Orders dialogs and the panel state.
    started: Instant,
    /// The certificate the user trusted in this session, for the login window. A certificate
    /// trusted once is only in a root-only file, so the agent keeps its own note of it.
    session_trust: Option<CertDigest>,
    /// The running login window, stopped when the wait for the login ends.
    login: Option<task::Handle>,
    /// The login window failed this time: the system browser and the login dialog stand in.
    browser_login: bool,
    /// What openfortivpn reported about the tunnel of this attempt.
    interface: Option<String>,
    address: Option<String>,
    meter: Meter,
    traffic: Traffic,
    /// The VPN's DNS servers, for probing whether the tunnel still works.
    nameservers: Vec<IpAddr>,
    watch: Watch,
    probing: bool,
    /// A reconnect in progress (only with `auto_reconnect`).
    reconnect: Option<Reconnect>,
    /// The number of the current certificate check; a late result of another is ignored.
    cert_check: u64,
    /// The gateway certificate's digest and the intermediate fetched through AIA that makes it
    /// validate, for this attempt.
    intermediate: Option<(CertDigest, Vec<u8>)>,
    /// Credentials for this attempt of a password profile; taken when the helper starts.
    credentials: Option<Credentials>,
    /// The password dialog is wanted.
    asking_password: bool,
    password_form: PasswordForm,
}

impl Connection {
    fn new() -> Self {
        Self {
            status: Status::Disconnected,
            started: Instant::now(),
            session_trust: None,
            login: None,
            browser_login: false,
            interface: None,
            address: None,
            meter: Meter::default(),
            traffic: Traffic::default(),
            nameservers: Vec::new(),
            watch: Watch::default(),
            probing: false,
            reconnect: None,
            cert_check: 0,
            intermediate: None,
            credentials: None,
            asking_password: false,
            password_form: PasswordForm::default(),
        }
    }

    fn is_connected(&self) -> bool {
        matches!(self.status, Status::Connected { .. })
    }

    /// Clears what was known about the last tunnel.
    fn forget_tunnel(&mut self) {
        self.interface = None;
        self.address = None;
        self.meter = Meter::default();
        self.traffic = Traffic::default();
        self.nameservers.clear();
        self.watch = Watch::default();
        self.probing = false;
    }

    /// Keeps the interface name, address and DNS servers that pppd and openfortivpn log.
    fn note_tunnel_detail(&mut self, line: &str) {
        match TunnelDetail::parse(line) {
            Some(TunnelDetail::Interface(name)) => self.interface = Some(name),
            Some(TunnelDetail::LocalAddress(address)) => self.address = Some(address),
            Some(TunnelDetail::Nameservers(servers)) => self.nameservers = servers,
            None => {}
        }
    }

    /// Stops the login window once the login is no longer wanted, ends the browser fallback
    /// once openfortivpn no longer waits for the login, and the password dialog once no
    /// login runs.
    fn end_login_if_done(&mut self) {
        if self.status != Status::LoggingIn {
            if let Some(login) = self.login.take() {
                login.abort();
            }
            self.asking_password = false;
        }
        if self.status != Status::WaitingForLogin {
            self.browser_login = false;
        }
    }

    /// The dialog this connection needs, if any.
    fn wanted_dialog(&self, id: &ProfileId) -> Option<Dialog> {
        match &self.status {
            Status::CertUntrusted(cert) => Some(Dialog::Cert(id.clone(), cert.clone())),
            // The login window speaks for itself; the dialog only points at the browser.
            Status::WaitingForLogin if self.browser_login => Some(Dialog::Login(id.clone())),
            Status::LoggingIn if self.asking_password => Some(Dialog::Password(id.clone())),
            _ => None,
        }
    }

    fn info(&self, id: &ProfileId) -> ConnectionInfo {
        ConnectionInfo::new(id, &self.status)
            .with_tunnel(self.address.as_deref(), self.traffic)
            .with_reconnect(self.reconnect.is_some())
    }
}

struct Agent {
    core: Core,
    /// The VPN accounts an admin set up.
    profiles: Vec<Profile>,
    /// Why some profiles could not be read.
    profiles_error: Option<String>,
    /// The connections of the profiles tried in this session.
    connections: BTreeMap<ProfileId, Connection>,
    /// Connect this profile once the others are down (switching profiles).
    pending_connect: Option<ProfileId>,
    tunnel: Option<UnboundedSender<TunnelCommand>>,
    /// Publishes snapshots on the bus, once it is served.
    bus: Option<UnboundedSender<Snapshot>>,
    published: Option<Snapshot>,
    /// A configure helper runs (waiting for the admin password).
    configuring: bool,
    configure_error: Option<String>,
    /// The open dialog window.
    dialog: Option<(Id, Dialog)>,
    /// The "always trust this certificate" checkbox.
    always_trust: bool,
    /// Holds or releases logind's sleep inhibitor.
    sleep_lock: Option<UnboundedSender<bool>>,
    holding_sleep: bool,
    /// The agent's settings, `None` if cosmic-config cannot be used.
    config: Option<cosmic_config::Config>,
    auto_reconnect: bool,
    allow_concurrent: bool,
    /// Numbers reconnects and certificate checks, so a cancelled one's result is ignored.
    serial: u64,
    /// The profiles that were up when the system went to sleep: reconnect after resume.
    connect_after_resume: Vec<ProfileId>,
}

/// What a status change meant for reconnecting.
enum ReconnectStep {
    None,
    /// A reconnect runs or just started: the failure is not reported yet.
    Pending,
    /// All attempts failed.
    GaveUp,
}

#[derive(Clone, Debug)]
enum Message {
    Tunnel(tunnel::Update),
    Bus(BusUpdate),
    /// The configure helper finished; on success, the profile to connect next.
    Configured(Result<(), String>, Option<ProfileId>),
    LoginPageOpened(Result<(), String>),
    AlwaysTrust(bool),
    /// The buttons and fields of the dialog shown: they act on its profile.
    Trust,
    OpenLoginPage,
    /// Cancel in a dialog, or its window closed.
    Cancel,
    WindowClosed(Id),
    /// Drag on a dialog's header bar: move the window.
    Drag(Id),
    /// Certificate check `n` of a profile finished.
    CertChecked(ProfileId, u64, Result<CertCheck, String>),
    /// The keyring's answer for a profile: the stored password, if any.
    StoredPassword(ProfileId, Result<Option<String>, String>),
    KeyringDone(Result<(), String>),
    PasswordUsername(String),
    PasswordInput(String),
    OtpInput(String),
    RememberPassword(bool),
    SubmitPassword,
    LoginFinished(ProfileId, LoginResult),
    /// Time to read the traffic counters.
    TrafficTick,
    /// Whether a profile's tunnel answered a probe.
    Probed(ProfileId, bool),
    Sleep(SleepUpdate),
    /// Links, addresses or routes changed.
    Network(Change),
    /// Time for an attempt of a profile's reconnect `n`; `false` if the network did not come
    /// back.
    Reconnect {
        profile: ProfileId,
        n: u64,
        network: bool,
    },
    Notified(Result<(), String>),
    /// The SAML id was handed to a profile's openfortivpn, or could not be.
    HandedOver(ProfileId, Result<(), String>),
}

type AgentTask = Task<cosmic::Action<Message>>;

impl cosmic::Application for Agent {
    type Executor = cosmic::SingleThreadExecutor;
    type Flags = ();
    type Message = Message;
    const APP_ID: &'static str = APP_ID;

    fn core(&self) -> &Core {
        &self.core
    }

    fn core_mut(&mut self) -> &mut Core {
        &mut self.core
    }

    fn init(core: Core, _flags: Self::Flags) -> (Self, AgentTask) {
        let mut agent = Self {
            core,
            profiles: Vec::new(),
            profiles_error: None,
            connections: BTreeMap::new(),
            pending_connect: None,
            tunnel: None,
            bus: None,
            published: None,
            configuring: false,
            configure_error: None,
            dialog: None,
            always_trust: true,
            sleep_lock: None,
            holding_sleep: false,
            config: None,
            auto_reconnect: false,
            allow_concurrent: true,
            serial: 0,
            connect_after_resume: Vec::new(),
        };
        agent.load_profiles();
        match cosmic_config::Config::new(APP_ID, CONFIG_VERSION) {
            Ok(config) => {
                agent.auto_reconnect = config.get(AUTO_RECONNECT).unwrap_or(false);
                agent.allow_concurrent = config.get(ALLOW_CONCURRENT).unwrap_or(true);
                agent.config = Some(config);
            }
            Err(err) => tracing::warn!(%err, "settings unavailable"),
        }
        (agent, Task::none())
    }

    fn subscription(&self) -> Subscription<Self::Message> {
        Subscription::batch([
            tunnel::subscription().map(Message::Tunnel),
            bus::serve().map(Message::Bus),
            window::close_events().map(Message::WindowClosed),
            self.traffic_ticks(),
            sleep::subscription().map(Message::Sleep),
            netwatch::subscription().map(Message::Network),
        ])
    }

    fn on_close_requested(&self, id: Id) -> Option<Message> {
        self.dialog
            .as_ref()
            .filter(|(dialog_id, _)| *dialog_id == id)
            .map(|_| Message::Cancel)
    }

    fn update(&mut self, message: Self::Message) -> AgentTask {
        let before: Vec<(ProfileId, Status)> = self
            .connections
            .iter()
            .map(|(id, c)| (id.clone(), c.status.clone()))
            .collect();
        let task = self.handle(message);
        let mut follow_up = Vec::new();
        let ids: Vec<ProfileId> = self.connections.keys().cloned().collect();
        for id in ids {
            let old = before
                .iter()
                .find(|(before_id, _)| *before_id == id)
                .map_or(Status::Disconnected, |(_, status)| status.clone());
            if self.connections.get(&id).is_some_and(|c| c.status != old) {
                follow_up.push(self.on_status_change(&id, &old));
            }
        }
        if !follow_up.is_empty() {
            follow_up.push(self.connect_pending());
        }
        for connection in self.connections.values_mut() {
            connection.end_login_if_done();
        }
        self.sync_sleep_lock();
        self.publish();
        Task::batch([task, self.sync_dialog(), Task::batch(follow_up)])
    }

    /// The agent has no main window; this is never shown.
    fn view(&self) -> Element<'_, Self::Message> {
        text::body("").into()
    }

    fn view_window(&self, id: Id) -> Element<'_, Self::Message> {
        match &self.dialog {
            Some((dialog_id, Dialog::Cert(profile, cert))) if *dialog_id == id => {
                self.cert_dialog(id, profile, cert)
            }
            Some((dialog_id, Dialog::Login(profile))) if *dialog_id == id => {
                self.login_dialog(id, profile)
            }
            Some((dialog_id, Dialog::Password(profile))) if *dialog_id == id => {
                self.password_dialog(id, profile)
            }
            _ => text::body("").into(),
        }
    }
}

impl Agent {
    fn handle(&mut self, message: Message) -> AgentTask {
        match message {
            Message::Tunnel(update) => return self.on_tunnel(update),
            Message::Bus(update) => return self.on_bus(update),
            Message::Configured(result, connect_next) => {
                tracing::info!(?result, ?connect_next, "configure helper finished");
                self.configuring = false;
                self.load_profiles();
                match result {
                    Ok(()) => {
                        self.configure_error = None;
                        if let Some(id) = connect_next {
                            return self.step(&id, Status::connect_trusted);
                        }
                    }
                    // Empty: the user dismissed the password dialog.
                    Err(err) if err.is_empty() => self.configure_error = None,
                    Err(err) => self.configure_error = Some(err),
                }
            }
            Message::LoginPageOpened(Err(err)) => {
                tracing::warn!(%err, "could not open the login page");
            }
            Message::LoginPageOpened(Ok(())) => {}
            Message::AlwaysTrust(checked) => self.always_trust = checked,
            Message::Trust => return self.trust_cert(),
            Message::OpenLoginPage => {
                if let Some(id) = self.dialog_profile() {
                    return self.open_login_page(&id);
                }
            }
            Message::Cancel => {
                if let Some(id) = self.dialog_profile() {
                    return self.step(&id, Status::disconnect);
                }
            }
            Message::Drag(id) => return window::drag(id),
            Message::CertChecked(id, n, result) => return self.on_cert_checked(&id, n, result),
            Message::StoredPassword(id, result) => return self.on_stored_password(&id, result),
            Message::KeyringDone(Err(err)) => tracing::warn!(%err, "keyring"),
            Message::KeyringDone(Ok(())) => {}
            Message::PasswordUsername(value) => self.edit_password(|form| form.username = value),
            Message::PasswordInput(value) => self.edit_password(|form| form.password = value),
            Message::OtpInput(value) => self.edit_password(|form| form.otp = value),
            Message::RememberPassword(checked) => {
                self.edit_password(|form| form.remember = checked)
            }
            Message::SubmitPassword => return self.submit_password(),
            Message::LoginFinished(id, result) => {
                if let LoginResult::Failed(why) = &result {
                    tracing::warn!(%id, %why, "login window failed, using the system browser");
                }
                if let Some(connection) = self.connections.get_mut(&id) {
                    connection.login = None;
                }
                return self.step(&id, |status| status.on_login(result));
            }
            Message::TrafficTick => return self.read_traffic(),
            Message::Probed(id, alive) => return self.on_probed(&id, alive),
            Message::Sleep(update) => return self.on_sleep(update),
            Message::Network(change) => return self.on_network_change(&change),
            Message::Reconnect {
                profile,
                n,
                network,
            } => return self.attempt_reconnect(&profile, n, network),
            Message::Notified(Err(err)) => tracing::warn!(%err, "could not show a notification"),
            Message::Notified(Ok(())) => {}
            Message::HandedOver(_, Ok(())) => {}
            Message::HandedOver(id, Err(why)) => {
                tracing::warn!(%id, %why, "could not hand the login to openfortivpn");
                return self.step(&id, |status| status.fail(Failure::Other(why)));
            }
            Message::WindowClosed(id) => {
                if self
                    .dialog
                    .as_ref()
                    .is_some_and(|(dialog_id, _)| *dialog_id == id)
                {
                    self.dialog = None;
                }
            }
        }
        Task::none()
    }

    /// Applies a transition to a profile's state and carries out its effect.
    fn step(
        &mut self,
        id: &ProfileId,
        transition: impl FnOnce(&mut Status) -> Effect,
    ) -> AgentTask {
        let Some(connection) = self.connections.get_mut(id) else {
            return Task::none();
        };
        let effect = transition(&mut connection.status);
        self.run(id, effect)
    }

    fn on_tunnel(&mut self, update: tunnel::Update) -> AgentTask {
        match update {
            tunnel::Update::Ready(sender) => self.tunnel = Some(sender),
            tunnel::Update::Event(id, event) => {
                if let Event::Log(line) = &event {
                    tracing::info!(%id, %line, "openfortivpn");
                    if let Some(connection) = self.connections.get_mut(&id) {
                        connection.note_tunnel_detail(line);
                    }
                }
                let now = Instant::now();
                return self.step(&id, |status| status.on_event(event, now));
            }
            tunnel::Update::Ended(id, ended) => {
                tracing::info!(%id, ?ended, "helper ended");
                if let Some(connection) = self.connections.get_mut(&id) {
                    connection.status.on_ended(&ended);
                }
            }
        }
        Task::none()
    }

    fn on_bus(&mut self, update: BusUpdate) -> AgentTask {
        match update {
            BusUpdate::Ready(sender) => {
                tracing::info!(name = bus::NAME, "serving on the session bus");
                self.bus = Some(sender);
                // Publish the current state to the newly served object.
                self.published = None;
            }
            BusUpdate::Command(AgentCommand::Connect(id)) => {
                self.cancel_reconnect(&id);
                return self.connect_profile(id);
            }
            BusUpdate::Command(AgentCommand::Disconnect(Some(id))) => {
                if self.pending_connect.as_ref() == Some(&id) {
                    self.pending_connect = None;
                }
                self.cancel_reconnect(&id);
                return self.step(&id, Status::disconnect);
            }
            BusUpdate::Command(AgentCommand::Disconnect(None)) => {
                self.pending_connect = None;
                return self.disconnect_all();
            }
            BusUpdate::Command(AgentCommand::SetAutoReconnect(enabled)) => {
                self.set_auto_reconnect(enabled);
            }
            BusUpdate::Command(AgentCommand::SetAllowConcurrent(enabled)) => {
                self.allow_concurrent = enabled;
                self.save_setting(ALLOW_CONCURRENT, enabled);
            }
            BusUpdate::Command(AgentCommand::ForgetCert(id)) => {
                return self.configure(vec!["forget-cert".into(), id.to_string()], None);
            }
            BusUpdate::Command(AgentCommand::SaveProfile {
                id,
                name,
                method,
                address,
            }) => {
                if let Some(connection) = self.connections.get_mut(&id) {
                    connection.session_trust = None;
                }
                let args = vec![
                    "save-profile".into(),
                    id.to_string(),
                    name,
                    method.as_str().into(),
                    address,
                ];
                return self.configure(args, None);
            }
            BusUpdate::Command(AgentCommand::RemoveProfile(id)) => {
                let forget = cosmic::task::future({
                    let id = id.clone();
                    async move { Message::KeyringDone(keyring::forget(id).await) }
                });
                let remove = self.configure(vec!["remove-profile".into(), id.to_string()], None);
                return Task::batch([remove, forget]);
            }
            BusUpdate::NameTaken => {
                tracing::info!("another agent is running, exiting");
                return cosmic::iced::exit();
            }
            BusUpdate::Failed(err) => {
                // Without the bus no applet can reach the agent, and D-Bus activation
                // starts a new one on the next call.
                tracing::error!(%err, "session bus failed, exiting");
                return cosmic::iced::exit();
            }
        }
        Task::none()
    }

    /// Reads the traffic counters every [`TRAFFIC_INTERVAL`] while a tunnel is up.
    fn traffic_ticks(&self) -> Subscription<Message> {
        let any_up = self
            .connections
            .values()
            .any(|c| c.is_connected() && c.interface.is_some());
        if any_up {
            cosmic::iced::time::every(TRAFFIC_INTERVAL).map(|_| Message::TrafficTick)
        } else {
            Subscription::none()
        }
    }

    /// Reads every tunnel's counters for the statistics, and checks whether it stalls.
    fn read_traffic(&mut self) -> AgentTask {
        let now = Instant::now();
        let mut tasks = Vec::new();
        let ids: Vec<ProfileId> = self.connections.keys().cloned().collect();
        for id in ids {
            let Some(connection) = self.connections.get_mut(&id) else {
                continue;
            };
            let (true, Some(interface)) = (connection.is_connected(), &connection.interface) else {
                continue;
            };
            let counters = match Counters::read(interface) {
                Ok(counters) => counters,
                // The interface goes away when the tunnel drops; openfortivpn reports that.
                Err(err) => {
                    tracing::debug!(%err, interface, "could not read the traffic counters");
                    continue;
                }
            };
            connection.traffic = connection.meter.sample(now, counters);
            let no_probe = connection.nameservers.is_empty();
            match connection.watch.update(now, counters) {
                Some(stalled) if no_probe && stalled >= STALL_WITHOUT_PROBE => {
                    tracing::warn!(%id, ?stalled, "tunnel stalled, no DNS server to probe");
                    tasks.push(self.lose_tunnel(&id));
                }
                Some(stalled) if stalled >= STALL_BEFORE_PROBE => tasks.push(self.probe(&id)),
                _ => {}
            }
        }
        Task::batch(tasks)
    }

    /// Probes the tunnels when the network under them changed: an idle tunnel would otherwise
    /// only be found dead when it is next used.
    fn on_network_change(&mut self, change: &Change) -> AgentTask {
        let tunnels: Vec<u32> = self
            .connections
            .values()
            .filter_map(|c| c.interface.as_deref().and_then(interface_index))
            .collect();
        let connected: Vec<ProfileId> = self
            .connections
            .iter()
            .filter(|(_, c)| c.is_connected())
            .map(|(id, _)| id.clone())
            .collect();
        if connected.is_empty() || !change.besides(&tunnels) {
            return Task::none();
        }
        tracing::info!(?change, "network changed");
        Task::batch(
            connected
                .iter()
                .map(|id| self.probe(id))
                .collect::<Vec<_>>(),
        )
    }

    /// Asks a tunnel's DNS servers whether it still carries traffic.
    fn probe(&mut self, id: &ProfileId) -> AgentTask {
        let Some(connection) = self.connections.get_mut(id) else {
            return Task::none();
        };
        if connection.probing || connection.nameservers.is_empty() {
            return Task::none();
        }
        tracing::info!(%id, "probing the tunnel");
        connection.probing = true;
        let servers = connection.nameservers.clone();
        let id = id.clone();
        cosmic::task::future(async move { Message::Probed(id, liveness::probe(servers).await) })
    }

    fn on_probed(&mut self, id: &ProfileId, alive: bool) -> AgentTask {
        let Some(connection) = self.connections.get_mut(id) else {
            return Task::none();
        };
        connection.probing = false;
        if alive {
            tracing::info!(%id, "tunnel answered the probe");
            connection.watch.reset();
            Task::none()
        } else {
            tracing::warn!(%id, "tunnel did not answer the probe");
            self.lose_tunnel(id)
        }
    }

    /// The tunnel is dead: stop it and report it lost.
    fn lose_tunnel(&mut self, id: &ProfileId) -> AgentTask {
        self.step(id, |status| {
            if matches!(status, Status::Connected { .. }) {
                status.fail(Failure::Lost)
            } else {
                Effect::None
            }
        })
    }

    fn on_sleep(&mut self, update: SleepUpdate) -> AgentTask {
        match update {
            SleepUpdate::Ready(lock) => {
                self.sleep_lock = Some(lock);
                self.holding_sleep = false;
            }
            SleepUpdate::Suspending => {
                tracing::info!("system is going to sleep");
                self.connect_after_resume = if self.auto_reconnect {
                    self.connections
                        .iter()
                        .filter(|(_, c)| c.is_connected() || c.reconnect.is_some())
                        .map(|(id, _)| id.clone())
                        .collect()
                } else {
                    Vec::new()
                };
                let ids: Vec<ProfileId> = self.connections.keys().cloned().collect();
                for id in &ids {
                    self.cancel_reconnect(id);
                }
                self.pending_connect = None;
                // The lock is released once the tunnels are down (sync_sleep_lock).
                return self.disconnect_all();
            }
            SleepUpdate::Resumed => {
                tracing::info!("system resumed");
                let mut tasks: Vec<AgentTask> = std::mem::take(&mut self.connect_after_resume)
                    .iter()
                    .map(|id| self.start_reconnect(id))
                    .collect();
                // Still up means the disconnect before sleep did not happen in time.
                let still_up: Vec<ProfileId> = self
                    .connections
                    .iter()
                    .filter(|(_, c)| c.is_connected())
                    .map(|(id, _)| id.clone())
                    .collect();
                tasks.extend(still_up.iter().map(|id| self.probe(id)));
                return Task::batch(tasks);
            }
            SleepUpdate::Failed(err) => {
                tracing::warn!(%err, "logind unavailable, sleep is not handled");
            }
        }
        Task::none()
    }

    /// Holds logind's sleep inhibitor while a connection runs, so sleep waits for the
    /// disconnect.
    fn sync_sleep_lock(&mut self) {
        let wanted = self.connections.values().any(|c| c.status.is_active());
        if wanted == self.holding_sleep {
            return;
        }
        if let Some(lock) = &self.sleep_lock
            && lock.send(wanted).is_ok()
        {
            self.holding_sleep = wanted;
        }
    }

    fn disconnect_all(&mut self) -> AgentTask {
        let ids: Vec<ProfileId> = self.connections.keys().cloned().collect();
        Task::batch(
            ids.iter()
                .map(|id| self.step(id, Status::disconnect))
                .collect::<Vec<_>>(),
        )
    }

    /// Follow-ups of a change of a profile's state: reconnecting, the notification, a
    /// rejected password, and a tunnel that collides with the others.
    fn on_status_change(&mut self, id: &ProfileId, before: &Status) -> AgentTask {
        let Some(connection) = self.connections.get_mut(id) else {
            return Task::none();
        };
        tracing::info!(%id, status = ?connection.status, "status changed");
        if !connection.status.is_active() {
            connection.forget_tunnel();
        }
        let (step, reconnect) = self.follow_reconnect(id, before);
        let notification = match step {
            ReconnectStep::None => self.notify_failure(id, before, None),
            ReconnectStep::Pending => Task::none(),
            ReconnectStep::GaveUp => {
                self.notify_failure(id, before, Some(fl!("notify-reconnect-failed")))
            }
        };
        Task::batch([
            reconnect,
            notification,
            self.forget_rejected_password(id),
            self.check_full_tunnel(id, before),
        ])
    }

    /// A rejected password must not be used again.
    fn forget_rejected_password(&self, id: &ProfileId) -> AgentTask {
        let rejected = self
            .connections
            .get(id)
            .is_some_and(|c| c.status == Status::Failed(Failure::AuthFailed));
        if !rejected || self.profile(id).map(|p| p.method) != Some(LoginMethod::Password) {
            return Task::none();
        }
        tracing::info!(%id, "login rejected, forgetting the stored password");
        let id = id.clone();
        cosmic::task::future(async move { Message::KeyringDone(keyring::forget(id).await) })
    }

    /// A tunnel that just came up next to others must not route all traffic, and must not
    /// sit next to one that does: the newcomer goes down again.
    fn check_full_tunnel(&mut self, id: &ProfileId, before: &Status) -> AgentTask {
        let came_up = !matches!(before, Status::Connected { .. })
            && self
                .connections
                .get(id)
                .is_some_and(Connection::is_connected);
        let interfaces: Vec<String> = self
            .connections
            .values()
            .filter(|c| c.is_connected())
            .filter_map(|c| c.interface.clone())
            .collect();
        if !came_up || interfaces.len() < 2 {
            return Task::none();
        }
        let names: Vec<&str> = interfaces.iter().map(String::as_str).collect();
        let full = conflict::full_tunnels(&names);
        if full.is_empty() {
            return Task::none();
        }
        tracing::warn!(%id, ?full, "a tunnel routes all traffic, it cannot run next to others");
        self.step(id, |status| {
            status.fail(Failure::Conflict(Conflict::FullTunnel))
        })
    }

    /// Decides what a status change means for reconnecting, and starts or continues it.
    fn follow_reconnect(&mut self, id: &ProfileId, before: &Status) -> (ReconnectStep, AgentTask) {
        let auto_reconnect = self.auto_reconnect;
        let Some(connection) = self.connections.get_mut(id) else {
            return (ReconnectStep::None, Task::none());
        };
        let was_connected = matches!(before, Status::Connected { .. });
        match &connection.status {
            Status::Connected { .. } => {
                if connection.reconnect.take().is_some() {
                    tracing::info!(%id, "reconnected");
                }
                (ReconnectStep::None, Task::none())
            }
            Status::Failed(Failure::Lost | Failure::Stopped) if was_connected && auto_reconnect => {
                (ReconnectStep::Pending, self.start_reconnect(id))
            }
            Status::Failed(_) if connection.reconnect.is_some() => {
                match self.schedule_reconnect(id) {
                    Some(task) => (ReconnectStep::Pending, task),
                    None => (ReconnectStep::GaveUp, Task::none()),
                }
            }
            // The user cancelled the attempt, or must decide about the certificate.
            Status::Disconnected | Status::CertUntrusted(_) => {
                self.cancel_reconnect(id);
                (ReconnectStep::None, Task::none())
            }
            _ => (ReconnectStep::None, Task::none()),
        }
    }

    fn start_reconnect(&mut self, id: &ProfileId) -> AgentTask {
        self.serial += 1;
        let serial = self.serial;
        let connection = self
            .connections
            .entry(id.clone())
            .or_insert_with(Connection::new);
        tracing::info!(%id, "reconnecting");
        connection.reconnect = Some(Reconnect::new(serial));
        self.schedule_reconnect(id).unwrap_or_else(Task::none)
    }

    /// Schedules the next attempt; `None` (and the reconnect ended) once all are used up.
    fn schedule_reconnect(&mut self, id: &ProfileId) -> Option<AgentTask> {
        let connection = self.connections.get_mut(id)?;
        let reconnect = connection.reconnect.as_mut()?;
        let Some(delay) = reconnect.next_delay() else {
            tracing::warn!(%id, "giving up reconnecting");
            connection.reconnect = None;
            return None;
        };
        let (profile, n) = (id.clone(), reconnect.id);
        Some(cosmic::task::future(async move {
            Message::Reconnect {
                profile,
                n,
                network: reconnect::wait(delay).await,
            }
        }))
    }

    fn attempt_reconnect(&mut self, id: &ProfileId, n: u64, network: bool) -> AgentTask {
        let current = self
            .connections
            .get(id)
            .and_then(|c| c.reconnect.as_ref())
            .map(|r| r.id);
        if current != Some(n) {
            return Task::none();
        }
        if !network {
            tracing::info!(%id, "network did not come back");
            return self.schedule_reconnect(id).unwrap_or_else(|| {
                // The status stays as it is, so report giving up here.
                let status = self
                    .connections
                    .get(id)
                    .map_or(Status::Disconnected, |c| c.status.clone());
                self.notify_failure(id, &status, Some(fl!("notify-reconnect-failed")))
            });
        }
        self.connect_profile(id.clone())
    }

    fn cancel_reconnect(&mut self, id: &ProfileId) {
        if let Some(connection) = self.connections.get_mut(id)
            && connection.reconnect.take().is_some()
        {
            tracing::info!(%id, "reconnect cancelled");
        }
    }

    fn set_auto_reconnect(&mut self, enabled: bool) {
        self.auto_reconnect = enabled;
        if !enabled {
            let ids: Vec<ProfileId> = self.connections.keys().cloned().collect();
            for id in &ids {
                self.cancel_reconnect(id);
            }
        }
        self.save_setting(AUTO_RECONNECT, enabled);
    }

    fn save_setting(&self, key: &str, value: bool) {
        if let Some(config) = &self.config
            && let Err(err) = config.set(key, value)
        {
            tracing::warn!(%err, "could not save the settings");
        }
    }

    /// Notifies when a connection fails, since the popover is usually closed then. A
    /// disconnect the user asked for ends in `Disconnected`, not `Failed`. `summary` replaces
    /// the usual title.
    fn notify_failure(
        &self,
        id: &ProfileId,
        before: &Status,
        summary: Option<String>,
    ) -> AgentTask {
        let Some(connection) = self.connections.get(id) else {
            return Task::none();
        };
        let Status::Failed(_) = &connection.status else {
            return Task::none();
        };
        let summary = summary.unwrap_or_else(|| {
            if matches!(before, Status::Connected { .. }) {
                fl!("notify-disconnected")
            } else {
                fl!("notify-failed")
            }
        });
        let name = self
            .profile(id)
            .map_or_else(|| id.to_string(), |p| p.name.clone());
        let notification = Notification {
            summary: format!("{name}: {summary}"),
            body: crate::applet::failure_text(&connection.info(id)),
        };
        cosmic::task::future(
            async move { Message::Notified(notify::show(notification, APP_ID).await) },
        )
    }

    /// Carries out what a profile's state transition asks for.
    fn run(&mut self, id: &ProfileId, effect: Effect) -> AgentTask {
        match effect {
            Effect::None => Task::none(),
            Effect::StopHelper => self.send(TunnelCommand::Disconnect(id.clone()), id),
            Effect::Login => match self.profile(id).map(|p| p.method) {
                Some(LoginMethod::Password) => self.password_login(id),
                _ => self.run_login(id),
            },
            Effect::StartHelper => self.start_helper(id),
            Effect::DeliverSamlId(saml_id, port) => {
                tracing::info!(%id, port, "handing the login to openfortivpn");
                let id = id.clone();
                cosmic::task::future(async move {
                    Message::HandedOver(id, login::hand_over(saml_id, port).await)
                })
            }
            Effect::OpenLoginPage => {
                if let Some(connection) = self.connections.get_mut(id) {
                    connection.browser_login = true;
                }
                self.open_login_page(id)
            }
            Effect::CheckCert => self.check_cert(id),
        }
    }

    /// Sends a command to the tunnel task; without it, the connection fails.
    fn send(&mut self, command: TunnelCommand, id: &ProfileId) -> AgentTask {
        let sent = self
            .tunnel
            .as_ref()
            .is_some_and(|tunnel| tunnel.send(command).is_ok());
        if !sent {
            tracing::error!("tunnel task is not running");
            if let Some(connection) = self.connections.get_mut(id) {
                connection.status =
                    Status::Failed(Failure::Other("tunnel task is not running".into()));
            }
        }
        Task::none()
    }

    /// Checks a profile's gateway certificate on a blocking thread, for at most
    /// [`CERT_CHECK_TIMEOUT`].
    fn check_cert(&mut self, id: &ProfileId) -> AgentTask {
        self.serial += 1;
        let n = self.serial;
        let gateway = self.profile(id).map(|p| p.gateway.clone());
        let Some(connection) = self.connections.get_mut(id) else {
            return Task::none();
        };
        connection.cert_check = n;
        connection.intermediate = None;
        connection.credentials = None;
        let id = id.clone();
        let Some(gateway) = gateway else {
            // No gateway: let the helper report it.
            return cosmic::task::message(Message::CertChecked(id, n, Ok(CertCheck::Trusted)));
        };
        cosmic::task::future(async move {
            let check = tokio::task::spawn_blocking(move || certcheck::check(&gateway));
            // On timeout the blocking thread finishes on its own; its result is dropped.
            let result = match tokio::time::timeout(CERT_CHECK_TIMEOUT, check).await {
                Ok(joined) => joined.unwrap_or_else(|err| Err(err.to_string())),
                Err(_) => Err("no answer within 15 seconds".into()),
            };
            Message::CertChecked(id, n, result)
        })
    }

    fn on_cert_checked(
        &mut self,
        id: &ProfileId,
        n: u64,
        result: Result<CertCheck, String>,
    ) -> AgentTask {
        let Some(connection) = self.connections.get_mut(id) else {
            return Task::none();
        };
        // A check from an earlier, cancelled attempt says nothing about this one.
        if n != connection.cert_check {
            return Task::none();
        }
        let result = match result {
            Ok(CertCheck::Trusted) => Ok(None),
            Ok(CertCheck::Completed { intermediate, leaf }) => {
                tracing::info!(%id, "certificate chain completed through AIA");
                connection.intermediate = Some((leaf, intermediate));
                Ok(None)
            }
            Ok(CertCheck::Untrusted(cert)) => Ok(Some(cert)),
            Err(err) => {
                tracing::warn!(%id, %err, "could not check the gateway certificate");
                Err(err)
            }
        };
        self.step(id, |status| status.on_cert_checked(result))
    }

    fn open_login_page(&self, id: &ProfileId) -> AgentTask {
        match self.profile(id) {
            Some(profile) => {
                let url = profile.gateway.saml_login_url();
                cosmic::task::future(async move { Message::LoginPageOpened(open_url(&url).await) })
            }
            None => Task::none(),
        }
    }

    /// Trusts the certificate in the dialog, always or for this connection, then connects.
    fn trust_cert(&mut self) -> AgentTask {
        let Some((_, Dialog::Cert(id, cert))) = self.dialog.clone() else {
            return Task::none();
        };
        let command = if self.always_trust {
            "trust-cert"
        } else {
            "trust-cert-once"
        };
        let args = vec![command.into(), id.to_string(), cert.digest.to_string()];
        if let Some(connection) = self.connections.get_mut(&id) {
            connection.session_trust = Some(cert.digest.clone());
        }
        self.configure(args, Some(id))
    }

    /// Runs the login window, before openfortivpn starts. Aborting the task kills it
    /// (`kill_on_drop`).
    fn run_login(&mut self, id: &ProfileId) -> AgentTask {
        let profile = self.profile(id).cloned();
        let Some(connection) = self.connections.get_mut(id) else {
            return Task::none();
        };
        let Some(profile) = profile else {
            let why = "no profile".to_owned();
            return cosmic::task::message(Message::LoginFinished(
                id.clone(),
                LoginResult::Failed(why),
            ));
        };
        // The window needs the same exception as openfortivpn for a gateway certificate that
        // only validates with the fetched intermediate, or not at all.
        let trusted = connection
            .session_trust
            .clone()
            .or_else(|| profile.gateway.trusted_cert.clone())
            .or_else(|| {
                connection
                    .intermediate
                    .as_ref()
                    .map(|(leaf, _)| leaf.clone())
            });
        let login = login::Login {
            url: profile.gateway.saml_login_url(),
            host: profile.gateway.host.clone(),
            profile: profile.id.clone(),
            trusted,
        };
        let id = id.clone();
        let (task, handle) =
            cosmic::task::future(
                async move { Message::LoginFinished(id, login::run(login).await) },
            )
            .abortable();
        connection.login = Some(handle);
        task
    }

    /// Reads the profiles an admin set up.
    fn load_profiles(&mut self) {
        let (profiles, errors) = Profile::load_all();
        for err in &errors {
            tracing::warn!(%err, "profile");
        }
        self.profiles = profiles;
        self.profiles_error = (!errors.is_empty()).then(|| errors.join("\n"));
        // A removed profile's connection goes once it is down.
        let profiles = &self.profiles;
        self.connections
            .retain(|id, c| c.status.is_busy() || profiles.iter().any(|p| &p.id == id));
    }

    fn profile(&self, id: &ProfileId) -> Option<&Profile> {
        self.profiles.iter().find(|p| &p.id == id)
    }

    fn host(&self, id: &ProfileId) -> String {
        self.profile(id)
            .map(|p| p.gateway.host.clone())
            .unwrap_or_default()
    }

    /// Connects `id`. Unless several connections are allowed, the others are taken down
    /// first; if they are allowed, a tunnel that would collide with the others fails at once.
    fn connect_profile(&mut self, id: ProfileId) -> AgentTask {
        if self.profile(&id).is_none() {
            tracing::warn!(%id, "no such profile");
            return Task::none();
        }
        if self
            .connections
            .get(&id)
            .is_some_and(|c| c.status.is_busy())
        {
            return Task::none();
        }
        let others_busy = self
            .connections
            .iter()
            .any(|(other, c)| *other != id && c.status.is_busy());
        if !self.allow_concurrent {
            // Switching: the other profiles go down, including a failure or question shown
            // for them and a reconnect under way.
            let others: Vec<ProfileId> = self
                .connections
                .keys()
                .filter(|other| **other != id)
                .cloned()
                .collect();
            let mut tasks = Vec::new();
            for other in &others {
                self.cancel_reconnect(other);
                tasks.push(self.step(other, Status::disconnect));
            }
            if others_busy {
                tracing::info!(%id, "switching profiles");
                self.pending_connect = Some(id);
            } else {
                tasks.push(self.start(&id));
            }
            return Task::batch(tasks);
        }
        if others_busy && !conflict::dns_per_interface() {
            tracing::warn!(%id, "DNS is not managed per interface, not starting a second tunnel");
            let connection = self.connections.entry(id).or_insert_with(Connection::new);
            connection.started = Instant::now();
            connection.status = Status::Failed(Failure::Conflict(Conflict::Dns));
            return Task::none();
        }
        self.start(&id)
    }

    /// Starts a profile's connection: the certificate check first.
    fn start(&mut self, id: &ProfileId) -> AgentTask {
        let connection = self
            .connections
            .entry(id.clone())
            .or_insert_with(Connection::new);
        connection.started = Instant::now();
        self.step(id, Status::connect)
    }

    /// Connects the profile waiting for a switch, once nothing else is under way.
    fn connect_pending(&mut self) -> AgentTask {
        let idle = !self.connections.values().any(|c| c.status.is_busy());
        match self.pending_connect.take() {
            Some(id) if idle => self.connect_profile(id),
            pending => {
                self.pending_connect = pending;
                Task::none()
            }
        }
    }

    /// Starts the helper for a profile with this attempt's login.
    fn start_helper(&mut self, id: &ProfileId) -> AgentTask {
        let Some(connection) = self.connections.get_mut(id) else {
            return Task::none();
        };
        let login = match connection.credentials.take() {
            Some(credentials) => Login::Password(credentials),
            None => Login::Saml,
        };
        let request = Request {
            profile: id.clone(),
            login,
            intermediate: connection.intermediate.as_ref().map(|(_, der)| der.clone()),
        };
        self.send(TunnelCommand::Connect(request), id)
    }

    /// Logs in a password profile: with the stored password if there is one and no one-time
    /// code was needed last time, otherwise through the password dialog.
    fn password_login(&mut self, id: &ProfileId) -> AgentTask {
        let username = self.user_setting(id, "username").unwrap_or_default();
        let uses_otp = self.user_setting(id, "otp").is_some_and(|v| v == "true");
        let Some(connection) = self.connections.get_mut(id) else {
            return Task::none();
        };
        connection.password_form = PasswordForm {
            username: username.clone(),
            remember: true,
            ..PasswordForm::default()
        };
        if username.is_empty() || uses_otp {
            connection.asking_password = true;
            return Task::none();
        }
        let id = id.clone();
        cosmic::task::future(async move {
            let result = keyring::load(id.clone(), username).await;
            Message::StoredPassword(id, result)
        })
    }

    fn on_stored_password(
        &mut self,
        id: &ProfileId,
        result: Result<Option<String>, String>,
    ) -> AgentTask {
        let Some(connection) = self.connections.get_mut(id) else {
            return Task::none();
        };
        if connection.status != Status::LoggingIn {
            return Task::none();
        }
        match result {
            Ok(Some(password)) => {
                let credentials = Credentials {
                    username: connection.password_form.username.clone(),
                    password,
                    otp: None,
                };
                if credentials.check().is_ok() {
                    connection.credentials = Some(credentials);
                    return self.step(id, |status| status.on_login(LoginResult::Password));
                }
            }
            Ok(None) => {}
            Err(err) => tracing::warn!(%id, %err, "could not read the keyring"),
        }
        connection.asking_password = true;
        Task::none()
    }

    /// The profile of the dialog shown, if any.
    fn dialog_profile(&self) -> Option<ProfileId> {
        self.dialog
            .as_ref()
            .map(|(_, dialog)| dialog.profile().clone())
    }

    /// Changes the password form of the dialog shown.
    fn edit_password(&mut self, change: impl FnOnce(&mut PasswordForm)) {
        if let Some((_, Dialog::Password(id))) = &self.dialog
            && let Some(connection) = self.connections.get_mut(id)
        {
            change(&mut connection.password_form);
        }
    }

    /// Takes the credentials from the dialog, remembers what was asked for, and logs in.
    fn submit_password(&mut self) -> AgentTask {
        let Some((_, Dialog::Password(id))) = self.dialog.clone() else {
            return Task::none();
        };
        let Some(profile) = self.profile(&id).cloned() else {
            return Task::none();
        };
        let Some(connection) = self.connections.get_mut(&id) else {
            return Task::none();
        };
        if connection.status != Status::LoggingIn {
            return Task::none();
        }
        let form = &connection.password_form;
        let otp = form.otp.trim();
        let credentials = Credentials {
            username: form.username.trim().to_owned(),
            password: form.password.clone(),
            otp: (!otp.is_empty()).then(|| otp.to_owned()),
        };
        if credentials.check().is_err() {
            connection.password_form.error = Some(fl!("password-invalid"));
            return Task::none();
        }
        let remember = form.remember;
        connection.password_form = PasswordForm::default();
        connection.asking_password = false;
        connection.credentials = Some(credentials.clone());
        self.set_user_setting(&id, "username", &credentials.username);
        let otp_used = if credentials.otp.is_some() {
            "true"
        } else {
            "false"
        };
        self.set_user_setting(&id, "otp", otp_used);
        let keyring_task = if remember {
            let (keyring_id, name) = (id.clone(), profile.name.clone());
            let (user, password) = (credentials.username, credentials.password);
            cosmic::task::future(async move {
                Message::KeyringDone(keyring::store(keyring_id, name, user, password).await)
            })
        } else {
            let keyring_id = id.clone();
            cosmic::task::future(
                async move { Message::KeyringDone(keyring::forget(keyring_id).await) },
            )
        };
        let login = self.step(&id, |status| status.on_login(LoginResult::Password));
        Task::batch([keyring_task, login])
    }

    /// A per-user, per-profile setting (cosmic-config key `<name>-<profile>`).
    fn user_setting(&self, id: &ProfileId, name: &str) -> Option<String> {
        self.config.as_ref()?.get(&format!("{name}-{id}")).ok()
    }

    fn set_user_setting(&self, id: &ProfileId, name: &str, value: &str) {
        if let Some(config) = &self.config
            && let Err(err) = config.set(&format!("{name}-{id}"), value)
        {
            tracing::warn!(%err, "could not save the settings");
        }
    }

    /// Runs the configure helper through pkexec, which asks for the admin password.
    fn configure(&mut self, args: Vec<String>, connect_next: Option<ProfileId>) -> AgentTask {
        self.configuring = true;
        self.configure_error = None;
        cosmic::task::future(async move {
            Message::Configured(run_configure(&args).await, connect_next)
        })
    }

    /// Sends the current state to the bus if it changed.
    fn publish(&mut self) {
        let mut connections: Vec<(&ProfileId, &Connection)> = self.connections.iter().collect();
        connections.sort_by_key(|(_, c)| std::cmp::Reverse(c.started));
        let snapshot = Snapshot::new(connections.iter().map(|(id, c)| c.info(id)).collect())
            .with_profiles(&self.profiles, self.profiles_error.as_deref())
            .with_configure(self.configuring, self.configure_error.as_deref())
            .with_settings(self.auto_reconnect, self.allow_concurrent);
        if self.published.as_ref() == Some(&snapshot) {
            return;
        }
        if let Some(bus) = &self.bus
            && bus.send(snapshot.clone()).is_ok()
        {
            self.published = Some(snapshot);
        }
    }

    /// The dialog to show: the one shown while it is still needed, otherwise the one of the
    /// connection started first.
    fn wanted_dialog(&self) -> Option<Dialog> {
        let mut candidates: Vec<(Instant, Dialog)> = self
            .connections
            .iter()
            .filter_map(|(id, c)| c.wanted_dialog(id).map(|dialog| (c.started, dialog)))
            .collect();
        if let Some((_, shown)) = &self.dialog
            && candidates.iter().any(|(_, dialog)| dialog == shown)
        {
            return Some(shown.clone());
        }
        candidates.sort_by_key(|(started, _)| *started);
        candidates.into_iter().next().map(|(_, dialog)| dialog)
    }

    /// Opens, swaps or closes the dialog window to match the state.
    fn sync_dialog(&mut self) -> AgentTask {
        let wanted = self.wanted_dialog();
        if self.dialog.as_ref().map(|(_, dialog)| dialog) == wanted.as_ref() {
            return Task::none();
        }
        let close = match self.dialog.take() {
            Some((id, _)) => surface::surface_task(surface::action::destroy_window(id)),
            None => Task::none(),
        };
        let Some(dialog) = wanted else {
            return close;
        };
        if matches!(dialog, Dialog::Cert(..)) {
            self.always_trust = true;
        }
        let (title, size) = match &dialog {
            Dialog::Cert(..) => (fl!("cert-untrusted-title"), CERT_DIALOG_SIZE),
            Dialog::Login(_) => (fl!("login-dialog-title"), LOGIN_DIALOG_SIZE),
            Dialog::Password(_) => (fl!("password-dialog-title"), PASSWORD_DIALOG_SIZE),
        };
        let settings = window::Settings {
            size,
            resizable: false,
            decorations: false,
            exit_on_close_request: false,
            platform_specific: window::settings::PlatformSpecific {
                application_id: APP_ID.into(),
                ..Default::default()
            },
            ..Default::default()
        };
        // Through libcosmic rather than iced's `window::open`: libcosmic then tracks the
        // window and applies the theme's blur and corner radius when it opens. An untracked
        // window got a transparent background without blur until it was focused.
        // No blur: the frosted background let other windows' focus changes show through the
        // semi-transparent controls as flicker. The dialog draws an opaque background instead.
        let (id, open) = surface::action::app_window::<Self>(
            |_| surface::action::LiveSettings {
                blur: Some(false),
                ..Default::default()
            },
            move |_| settings.clone(),
            None,
        );
        self.dialog = Some((id, dialog));
        let title_task = self.set_window_title(title, id);
        Task::batch([close, surface::surface_task(open), title_task])
    }

    /// Asks whether to trust a certificate that does not validate.
    fn cert_dialog(
        &self,
        id: Id,
        profile: &ProfileId,
        cert: &UntrustedCert,
    ) -> Element<'_, Message> {
        let spacing = theme::active().cosmic().spacing;
        let host = self.host(profile);
        let field =
            |label: String, value: String| column![text::caption_heading(label), text::body(value)];
        let mut details = column![
            text::body(fl!("cert-untrusted-body", host = host)),
            field(fl!("cert-subject"), cert.subject.clone()),
            field(fl!("cert-issuer"), cert.issuer.clone()),
            column![
                text::caption_heading(fl!("cert-fingerprint")),
                text::monotext(group_digest(cert.digest.as_str())),
            ],
            checkbox(self.always_trust)
                .label(fl!("always-trust"))
                .on_toggle(Message::AlwaysTrust),
        ]
        .spacing(spacing.space_s);
        if let Some(err) = &self.configure_error {
            details = details.push(text::body(err.clone()));
        }

        let mut trust = button::suggested(fl!("trust"));
        let mut cancel = button::standard(fl!("cancel"));
        if !self.configuring {
            trust = trust.on_press(Message::Trust);
            cancel = cancel.on_press(Message::Cancel);
        }
        dialog_layout(
            id,
            "dialog-warning-symbolic",
            fl!("cert-untrusted-title"),
            details.into(),
            vec![cancel.into(), trust.into()],
        )
    }

    /// Tells the user to log in in the browser; closes itself once the login arrived.
    fn login_dialog(&self, id: Id, profile: &ProfileId) -> Element<'_, Message> {
        let host = self.host(profile);
        dialog_layout(
            id,
            "network-vpn-acquiring-symbolic",
            fl!("login-dialog-title"),
            text::body(fl!("login-dialog-body", host = host)).into(),
            vec![
                button::standard(fl!("cancel"))
                    .on_press(Message::Cancel)
                    .into(),
                button::suggested(fl!("open-login-page"))
                    .on_press(Message::OpenLoginPage)
                    .into(),
            ],
        )
    }

    /// Asks for the password (and one-time code) of a password profile.
    fn password_dialog(&self, id: Id, profile: &ProfileId) -> Element<'_, Message> {
        let spacing = theme::active().cosmic().spacing;
        let Some(connection) = self.connections.get(profile) else {
            return text::body("").into();
        };
        let form = &connection.password_form;
        let name = self
            .profile(profile)
            .map(|p| p.name.clone())
            .unwrap_or_default();
        let mut fields = column![
            text::body(fl!("password-dialog-body", name = name)),
            text_input(fl!("username"), &form.username)
                .label(fl!("username"))
                .on_input(Message::PasswordUsername)
                .on_submit(|_| Message::SubmitPassword),
            text_input(fl!("password"), &form.password)
                .label(fl!("password"))
                .password()
                .on_input(Message::PasswordInput)
                .on_submit(|_| Message::SubmitPassword),
            text_input(fl!("otp-placeholder"), &form.otp)
                .label(fl!("otp"))
                .on_input(Message::OtpInput)
                .on_submit(|_| Message::SubmitPassword),
            checkbox(form.remember)
                .label(fl!("remember-password"))
                .on_toggle(Message::RememberPassword),
        ]
        .spacing(spacing.space_s);
        if let Some(err) = &form.error {
            fields = fields.push(text::body(err.clone()));
        }
        dialog_layout(
            id,
            "dialog-password-symbolic",
            fl!("password-dialog-title"),
            fields.into(),
            vec![
                button::standard(fl!("cancel"))
                    .on_press(Message::Cancel)
                    .into(),
                button::suggested(fl!("connect"))
                    .on_press(Message::SubmitPassword)
                    .into(),
            ],
        )
    }
}

/// Lays out a dialog window: a header bar to move and close it, icon and scrollable content,
/// and the buttons at the bottom right. Unlike libcosmic's `dialog()`, the content scrolls, so
/// the buttons stay visible however long it gets (`dialog()` only scrolls the body text and
/// clips the rest).
fn dialog_layout<'a>(
    id: Id,
    icon_name: &'static str,
    title: String,
    content: Element<'a, Message>,
    buttons: Vec<Element<'a, Message>>,
) -> Element<'a, Message> {
    let spacing = theme::active().cosmic().spacing;
    let header = header_bar()
        .title(title)
        .on_drag(Message::Drag(id))
        .on_close(Message::Cancel);
    let mut button_row = row![horizontal_space()].spacing(spacing.space_xxs);
    for button in buttons {
        button_row = button_row.push(button);
    }
    let content = scrollable(container(content).padding([0, spacing.space_s, 0, 0]))
        .height(Length::Fill)
        .width(Length::Fill);
    let body = row![icon::from_name(icon_name).size(48), content]
        .spacing(spacing.space_s)
        .height(Length::Fill);
    let dialog = column![
        header,
        container(
            column![body, button_row]
                .spacing(spacing.space_m)
                .height(Length::Fill)
        )
        .padding([0, spacing.space_m, spacing.space_m, spacing.space_m])
        .width(Length::Fill)
        .height(Length::Fill),
    ];
    container(dialog)
        .class(cosmic::theme::Container::custom(opaque_background))
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

/// The theme's window background without its frosted-glass transparency.
fn opaque_background(theme: &cosmic::Theme) -> cosmic::iced::widget::container::Style {
    let cosmic = theme.cosmic();
    let background = cosmic.background(false);
    cosmic::iced::widget::container::Style {
        icon_color: Some(background.on.into()),
        text_color: Some(background.on.into()),
        background: Some(cosmic::iced::Background::Color(background.base.into())),
        border: cosmic::iced::Border {
            radius: cosmic.corner_radii.radius_s.into(),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// Splits a hex digest into groups of four, eight groups per line, so it can be compared by
/// eye and does not wrap at a width-dependent place.
fn group_digest(digest: &str) -> String {
    let groups: Vec<_> = digest
        .as_bytes()
        .chunks(4)
        .map(String::from_utf8_lossy)
        .collect();
    groups
        .chunks(8)
        .map(|line| line.join(" "))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Opens a URL in the default browser.
async fn open_url(url: &str) -> Result<(), String> {
    let status = tokio::process::Command::new("xdg-open")
        .arg(url)
        .status()
        .await
        .map_err(|err| format!("xdg-open: {err}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("xdg-open: {status}"))
    }
}

/// Runs `pkexec <configure helper> <args>`; the error is its stderr.
async fn run_configure(args: &[String]) -> Result<(), String> {
    let output = tokio::process::Command::new("pkexec")
        .arg(format!("{LIBEXEC_DIR}/{CONFIGURE_NAME}"))
        .args(args)
        .output()
        .await
        .map_err(|err| format!("pkexec: {err}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    match output.status.code() {
        // Dismissed authentication dialog: not an error worth showing.
        Some(126) => Err(String::new()),
        _ if stderr.is_empty() => Err(format!("{}", output.status)),
        _ => Err(stderr),
    }
}

/// The kernel's index of a network interface (a name checked by `TunnelDetail`).
fn interface_index(name: &str) -> Option<u32> {
    let path = std::path::Path::new("/sys/class/net")
        .join(name)
        .join("ifindex");
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_is_grouped_by_four() {
        assert_eq!(group_digest("f2c93596abcd"), "f2c9 3596 abcd");
        assert_eq!(group_digest("f2c935"), "f2c9 35");
        let digest = "f2c935968edba48ab89c19f4291cf5449efc814665d179e32023f519dc89f1a1";
        assert_eq!(
            group_digest(digest),
            "f2c9 3596 8edb a48a b89c 19f4 291c f544\n9efc 8146 65d1 79e3 2023 f519 dc89 f1a1"
        );
    }
}
